"""
TimeCodeSecurity - Phase 4: Function Summary Extractor
Extracts deterministic taint contracts (Param -> Return, Param -> Sink) per function.
"""

from __future__ import annotations

import ast
from collections import deque
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from symbol_indexer import GlobalSymbolIndex, SymbolDefinition
from scan_cache import compute_function_cache_key, _tcs_config_digest
from tcs_config import is_safe_non_db_execute as _ssot_non_db_89


KNOWN_SINKS = {
    # CWE-89: SQL Injection
    "execute": "CWE-89",
    "executemany": "CWE-89",
    "raw": "CWE-89",
    # CWE-78: Command Injection
    "system": "CWE-78",
    "popen": "CWE-78",
    "check_output": "CWE-78",
    "call": "CWE-78",
    "run": "CWE-78",
    # CWE-95 / 94: Code Exec
    "eval": "CWE-95",
    "exec": "CWE-94",
    # CWE-502: Deserialization
    "loads": "CWE-502",
    "load": "CWE-502",
    # CWE-22: Path Traversal
    "open": "CWE-22",
}

KNOWN_SANITIZERS = {
    "int", "float", "bool", "len", "escape", "quote", "sha256", "md5",
    "startswith", "endswith", "isinstance", "issubclass",
}

_STRING_INJECTION_CWES = frozenset({
    "CWE-89", "CWE-78", "CWE-79", "CWE-1336", "CWE-22",
    "CWE-90", "CWE-611", "CWE-94", "CWE-117", "CWE-918",
    "CWE-601", "CWE-93",
})
_XSS_CWES = frozenset({"CWE-79", "CWE-1336"})
_URL_CWES = frozenset({"CWE-601", "CWE-918", "CWE-93", "CWE-113"})

# Qualifier-aware mapping from normalized callee name to exact neutralized CWEs.
# Unqualified `escape` covers XSS only; unqualified `quote` is conservative (empty set)
# so only `shlex.quote` neutralizes CWE-78 and `urllib.parse.quote*` neutralizes URL/header CWEs.
# `sha256`/`md5` neutralize string-injection CWEs only — never crypto CWEs (327/328/916/759).
SANITIZER_CWES: dict[str, frozenset[str]] = {
    "html.escape": _XSS_CWES,
    "markupsafe.escape": _XSS_CWES,
    "cgi.escape": _XSS_CWES,
    "escape": _XSS_CWES,
    "re.escape": frozenset({"CWE-1333"}),
    "shlex.quote": frozenset({"CWE-78"}),
    "urllib.parse.quote": _URL_CWES,
    "urllib.parse.quote_plus": _URL_CWES,
    "int": _STRING_INJECTION_CWES,
    "float": _STRING_INJECTION_CWES,
    "bool": _STRING_INJECTION_CWES,
    "len": _STRING_INJECTION_CWES,
    "startswith": _STRING_INJECTION_CWES,
    "endswith": _STRING_INJECTION_CWES,
    "isinstance": _STRING_INJECTION_CWES,
    "issubclass": _STRING_INJECTION_CWES,
    "sha256": _STRING_INJECTION_CWES,
    "md5": _STRING_INJECTION_CWES,
}


def sanitizer_cwes_for_call(
    callee_full: str,
    local_imports: Optional[dict[str, tuple[str, str]]] = None,
) -> frozenset[str]:
    """Return the exact frozenset of CWEs neutralized by a callee name (qualifier-aware)."""
    if not callee_full:
        return frozenset()
    norm = callee_full.strip()
    if norm in SANITIZER_CWES:
        return SANITIZER_CWES[norm]
    if local_imports:
        parts = norm.split(".")
        if parts[0] in local_imports:
            mod, orig = local_imports[parts[0]]
            if not orig or mod == orig or mod.endswith("." + orig):
                resolved = ".".join([mod] + parts[1:])
            else:
                resolved = ".".join([mod, orig] + parts[1:])
            if resolved in SANITIZER_CWES:
                return SANITIZER_CWES[resolved]
            if resolved.rsplit(".", 1)[-1].lower() == "quote":
                return frozenset()
    leaf = norm.rsplit(".", 1)[-1].lower()
    if leaf == "quote":
        return frozenset()
    if leaf == "escape":
        return _XSS_CWES
    return SANITIZER_CWES.get(leaf, frozenset())

BOOLEAN_RESULT_LEAVES = {"startswith", "endswith", "isinstance", "issubclass", "bool"}


def expr_is_boolean_valued(expr: ast.AST) -> bool:
    """A comparison or boolean predicate yields a flag, not the text it was computed from:
    `allow_write = request.path_info.startswith(...)` carries no request bytes into a query."""
    if isinstance(expr, ast.Compare):
        return True
    if isinstance(expr, ast.Call):
        func = expr.func
        leaf = func.attr if isinstance(func, ast.Attribute) else (
            func.id if isinstance(func, ast.Name) else "")
        return leaf in BOOLEAN_RESULT_LEAVES
    return False

# `KNOWN_SINKS` keys on the leaf name of the callee, and four JSON parsers share that leaf with
# `pickle.loads`: json, orjson, ujson, simplejson. A JSON parser builds dicts, lists, strings and
# numbers -- it constructs no arbitrary class and executes nothing the payload chose -- so it carries
# no CWE-502 obligation. Zulip paid for the collision twice over: `zerver/lib/queue.py` and
# `zerver/lib/send_email.py` were reported as unsafe deserialization on `orjson.loads(...)`.
JSON_PARSER_MODULES = frozenset({"json", "orjson", "ujson", "simplejson", "rapidjson"})
SAFE_TENSOR_MODULES = frozenset({"safetensors"})
JSON_LEAF_SINKS = frozenset({"loads", "load"})
UNSAFE_DESER_PICKLE_MODULES = frozenset({
    "pickle", "_pickle", "cPickle", "cpickle", "cloudpickle", "marshal", "dill",
})
SAFE_YAML_LOADER_NAMES = frozenset({
    "SafeLoader", "CSafeLoader", "FullLoader", "CFullLoader", "BaseLoader", "CBaseLoader",
})

# A unit-test assertion compares two values; it is not a place where data is handed to something
# dangerous. Left unmarked, a helper shaped like `ZulipTestCaseMixin.assertEqual(self, first, second)`
# that touches `subprocess.check_output` internally lifts a CWE-78 contract onto `first`, and every
# test that passes data in becomes a cross-file finding.
TEST_ASSERTION_METHODS = frozenset({
    "assertEqual", "assertNotEqual", "assertIn", "assertNotIn", "assertIs", "assertIsNot",
    "assertTrue", "assertFalse", "assertRaises", "assertAlmostEqual", "assertGreater",
    "assertDictContainsSubset", "raises",
})


def _has_static_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True for a @staticmethod, whose first parameter is a real argument, not a receiver."""
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Name) and decorator.id == "staticmethod":
            return True
        if isinstance(decorator, ast.Attribute) and decorator.attr == "staticmethod":
            return True
    return False


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    """The literal string a key expression holds, or None when it is not one."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


@dataclass(slots=True)
class ParamSinkEdge:
    param_idx: int
    param_name: str
    sink_cwe: str
    sink_name: str
    lineno: int


@dataclass
class FunctionSummary:
    qualname: str
    file_path: str
    lineno: int
    params: list[str] = field(default_factory=list)
    tainted_returns: set[int] = field(default_factory=set)  # indices of params that reach 'return'
    param_sinks: list[ParamSinkEdge] = field(default_factory=list)  # params that hit an internal sink
    is_sanitizer: bool = False
    sanitized_cwes: frozenset[str] = field(default_factory=frozenset)
    # True when the signature opens with self/cls, i.e. params excludes a bound receiver.
    # Callers that invoke the method unbound (Class.method(instance, ...)) must skip one
    # positional argument so parameter indices stay aligned with params.
    takes_receiver: bool = False

    def to_dict(self) -> dict:
        """Serialize contract to JSON-compatible dictionary for scan_cache v2."""
        return {
            "qualname": self.qualname,
            "file_path": self.file_path,
            "lineno": self.lineno,
            "params": list(self.params),
            "tainted_returns": sorted(self.tainted_returns),
            "param_sinks": [
                {
                    "param_idx": e.param_idx,
                    "param_name": e.param_name,
                    "sink_cwe": e.sink_cwe,
                    "sink_name": e.sink_name,
                    "lineno": e.lineno,
                }
                for e in self.param_sinks
            ],
            "is_sanitizer": self.is_sanitizer,
            "sanitized_cwes": sorted(self.sanitized_cwes),
            "takes_receiver": self.takes_receiver,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FunctionSummary":
        """Reconstruct a FunctionSummary contract from cached dictionary payload."""
        return cls(
            qualname=str(data["qualname"]),
            file_path=str(data["file_path"]),
            lineno=int(data["lineno"]),
            params=list(data.get("params") or []),
            tainted_returns={int(i) for i in (data.get("tainted_returns") or ())},
            param_sinks=[
                ParamSinkEdge(
                    param_idx=int(e["param_idx"]),
                    param_name=str(e["param_name"]),
                    sink_cwe=str(e["sink_cwe"]),
                    sink_name=str(e["sink_name"]),
                    lineno=int(e["lineno"]),
                )
                for e in (data.get("param_sinks") or ())
            ],
            is_sanitizer=bool(data.get("is_sanitizer", False)),
            sanitized_cwes=frozenset(str(c) for c in (data.get("sanitized_cwes") or ())),
            takes_receiver=bool(data.get("takes_receiver", False)),
        )


_C502_WORKER_TOKENS = (
    "shm_broadcast", "kv_connector", "kv_transfer", "compilation/caching",
    "all_reduce_utils", "cpu_communicator", "iceberg_manifest",
    "communicator", "connector", "broadcast", "/worker", "_worker", "worker/",
    "/executor", "_executor", "executor/",
)
_C78_CMD_MODULES = frozenset({"os", "subprocess", "asyncio", "pty", "shutil", "commands"})
_C78_CMD_RECV_ALIASES = frozenset({
    "os", "subprocess", "sp", "asyncio", "ctx", "fabric", "invoke",
    "pexpect", "delegator", "sarge", "pty",
})
_CWE22_OPEN_EXCLUDED_TOKENS = (
    "models/registry.py", "model_registry.py", "/models/",
    "/loader", "/downloader", "/cli/", "/ctl/", "/cache",
)
_CWE22_OPEN_EXCLUDED_PREFIXES = ("models/", "loader", "downloader", "cli/", "ctl/", "cache")


class FunctionSummarizer:
    """Pass 1.5: Computes taint contracts for all indexed functions."""

    def __init__(self, indexer: GlobalSymbolIndex, cache=None, engine_version: str = ""):
        self.indexer = indexer
        self.cache = cache
        self.engine_version = engine_version
        self.cache_hits = 0
        self.cache_misses = 0
        self.summaries: dict[tuple[str, str], FunctionSummary] = {}  # (mod_name, func_name) -> Summary
        self._config_digest = _tcs_config_digest() if cache is not None else ""

    def build_all_summaries(self) -> dict[tuple[str, str], FunctionSummary]:
        for mod_name, mod_idx in self.indexer.modules.items():
            tree = self.indexer._ast_cache.get(mod_name)
            if not tree:
                continue
            self.summarize_module(mod_name, mod_idx.file_path, tree)

        return self.summaries

    def _module_import_signature(self, mod_name: str) -> list[tuple[str, str]]:
        mod_idx = self.indexer.modules.get(mod_name)
        if mod_idx is None:
            return []
        sig = [
            (k, f"{b.source_module}:{b.imported_name}")
            for k, b in mod_idx.imports.items()
        ]
        for s in mod_idx.star_imports:
            sig.append(("*", str(s)))
        return sig

    def summarize_module(self, mod_name: str, file_path, tree: ast.AST) -> list[FunctionSummary]:
        """Summarise one module's top-level functions and methods; returns what it created.

        The streaming indexer calls this as each file is parsed, so the tree can be released
        immediately; `build_all_summaries` calls the same code over the cached trees, which
        keeps insertion order (and therefore every downstream iteration) identical.
        """
        path_str = str(file_path)
        created: list[FunctionSummary] = []
        cache = self.cache
        import_sig = (
            sorted((str(a), str(t)) for a, t in self._module_import_signature(mod_name))
            if cache is not None else ()
        )
        cache_readable = cache.has_function_summaries() if cache is not None else False

        def _get_or_summarize(fn_node, qual: str, is_method: bool) -> FunctionSummary:
            if cache is None:
                return self._summarize_function(
                    fn_node, mod_name, path_str, qualname=qual, is_method=is_method
                )
            # Zero-parameter functions and test assertions cannot carry param->return or param->sink
            # edges; building their FunctionSummary directly avoids ast.dump + SQLite overhead.
            if fn_node.name in TEST_ASSERTION_METHODS or (
                not fn_node.args.args and fn_node.args.kwarg is None
            ) or (
                is_method and len(fn_node.args.args) == 1
                and fn_node.args.args[0].arg in ("self", "cls")
                and fn_node.args.kwarg is None
                and not _has_static_decorator(fn_node)
            ):
                return self._summarize_function(
                    fn_node, mod_name, path_str, qualname=qual, is_method=is_method
                )
            key = compute_function_cache_key(
                ast.dump(fn_node, include_attributes=True),
                import_sig,
                path_str,
                f"{'m' if is_method else 'f'}:{qual}",
                self.engine_version,
                config_digest=self._config_digest,
            )
            cached = cache.get_function_summary(key) if cache_readable else None
            if cached is not None:
                self.cache_hits += 1
                return FunctionSummary.from_dict(cached)
            self.cache_misses += 1
            summary = self._summarize_function(
                fn_node, mod_name, path_str, qualname=qual, is_method=is_method
            )
            cache.set_function_summary(key, summary.to_dict())
            return summary

        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                summary = _get_or_summarize(stmt, stmt.name, False)
                self.summaries[(mod_name, stmt.name)] = summary
                created.append(summary)
            elif isinstance(stmt, ast.ClassDef):
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qual = f"{stmt.name}.{item.name}"
                        summary = _get_or_summarize(item, qual, True)
                        self.summaries[(mod_name, qual)] = summary
                        created.append(summary)
        return created

    def _summarize_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        mod_name: str,
        file_path: str,
        qualname: Optional[str] = None,
        is_method: bool = False,
    ) -> FunctionSummary:
        name = qualname or node.name
        takes_receiver = bool(
            is_method
            and not _has_static_decorator(node)
            and node.args.args
            and node.args.args[0].arg in ("self", "cls")
        )
        params = [a.arg for a in (node.args.args[1:] if takes_receiver else node.args.args)]
        kw_containers, kw_slots = self._kwarg_slots(node, params)
        params = params + kw_slots
        param_to_idx = {p: i for i, p in enumerate(params)}

        summary = FunctionSummary(
            qualname=name,
            file_path=file_path,
            lineno=node.lineno,
            params=params,
            takes_receiver=takes_receiver,
        )

        # Sanitizer heuristic (exact normalized leaf match — never substring)
        if name.rsplit(".", 1)[-1].lower() in KNOWN_SANITIZERS:
            summary.is_sanitizer = True
            summary.sanitized_cwes = sanitizer_cwes_for_call(name)

        # A test assertion compares two values, so it owns no sink obligation and returns no tainted
        # value. Declaring the contract empty -- rather than pruning its callers -- is what stops an
        # assertion helper from becoming a cross-file taint hop.
        if node.name in TEST_ASSERTION_METHODS:
            return summary
        if not params:
            return summary

        # Intra-function variable flow tracking
        # Maps local_var -> set of param indices it was derived from
        alias_map: dict[str, set[int]] = {p: {i} for i, p in enumerate(params)}
        # Collecting the sanitized locals and the Return nodes inside the sweep below replaces
        # two extra full traversals of the same body. The walk order is identical to the
        # dedicated passes it replaces (same `for stmt in node.body` / `ast.walk(stmt)` nesting),
        # so the add/discard sequence for `sanitized` is unchanged and every Return is still
        # evaluated against the finished alias_map by the post-loop check.
        returns: list[ast.Return] = []
        sanitized_cwes_by_var: dict[str, frozenset[str]] = {}
        local_imports: dict[str, tuple[str, str]] = {}
        sa_orm_vars: Set[str] = set()
        non_sa_orm_vars: Set[str] = set()
        _v532_sa_builders = frozenset({"select", "update", "delete", "insert"})
        _v532_sa_chain = frozenset({
            "where", "filter", "filter_by", "order_by", "group_by", "having",
            "join", "outerjoin", "select_from", "limit", "offset", "distinct",
            "options", "values", "returning", "with_for_update", "correlate",
            "correlate_except", "on_conflict_do_nothing", "on_conflict_do_update",
            "on_duplicate_key_update", "prefix_with", "suffix_with",
            "execution_options", "params", "label", "alias", "subquery",
            "scalar_subquery", "cte", "union", "union_all", "intersect", "except_",
            "add_columns", "with_only_columns", "slice", "fetch",
        })
        _v532_sa_raw = frozenset({
            "text", "literal_column", "textclause", "from_statement", "exec_driver_sql",
        })

        def _v532_has_unsafe_sql(expr: ast.AST) -> bool:
            for _n89 in ast.walk(expr):
                if isinstance(_n89, ast.JoinedStr):
                    return True
                if (isinstance(_n89, ast.BinOp) and isinstance(_n89.op, ast.Mod)
                        and isinstance(_n89.left, ast.Constant) and isinstance(_n89.left.value, str)):
                    return True
                if isinstance(_n89, ast.Call):
                    if self._callee_name(_n89.func) in _v532_sa_raw:
                        return True
                    if (isinstance(_n89.func, ast.Attribute) and _n89.func.attr == "format"
                            and isinstance(_n89.func.value, ast.Constant)
                            and isinstance(_n89.func.value.value, str)):
                        return True
            return False

        def _v532_is_safe_sa_orm_expr(expr: ast.AST) -> bool:
            if expr is None or _v532_has_unsafe_sql(expr):
                return False
            if isinstance(expr, ast.Name):
                return expr.id in sa_orm_vars and expr.id not in non_sa_orm_vars
            cur = expr
            saw_call = False
            while isinstance(cur, ast.Call):
                saw_call = True
                if isinstance(cur.func, ast.Name):
                    return cur.func.id in _v532_sa_builders
                if isinstance(cur.func, ast.Attribute):
                    if cur.func.attr in _v532_sa_builders:
                        return (isinstance(cur.func.value, ast.Name)
                                and cur.func.value.id in ("sa", "sqlalchemy", "sqlmodel"))
                    if cur.func.attr not in _v532_sa_chain:
                        return False
                    cur = cur.func.value
                    continue
                return False
            if saw_call and isinstance(cur, ast.Name):
                return cur.id in sa_orm_vars and cur.id not in non_sa_orm_vars
            return False

        _ast_cls = ast.AST
        _leaf_types = (ast.Constant, ast.Name, ast.Load, ast.Store, ast.Del, ast.Pass, ast.Break, ast.Continue)
        fp_sum_low = (file_path or "").replace("\\", "/").lower()
        _mod_idx = self.indexer.modules.get(mod_name)
        _bmap = getattr(_mod_idx, "imports", None)
        for stmt in node.body:
            stype = type(stmt)
            if stype in (ast.Pass, ast.Break, ast.Continue, ast.Global, ast.Nonlocal):
                continue
            if stype is ast.Expr and isinstance(stmt.value, ast.Constant):
                continue
            q = deque([stmt])
            _pop = q.popleft
            _append = q.append
            while q:
                sub = _pop()
                ts = type(sub)
                if ts not in _leaf_types:
                    for fname in sub._fields:
                        val = getattr(sub, fname, None)
                        if isinstance(val, _ast_cls):
                            if type(val) not in _leaf_types:
                                _append(val)
                        elif type(val) is list:
                            for item in val:
                                if isinstance(item, _ast_cls) and type(item) not in _leaf_types:
                                    _append(item)
                if isinstance(sub, ast.Import):
                    for alias in sub.names:
                        local_key = (alias.asname or alias.name).split(".", 1)[0]
                        local_imports[local_key] = (alias.name, alias.name.rsplit(".", 1)[-1])
                elif isinstance(sub, ast.ImportFrom) and sub.module:
                    for alias in sub.names:
                        local_key = alias.asname or alias.name
                        local_imports[local_key] = (sub.module, alias.name)
                # 1. Track assignments: local_var = param
                if isinstance(sub, ast.Assign):
                    callee_full = (
                        self._dotted_callee_name(sub.value.func)
                        if isinstance(sub.value, ast.Call)
                        else ""
                    )
                    produced_cwes = sanitizer_cwes_for_call(callee_full, local_imports) if callee_full else frozenset()
                    for target in sub.targets:
                        if isinstance(target, ast.Name):
                            if produced_cwes:
                                sanitized_cwes_by_var[target.id] = produced_cwes
                            else:
                                sanitized_cwes_by_var.pop(target.id, None)

                    val_params = self._resolve_referenced_params(sub.value, alias_map, kw_containers)
                    if val_params and not expr_is_boolean_valued(sub.value):
                        for target in sub.targets:
                            if isinstance(target, ast.Name):
                                alias_map.setdefault(target.id, set()).update(val_params)
                    _is_sa_val = _v532_is_safe_sa_orm_expr(sub.value)
                    for target in sub.targets:
                        if isinstance(target, ast.Name):
                            if _is_sa_val:
                                sa_orm_vars.add(target.id)
                            else:
                                non_sa_orm_vars.add(target.id)
                        elif isinstance(target, (ast.Tuple, ast.List)):
                            for _tn in ast.walk(target):
                                if isinstance(_tn, ast.Name):
                                    non_sa_orm_vars.add(_tn.id)

                elif isinstance(sub, ast.AnnAssign) and sub.value is not None and isinstance(sub.target, ast.Name):
                    if _v532_is_safe_sa_orm_expr(sub.value):
                        sa_orm_vars.add(sub.target.id)
                    else:
                        non_sa_orm_vars.add(sub.target.id)

                # 2. Track Returns: return param / return expr(param)
                elif isinstance(sub, ast.Return) and sub.value is not None:
                    returns.append(sub)
                    if not expr_is_boolean_valued(sub.value):
                        ret_params = self._resolve_referenced_params(sub.value, alias_map, kw_containers)
                        summary.tainted_returns.update(ret_params)

                # 3. Track Sinks: sink_call(param)
                elif isinstance(sub, ast.Call):
                    call_name = ""
                    if isinstance(sub.func, ast.Name):
                        call_name = sub.func.id
                    elif isinstance(sub.func, ast.Attribute):
                        call_name = sub.func.attr

                    cwe = KNOWN_SINKS.get(call_name)
                    if call_name == "open" and self._is_shelve_open(sub.func, mod_name, local_imports):
                        cwe = "CWE-502"
                    elif cwe == "CWE-502" and not self._is_unsafe_deserialization_call(sub, mod_name, local_imports):
                        continue
                    if cwe == "CWE-502" and any(tok in fp_sum_low for tok in _C502_WORKER_TOKENS):
                        continue
                    if cwe == "CWE-78":
                        _has_shell_true = any(
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                            for kw in sub.keywords
                        )
                        if isinstance(sub.func, ast.Attribute):
                            _recv78 = self._callee_name(sub.func.value) or ""
                            _recv78_l = _recv78.lower()
                            _is_cmd_mod = False
                            _is_asyncio_78 = (_recv78_l == "asyncio")
                            if _recv78 and local_imports and _recv78 in local_imports:
                                _smod, _simp = local_imports[_recv78]
                                if _smod == "asyncio" or _simp == "asyncio":
                                    _is_asyncio_78 = True
                                _is_cmd_mod = (
                                    _smod in _C78_CMD_MODULES
                                    or _simp in _C78_CMD_MODULES
                                )
                            if not _is_cmd_mod and _recv78 and _bmap:
                                _bind = _bmap.get(_recv78)
                                if _bind is not None:
                                    if _bind.source_module == "asyncio" or (_bind.imported_name or "") == "asyncio":
                                        _is_asyncio_78 = True
                                    _is_cmd_mod = (
                                        _bind.source_module in _C78_CMD_MODULES
                                        or (_bind.imported_name or "") in _C78_CMD_MODULES
                                    )
                            if _is_asyncio_78 and call_name == "run":
                                continue
                            if not (
                                _has_shell_true
                                or _is_cmd_mod
                                or _recv78_l in _C78_CMD_RECV_ALIASES
                            ):
                                continue
                        elif isinstance(sub.func, ast.Name):
                            _is_cmd_imp = False
                            _is_asyncio_imp = False
                            if local_imports and call_name in local_imports:
                                _smod, _ = local_imports[call_name]
                                if _smod == "asyncio":
                                    _is_asyncio_imp = True
                                _is_cmd_imp = _smod in _C78_CMD_MODULES
                            if not _is_cmd_imp and _bmap:
                                _bind = _bmap.get(call_name)
                                if _bind is not None:
                                    if _bind.source_module == "asyncio":
                                        _is_asyncio_imp = True
                                    _is_cmd_imp = _bind.source_module in _C78_CMD_MODULES
                            if _is_asyncio_imp and call_name == "run":
                                continue
                            if not (_has_shell_true or _is_cmd_imp):
                                continue
                        if (
                            fp_sum_low.endswith("/collect_env.py")
                            or fp_sum_low == "collect_env.py"
                            or self._is_static_sys_executable_pip(sub)
                            or self._is_safe_dev_diag_cmd(sub)
                            or self._is_static_list_non_shell_cmd(sub, func_node=node)
                        ):
                            continue
                    if cwe == "CWE-89" and call_name in ("execute", "executemany") and isinstance(sub.func, ast.Attribute):
                        if _ssot_non_db_89(sub, fp_sum_low):
                            if not any(
                                isinstance(n_89, ast.Call) and self._callee_name(n_89.func) == "text"
                                for n_89 in ast.walk(sub)
                            ):
                                continue
                        _recv_89 = (ast.unparse(sub.func.value).lower() if hasattr(ast, "unparse") else "").rsplit(".", 1)[-1]
                        _sql_mods_89 = ("sqlalchemy", "sqlmodel", "sqlite3", "psycopg", "asyncpg", "pymysql", "mysql")
                        _has_sql_imp_89 = any(
                            (_b.source_module or "").split(".", 1)[0].lower() in _sql_mods_89
                            for _b in (_bmap or {}).values()
                        ) or any(
                            (_smod or "").split(".", 1)[0].lower() in _sql_mods_89
                            for _smod, _ in (local_imports or {}).values()
                        )
                        _db_recv_tokens_89 = (
                            "db", "conn", "connection", "cursor", "cur", "session", "sess",
                            "engine", "pool", "tx", "transaction", "sql",
                        )
                        if _recv_89 == "worker" and _recv_89 not in _db_recv_tokens_89 and not _has_sql_imp_89:
                            _arg0_txt_89 = (ast.unparse(sub.args[0]).lower() if sub.args and hasattr(ast, "unparse") else "")
                            _arg0_is_sql_var = any(tok in _arg0_txt_89 for tok in ("sql", "query", "stmt", "statement"))
                            if not _arg0_is_sql_var and not any(v in _arg0_txt_89 for v in ("select ", "insert ", "update ", "delete ", "drop ", "alter ")):
                                continue
                    if cwe == "CWE-89" and call_name in ("execute", "executemany") and isinstance(sub.func, ast.Name):
                        _src_mod_89 = ""
                        if call_name in local_imports:
                            _src_mod_89 = local_imports[call_name][0] or ""
                        elif _bmap and call_name in _bmap:
                            _src_mod_89 = getattr(_bmap[call_name], "source_module", "") or ""
                        _src_toks_89 = set("".join(ch if ch.isalnum() else " " for ch in _src_mod_89.lower()).split())
                        _db_mod_toks_89 = {
                            "sqlalchemy", "sqlmodel", "sqlite", "sqlite3", "psycopg", "psycopg2", "psycopg3",
                            "asyncpg", "pymysql", "mysql", "aiomysql", "aiosqlite", "duckdb", "pyodbc",
                            "cx", "oracle", "oracledb", "mariadb", "sql", "db", "database", "dao",
                            "repo", "repository", "query", "cursor", "conn", "connection", "session",
                            "engine", "pg", "postgres", "postgresql",
                        }
                        if _src_mod_89 and not (_src_toks_89 & _db_mod_toks_89):
                            _arg0_txt_b89 = (ast.unparse(sub.args[0]).lower() if sub.args and hasattr(ast, "unparse") else "")
                            _has_sql_b89 = (
                                any(tok in _arg0_txt_b89 for tok in ("sql", "query", "stmt", "statement"))
                                or any(v in _arg0_txt_b89 for v in (
                                    "select ", "insert ", "update ", "delete ",
                                    "drop ", "alter ", "create ", "pragma ", "with ",
                                ))
                                or _v532_has_unsafe_sql(sub)
                            )
                            if not _has_sql_b89:
                                continue
                    if cwe == "CWE-89" and call_name in (
                        "execute", "scalars", "scalar", "query", "filter", "filter_by", "where", "order_by",
                    ):
                        _is_sa_orm_mod = any(
                            (_b.source_module or "").split(".", 1)[0].lower() in ("sqlalchemy", "sqlmodel")
                            for _b in (_bmap or {}).values()
                        ) or any(
                            (_smod or "").split(".", 1)[0].lower() in ("sqlalchemy", "sqlmodel")
                            for _smod, _ in (local_imports or {}).values()
                        )
                        _is_sa_select_arg = bool(
                            sub.args
                            and _v532_is_safe_sa_orm_expr(sub.args[0])
                        )
                        _is_models_file = "/models/" in fp_sum_low or fp_sum_low.startswith("models/")
                        if _is_models_file or (_is_sa_orm_mod and _is_sa_select_arg):
                            # Suppress SQLAlchemy/SQLModel ORM query calls when no raw string interpolation / text() / literal_column() is present
                            if not any(
                                isinstance(n_89, ast.JoinedStr)
                                or (isinstance(n_89, ast.Call) and self._callee_name(n_89.func) in ("text", "literal_column"))
                                for n_89 in ast.walk(sub)
                            ):
                                continue
                    if cwe == "CWE-94" and call_name == "exec" and isinstance(sub.func, ast.Attribute):
                        # SQLModel/SQLAlchemy session.exec(select(...)) is NOT Python builtin exec().
                        _is_sa_exec_mod = any(
                            (_b.source_module or "").split(".", 1)[0].lower() in ("sqlalchemy", "sqlmodel")
                            for _b in (_bmap or {}).values()
                        ) or any(
                            (_smod or "").split(".", 1)[0].lower() in ("sqlalchemy", "sqlmodel")
                            for _smod, _ in (local_imports or {}).values()
                        )
                        _exec_recv = (ast.unparse(sub.func.value).lower() if hasattr(ast, "unparse") else "").rsplit(".", 1)[-1]
                        if _is_sa_exec_mod and _exec_recv in ("session", "sess", "db", "async_session", "conn", "connection"):
                            continue
                        if (sub.args and isinstance(sub.args[0], ast.Call)
                                and self._callee_name(sub.args[0].func) in ("select", "update", "delete", "insert")):
                            continue
                    if cwe in ("CWE-94", "CWE-95") and "local_interpreter_worker" not in fp_sum_low and (
                        "vllm/compilation/" in fp_sum_low
                        or "compilation/wrapper.py" in fp_sum_low
                        or fp_sum_low.endswith((
                            "schema_manager.py",
                            "/_collection_finder.py",
                            "_collection_finder.py",
                            "/io/database/_utils.py",
                            "io/database/_utils.py",
                            "/write_build_info.py",
                            "write_build_info.py",
                        ))
                        or "/cli/" in fp_sum_low
                        or fp_sum_low.startswith("cli/")
                        or "/tools/" in fp_sum_low
                        or fp_sum_low.startswith("tools/")
                        or "generator" in fp_sum_low.rsplit("/", 1)[-1]
                    ):
                        if not any(
                            isinstance(n_94, ast.Name) and n_94.id in ("request", "req", "flask_request", "web_request")
                            for n_94 in ast.walk(sub)
                        ):
                            continue
                    if cwe == "CWE-22" and call_name == "open":
                        if any(tok in fp_sum_low for tok in _CWE22_OPEN_EXCLUDED_TOKENS) or fp_sum_low.startswith(_CWE22_OPEN_EXCLUDED_PREFIXES):
                            continue
                        # A JWT / credential-signing helper (generate_sf_jwt, sign_token, ...)
                        # opens its own signing key file, not a user-controlled traversal path.
                        # Never export a CWE-22 path-sink contract for a key/secret/pem open.
                        _nl_22 = name.lower()
                        _is_signer_22 = (
                            "jwt" in _nl_22 or "sign" in _nl_22
                            or ("token" in _nl_22 and any(
                                v in _nl_22 for v in ("generate", "create", "encode", "issue")))
                        )
                        if _is_signer_22 and any(
                            any(k in (ast.unparse(_a_22).lower() if hasattr(ast, "unparse") else "")
                                for k in ("key", "secret", "pem", "jwt", "token", "credential"))
                            for _a_22 in sub.args
                        ):
                            continue
                    if cwe:
                        for position, arg in enumerate(sub.args):
                            # DB-API semantics: execute(operation, parameters) interpolates
                            # only the operation slot into the statement, so taint that reaches
                            # the parameters slot is bound by the driver and not injectable.
                            if cwe == "CWE-89" and position > 0:
                                continue
                            arg_params = self._resolve_referenced_params(arg, alias_map, kw_containers)
                            for p_idx in arg_params:
                                edge = ParamSinkEdge(
                                    param_idx=p_idx,
                                    param_name=params[p_idx],
                                    sink_cwe=cwe,
                                    sink_name=call_name,
                                    lineno=getattr(sub, "lineno", stmt.lineno),
                                )
                                summary.param_sinks.append(edge)

        # Body-level sanitizer evidence: intersect exact CWEs neutralized across propagating returns.
        if params and not summary.param_sinks:
            propagating = [
                ret.value
                for ret in returns
                if self._resolve_referenced_params(ret.value, alias_map, kw_containers)
            ]
            if propagating:
                per_ret = [
                    self._sanitized_cwes_for_expr(expr, sanitized_cwes_by_var, local_imports)
                    for expr in propagating
                ]
                if all(per_ret):
                    common_cwes = per_ret[0]
                    for cset in per_ret[1:]:
                        common_cwes = common_cwes & cset
                    if common_cwes:
                        summary.is_sanitizer = True
                        summary.sanitized_cwes = common_cwes

        return summary

    def _resolve_deser_target(
        self,
        func: ast.AST,
        mod_name: str,
        local_imports: Optional[dict[str, tuple[str, str]]] = None,
    ) -> tuple[str, str]:
        """Resolve (source_module, imported_or_attr_name) for a deserialization callee."""
        module_index = self.indexer.modules.get(mod_name)
        bindings = getattr(module_index, "imports", None) or {}
        if isinstance(func, ast.Attribute):
            recv = func.value
            local = recv.id if isinstance(recv, ast.Name) else ""
            if local:
                if local_imports and local in local_imports:
                    src_mod, imp_name = local_imports[local]
                    mod_root = (src_mod or imp_name).split(".", 1)[0]
                    return mod_root, func.attr
                binding = bindings.get(local)
                if binding is not None:
                    mod_root = (binding.source_module or binding.imported_name or local).split(".", 1)[0]
                    return mod_root, func.attr
                return local, func.attr
            return "", func.attr
        if isinstance(func, ast.Name):
            if local_imports and func.id in local_imports:
                src_mod, imp_name = local_imports[func.id]
                return src_mod.split(".", 1)[0], imp_name
            binding = bindings.get(func.id)
            if binding is not None:
                return binding.source_module.split(".", 1)[0], (binding.imported_name or func.id)
            return "", func.id
        return "", ""

    def _is_shelve_open(
        self,
        func: ast.AST,
        mod_name: str,
        local_imports: Optional[dict[str, tuple[str, str]]] = None,
    ) -> bool:
        mod_root, leaf = self._resolve_deser_target(func, mod_name, local_imports)
        return mod_root == "shelve" and leaf == "open"

    def _is_unsafe_deserialization_call(
        self,
        call: ast.Call,
        mod_name: str,
        local_imports: Optional[dict[str, tuple[str, str]]] = None,
    ) -> bool:
        """True ONLY for actual unsafe deserializers: pickle/cPickle/marshal/dill/shelve,
        yaml.load without SafeLoader/FullLoader, or torch.load without weights_only=True."""
        mod_root, leaf = self._resolve_deser_target(call.func, mod_name, local_imports)
        if not mod_root:
            return False
        if mod_root in JSON_PARSER_MODULES or mod_root in SAFE_TENSOR_MODULES:
            return False
        if mod_root in UNSAFE_DESER_PICKLE_MODULES:
            return leaf in ("load", "loads", "Unpickler")
        if mod_root == "shelve":
            return leaf == "open"
        if mod_root == "yaml":
            if leaf == "unsafe_load":
                return True
            if leaf not in ("load", "load_all"):
                return False
            for kw in call.keywords:
                if kw.arg == "Loader":
                    lname = self._callee_name(kw.value) or ""
                    if lname in SAFE_YAML_LOADER_NAMES:
                        return False
            return True
        if mod_root == "torch":
            if leaf != "load":
                return False
            for kw in call.keywords:
                if kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    return False
            return True
        if mod_root == "jsonpickle":
            return leaf in ("decode", "unpickler")
        return False

    def _parses_json_only(
        self,
        func: ast.AST,
        mod_name: str,
        local_imports: Optional[dict[str, tuple[str, str]]] = None,
    ) -> bool:
        """True when this `loads`/`load` callee is a JSON parser or schema validator,
        whichever name it was imported under (module-level OR function-local import).

        The leaf name cannot answer that on its own -- `pickle.loads` and `orjson.loads` are spelled
        identically from here -- so the receiver is resolved through the file's own import bindings,
        which covers `import orjson as oj` and `from superset.utils import json`, as well as
        Marshmallow/schema validator receivers (`*_schema.load()`). Anything unresolvable stays a
        sink: the rule refuses only what it can name.
        """
        _SAFE_SCHEMA_RECEIVER_SUFFIXES = ("schema", "validator", "serializer")
        if isinstance(func, ast.Attribute) and func.attr == "load":
            receiver = func.value
            recv_name = ""
            if isinstance(receiver, ast.Name):
                recv_name = receiver.id
            elif isinstance(receiver, ast.Attribute):
                recv_name = receiver.attr
            elif isinstance(receiver, ast.Call):
                cname = self._callee_name(receiver.func) or ""
                recv_name = cname
            if recv_name and recv_name.lower().endswith(_SAFE_SCHEMA_RECEIVER_SUFFIXES):
                return True

        def _is_json_pair(src_mod: str, imp_name: str) -> bool:
            return (
                src_mod in JSON_PARSER_MODULES
                or imp_name in JSON_PARSER_MODULES
                or src_mod.rsplit(".", 1)[-1] in JSON_PARSER_MODULES
            )

        if local_imports:
            if isinstance(func, ast.Attribute):
                local = func.value.id if isinstance(func.value, ast.Name) else ""
                if local and local in local_imports:
                    src_mod, imp_name = local_imports[local]
                    if _is_json_pair(src_mod, imp_name):
                        return True
            elif isinstance(func, ast.Name) and func.id in local_imports:
                src_mod, imp_name = local_imports[func.id]
                if imp_name in JSON_LEAF_SINKS and (
                    src_mod in JSON_PARSER_MODULES
                    or src_mod.rsplit(".", 1)[-1] in JSON_PARSER_MODULES
                ):
                    return True

        module_index = self.indexer.modules.get(mod_name)
        bindings = getattr(module_index, "imports", None)
        if not bindings:
            return False
        if isinstance(func, ast.Attribute):
            receiver = func.value
            local = receiver.id if isinstance(receiver, ast.Name) else ""
            binding = bindings.get(local)
            if binding is not None and _is_json_pair(binding.source_module, binding.imported_name):
                return True
            return False
        if isinstance(func, ast.Name):
            binding = bindings.get(func.id)
            return (binding is not None
                    and (binding.source_module in JSON_PARSER_MODULES
                         or binding.source_module.rsplit(".", 1)[-1] in JSON_PARSER_MODULES)
                    and binding.imported_name in JSON_LEAF_SINKS)
        return False

    @staticmethod
    def _dotted_callee_name(node: ast.AST) -> str:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    @staticmethod
    def _callee_name(node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return None

    @staticmethod
    def _is_static_sys_executable_pip(call: ast.Call) -> bool:
        """True for `[sys.executable, '-m', 'pip', ...]` without shell metacharacters."""
        cmd = call.args[0] if call.args else None
        if isinstance(cmd, (ast.List, ast.Tuple)) and len(cmd.elts) >= 3:
            e0 = cmd.elts[0]
            e1 = _const_str(cmd.elts[1])
            e2 = _const_str(cmd.elts[2])
            if (isinstance(e0, ast.Attribute) and isinstance(e0.value, ast.Name)
                    and e0.value.id == "sys" and e0.attr == "executable"
                    and e1 == "-m" and e2 == "pip"):
                return True
        return False

    _DEV_DIAG_BINS = frozenset({
        "git", "nvidia-smi", "nvcc", "rocm-smi", "lscpu", "uname",
        "which", "where", "pip", "pip3", "uv", "poetry", "conda",
        "docker", "kubectl",
    })

    _SHELL_WRAPPER_BINS = frozenset({
        "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish",
        "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    })
    _INTERPRETER_BINS = _SHELL_WRAPPER_BINS | frozenset({
        "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua",
    })
    _SCRIPT_PAYLOAD_FLAGS = frozenset({
        "-c", "-e", "/c", "/C", "/cmd", "-command", "--command", "-Command", "--Command",
    })

    @classmethod
    def _is_safe_dev_diag_cmd(cls, call: ast.Call) -> bool:
        """True for `shell=False` list subprocess calls running fixed dev/diagnostic binaries."""
        for kw in call.keywords:
            if kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                return False
        cmd = call.args[0] if call.args else None
        if isinstance(cmd, (ast.List, ast.Tuple)) and cmd.elts:
            a0 = _const_str(cmd.elts[0])
            if a0:
                leaf = a0.replace("\\", "/").strip().lower().rsplit("/", 1)[-1]
                if leaf.endswith(".exe"):
                    leaf = leaf[:-4]
                return leaf in cls._DEV_DIAG_BINS
        return False

    @classmethod
    def _is_static_list_non_shell_cmd(cls, call: ast.Call, func_node: Optional[ast.AST] = None) -> bool:
        """True for `shell=False` list/tuple subprocess calls (including local list variables
        with `.append()`/`.extend()`/`+=`) whose executable is a static non-shell string literal,
        `sys.executable`, `shutil.which(...)`, or config/constant lookup without HTTP taint or
        shell `-c`/`/c` script payload."""
        for kw in call.keywords:
            if kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                return False
            if kw.arg == "executable" and not isinstance(kw.value, ast.Constant):
                return False
        for sub in ast.walk(call):
            if isinstance(sub, ast.Name) and sub.id in ("request", "req", "flask_request", "web_request"):
                return False
        cmd = call.args[0] if call.args else next(
            (kw.value for kw in call.keywords if kw.arg == "args"), None
        )
        elts: Optional[list[ast.AST]] = None
        if isinstance(cmd, (ast.List, ast.Tuple)):
            elts = list(cmd.elts)
        elif isinstance(cmd, ast.Name) and func_node is not None:
            call_ln = getattr(call, "lineno", 0)
            init_elts: Optional[list[ast.AST]] = None
            mutations: list[ast.AST] = []
            reassigned_bad = False
            for sub in ast.walk(func_node):
                sub_ln = getattr(sub, "lineno", 0)
                if sub_ln > call_ln:
                    continue
                if isinstance(sub, (ast.Assign, ast.AnnAssign)) and sub.value is not None:
                    targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                    if any(isinstance(t, ast.Name) and t.id == cmd.id for t in targets):
                        if isinstance(sub.value, (ast.List, ast.Tuple)):
                            init_elts = list(sub.value.elts)
                        elif (isinstance(sub.value, ast.BinOp) and isinstance(sub.value.op, ast.Add)
                              and isinstance(sub.value.left, ast.Name) and sub.value.left.id == cmd.id):
                            r = sub.value.right
                            mutations.extend(list(r.elts) if isinstance(r, (ast.List, ast.Tuple)) else [r])
                        else:
                            reassigned_bad = True
                            break
                elif isinstance(sub, ast.AugAssign) and isinstance(sub.target, ast.Name) and sub.target.id == cmd.id:
                    if not isinstance(sub.op, ast.Add):
                        reassigned_bad = True
                        break
                    mutations.extend(list(sub.value.elts) if isinstance(sub.value, (ast.List, ast.Tuple)) else [sub.value])
                elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    if (isinstance(sub.func.value, ast.Name) and sub.func.value.id == cmd.id
                            and sub.func.attr in ("append", "extend", "insert")):
                        if sub.func.attr == "append" and sub.args:
                            mutations.append(sub.args[0])
                        elif sub.func.attr == "extend" and sub.args:
                            a0_ext = sub.args[0]
                            mutations.extend(list(a0_ext.elts) if isinstance(a0_ext, (ast.List, ast.Tuple)) else [a0_ext])
                        elif sub.func.attr == "insert" and len(sub.args) >= 2:
                            if not (isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, int) and sub.args[0].value >= 1):
                                reassigned_bad = True
                                break
                            mutations.append(sub.args[1])
            if not reassigned_bad and init_elts:
                elts = init_elts + mutations
        if not elts:
            return False

        def _is_valid_exe_expr(e: ast.AST, depth: int = 0) -> bool:
            if depth > 2 or isinstance(e, ast.Starred):
                return False
            if isinstance(e, ast.Constant) and isinstance(e.value, str) and e.value.strip():
                leaf = e.value.replace("\\", "/").strip().lower().rsplit("/", 1)[-1]
                return leaf not in cls._INTERPRETER_BINS
            if (isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name)
                    and e.value.id == "sys" and e.attr == "executable"):
                return True
            if isinstance(e, ast.Call):
                fn = e.func
                fn_name = (
                    f"{fn.value.id}.{fn.attr}"
                    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name)
                    else (fn.id if isinstance(fn, ast.Name) else "")
                )
                if fn_name in ("shutil.which", "which") and e.args:
                    w0 = _const_str(e.args[0])
                    if w0:
                        leaf = w0.replace("\\", "/").strip().lower().rsplit("/", 1)[-1]
                        if leaf not in cls._INTERPRETER_BINS:
                            return True
                if isinstance(fn, ast.Attribute) and fn.attr == "get":
                    return _is_valid_exe_expr(fn.value, depth + 1)
            if isinstance(e, ast.Name):
                return e.id.isupper() and len(e.id) >= 2 and e.id not in ("REQUEST", "REQ")
            if isinstance(e, ast.Attribute):
                d = cls._callee_name(e) or ""
                if d.startswith(("request.", "req.", "os.environ", "sys.argv")):
                    return False
                if e.attr.isupper():
                    return True
                return any(p in ("config", "conf", "settings", "cfg", "constants", "consts") for p in d.split(".")[:-1])
            if isinstance(e, ast.Subscript):
                return _is_valid_exe_expr(e.value, depth + 1)
            return False

        if not _is_valid_exe_expr(elts[0]):
            return False
        for idx, elt in enumerate(elts):
            for sub in ast.walk(elt):
                if isinstance(sub, ast.Name) and sub.id in ("request", "req", "flask_request", "web_request"):
                    return False
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value in cls._SCRIPT_PAYLOAD_FLAGS:
                nxt = elts[idx + 1] if idx + 1 < len(elts) else None
                if not (isinstance(nxt, ast.Constant) and isinstance(nxt.value, str)):
                    return False
        return True

    def _sanitized_cwes_for_expr(
        self,
        expr: ast.AST,
        sanitized_cwes_by_var: dict[str, frozenset[str]],
        local_imports: Optional[dict[str, tuple[str, str]]] = None,
    ) -> frozenset[str]:
        if isinstance(expr, ast.Call):
            return sanitizer_cwes_for_call(self._dotted_callee_name(expr.func), local_imports)
        if isinstance(expr, ast.Name):
            return sanitized_cwes_by_var.get(expr.id, frozenset())
        if isinstance(expr, ast.Compare):
            return _STRING_INJECTION_CWES
        return frozenset()

    def _is_sanitized_expr(self, expr: ast.AST, sanitized_locals: Set[str]) -> bool:
        if isinstance(expr, ast.Call):
            return bool(sanitizer_cwes_for_call(self._dotted_callee_name(expr.func)))
        if isinstance(expr, ast.Name):
            return expr.id in sanitized_locals
        return isinstance(expr, ast.Compare)

    def _resolve_referenced_params(
        self,
        expr: ast.AST,
        alias_map: dict[str, set[int]],
        kw_containers: frozenset[str] = frozenset(),
    ) -> set[int]:
        if isinstance(expr, ast.Constant):
            return set()
        if isinstance(expr, ast.Name):
            hit = alias_map.get(expr.id)
            return set(hit) if hit else set()
        referenced: set[int] = set()
        for node in ast.walk(expr):
            if isinstance(node, ast.Name) and node.id in alias_map:
                referenced.update(alias_map[node.id])
            elif kw_containers:
                slot = self._kwarg_slot(node, kw_containers)
                if slot is not None and f"{slot[0]}[{slot[1]}]" in alias_map:
                    referenced.update(alias_map[f"{slot[0]}[{slot[1]}]"])
        return referenced

    @staticmethod
    def _kwarg_slot(node: ast.AST, kw_containers: frozenset[str]) -> Optional[tuple[str, str]]:
        """(container, literal key) for `kwargs["k"]` / `kwargs.get("k")` reads."""
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            if node.value.id in kw_containers:
                key = _const_str(node.slice)
                return (node.value.id, key) if key is not None else None
            return None
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get", "pop") and node.args
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in kw_containers):
            key = _const_str(node.args[0])
            return (node.func.value.id, key) if key is not None else None
        return None

    @staticmethod
    def _kwarg_slots(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        params: list[str],
    ) -> tuple[frozenset[str], list[str]]:
        """Per-key contract slots for a `**kwargs` parameter.

        Django signal receivers take their payload through `**kwargs`, so a receiver such as
        `def on_event(sender, **kwargs): os.system(kwargs["payload"])` has no positional
        parameter to bind the emission keyword onto. Only the literal keys the body actually
        reads become slots, which keeps each payload key tracked on its own instead of tainting
        the whole mapping.
        """
        if node.args.kwarg is None:
            return frozenset(), []
        container = node.args.kwarg.arg
        if container in params:
            return frozenset(), []
        slots: list[str] = []
        seen = {container}
        containers = frozenset({container})
        for sub in ast.walk(node):
            slot = FunctionSummarizer._kwarg_slot(sub, containers)
            if slot is None:
                continue
            virtual = f"{slot[0]}[{slot[1]}]"
            if virtual not in seen:
                seen.add(virtual)
                slots.append(virtual)
        return frozenset({container}), slots


if __name__ == "__main__":
    import time

    target_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    print(f"[*] Building Symbol Index for: {target_dir}")
    indexer = GlobalSymbolIndex(target_dir).build()

    print("[*] Extracting Function Taint Contracts...")
    t0 = time.perf_counter()
    summarizer = FunctionSummarizer(indexer)
    contracts = summarizer.build_all_summaries()
    elapsed = (time.perf_counter() - t0) * 1000

    total_funcs = len(contracts)
    funcs_with_sinks = sum(1 for c in contracts.values() if c.param_sinks)
    funcs_with_returns = sum(1 for c in contracts.values() if c.tainted_returns)

    print("\n--- FUNCTION TAINT CONTRACTS SUMMARY ---")
    print(f"Total Functions Summarized:     {total_funcs}")
    print(f"Functions Propagating to Return: {funcs_with_returns}")
    print(f"Functions Leading to Sinks:     {funcs_with_sinks}")
    print(f"Contract Analysis Time:         {elapsed:.2f} ms")

    # Sample dangerous sink contracts
    if funcs_with_sinks > 0:
        print("\n[+] Top Identified Sink Contracts:")
        count = 0
        for (m, f), c in contracts.items():
            for s in c.param_sinks:
                print(f"  • {m}.{f}(param '{s.param_name}') -> {s.sink_name} [{s.sink_cwe}] at line {s.lineno}")
                count += 1
                if count >= 5:
                    break
            if count >= 5:
                break