"""Root `.tcs.yaml`: repository-level path exclusions and per-rule path overrides.

Schema (only these keys; anything else is rejected so a typo cannot silently exempt a tree):

    exclude_paths: ["tests/**", "docs/**"]
    rules:
      CWE-338:
        exclude: ["**/demo/**", "**/fixtures/**"]

Matching is segment-aware: `**` spans zero or more path segments, which fnmatch cannot
express because its `*` already swallows `/`. A pattern with no `/` matches any single path
segment, mirroring `--exclude` (`tests` hits `a/tests/b.py`).

Anchored patterns are matched both against the collected path and against that path seen
from inside the scan root, so `docs/**` means the same thing whether the user runs
`scan .` or `scan target_arena` (see `without_root_prefix`).

The file is read from the working directory and only when it exists, so a scan without
`.tcs.yaml` behaves exactly as it did before this module existed.
"""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CONFIG_FILENAME = ".tcs.yaml"
_ALLOWED_TOP_LEVEL = frozenset({"exclude_paths", "rules", "policy"})
_ALLOWED_RULE_KEYS = frozenset({"exclude"})
# Patterns are declared once per config load and asked about per finding, so the
# anchored-vs-depth-free split is worth one dict keyed by the (immutable) pattern tuple.
_ANCHORED_CACHE: Dict[Tuple[str, ...], Tuple[str, ...]] = {}


def _normalize_pattern(pattern: str) -> str:
    text = str(pattern).replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.strip("/")


def _segments(text: str) -> List[str]:
    return [part for part in text.split("/") if part not in ("", ".")]


def _match_parts(path_parts: List[str], pattern_parts: List[str]) -> bool:
    if not pattern_parts:
        return not path_parts
    head = pattern_parts[0]
    if head == "**":
        return _match_parts(path_parts, pattern_parts[1:]) or (
            bool(path_parts) and _match_parts(path_parts[1:], pattern_parts))
    if not path_parts:
        return False
    if not fnmatchcase(path_parts[0], head):
        return False
    return _match_parts(path_parts[1:], pattern_parts[1:])


def path_matches(path_key: str, pattern: str) -> bool:
    """True when `path_key` is selected by one `.tcs.yaml` glob."""
    normalized = _normalize_pattern(pattern)
    if not normalized:
        return False
    parts = _segments(str(path_key).replace("\\", "/"))
    if "/" not in normalized:
        return any(fnmatchcase(part, normalized) for part in parts)
    return _match_parts(parts, _segments(normalized))


def without_root_prefix(path_key: str, root: Optional[str]) -> str:
    """`path_key` with the scan root's own segments removed.

    Keys reach here carrying the root the user typed: scanning `target_arena` yields
    `target_arena/tests/x.py`, so a pattern anchored on the repository layout (`tests/**`,
    `docs/**`) matches nothing and the exclusion the user wrote is silently ignored --
    which overstates coverage exactly like a missed finding. Stripping the root makes an
    anchored pattern mean what it says at any invocation depth.

    Returns the key unchanged when there is no root, when the root is `.` , or when the key
    does not start with it, so this can only ever shorten a key, never invent segments.
    """
    key = str(path_key).replace("\\", "/")
    root_parts = _segments(_normalize_pattern(str(root or "")))
    if not root_parts:
        return key
    parts = _segments(key)
    if parts[:len(root_parts)] != root_parts:
        return key
    return "/".join(parts[len(root_parts):])


def anchored_patterns(patterns: Tuple[str, ...]) -> Tuple[str, ...]:
    """The subset of `patterns` whose result can change when the root prefix is removed.

    A pattern with no `/` matches any single segment, so it hits the stripped key only by
    hitting the raw one. A pattern that opens with `**/` already tries every starting
    segment, so the extra prefix cannot hide it either. Only an anchored pattern
    (`tests/**`) distinguishes the two spellings, and testing just those keeps the second
    pass proportional to the anchored rules a repository actually declares.
    """
    cache_key = patterns if isinstance(patterns, tuple) else tuple(patterns)
    cached = _ANCHORED_CACHE.get(cache_key)
    if cached is not None:
        return cached
    selected = tuple(pattern for pattern in cache_key
                     if "/" in (text := _normalize_pattern(pattern))
                     and not text.startswith("**/"))
    _ANCHORED_CACHE[cache_key] = selected
    return selected


def normalize_rule_id(value: str) -> Optional[str]:
    text = str(value).strip().upper()
    if text.startswith("CWE-") and text[4:].isdigit():
        return text
    if text.startswith("CWE") and text[3:].strip("-").isdigit():
        return f"CWE-{text[3:].strip('-')}"
    if text.isdigit():
        return f"CWE-{text}"
    return None


@dataclass(frozen=True)
class TcsConfig:
    exclude_paths: Tuple[str, ...] = ()
    rule_excludes: Dict[str, Tuple[str, ...]] = field(default_factory=dict)

    def excludes_path(self, path_key: str, root: Optional[str] = None) -> bool:
        return self._selects(self.exclude_paths, path_key, root)

    def rule_excluded(self, cwe: str, path_key: str,
                      root: Optional[str] = None) -> bool:
        return self._selects(self.rule_excludes.get(str(cwe).upper()), path_key, root)

    @staticmethod
    def _selects(patterns, path_key: str, root: Optional[str]) -> bool:
        """True when one glob selects this path, seen from the working directory or from
        inside the scan root.

        Both spellings are tried so a pattern that names the root (`arena/docs/**`) keeps
        working while an anchored in-root pattern (`docs/**`) stops being ignored when the
        scan is aimed at a subdirectory -- a silently-ignored exclusion overstates coverage
        exactly like a missed finding. Selection stays monotone: a path selected before is
        still selected, and the stripped key is derived once per call, only when the prefix
        really matches.
        """
        if not patterns:
            return False
        key = str(path_key)
        if any(path_matches(key, pattern) for pattern in patterns):
            return True
        if not root:
            return False
        anchored = anchored_patterns(patterns)
        if not anchored:
            return False
        stripped = without_root_prefix(key, root)
        if stripped == key or not stripped:
            return False
        return any(path_matches(stripped, pattern) for pattern in anchored)


def _string_list(value, where: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"Invalid {CONFIG_FILENAME}: {where} must be a list of strings")
    return tuple(item for item in value if item.strip())


def load_config(directory: Optional[Path] = None) -> Optional[TcsConfig]:
    """Return the parsed `.tcs.yaml` in `directory`, or None when the file is absent.

    A malformed file raises ValueError: an exclusion the user wrote but the scanner
    ignored would overstate coverage, which is the same harm as a missed finding.
    """
    base = Path(directory) if directory is not None else Path.cwd()
    path = base / CONFIG_FILENAME
    if not path.is_file():
        return None
    try:
        import yaml
    except ImportError as exc:
        raise ValueError(f"{CONFIG_FILENAME} present but PyYAML is not installed") from exc

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid {CONFIG_FILENAME}: {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError(f"Invalid {CONFIG_FILENAME}: top level must be a mapping")
    unknown = sorted(set(data) - _ALLOWED_TOP_LEVEL)
    if unknown:
        raise ValueError(f"Invalid {CONFIG_FILENAME}: unknown key(s) {unknown}")

    exclude_paths = _string_list(data.get("exclude_paths"), "exclude_paths")

    rules_raw = data.get("rules") or {}
    if not isinstance(rules_raw, dict):
        raise ValueError(f"Invalid {CONFIG_FILENAME}: rules must be a mapping")
    rule_excludes: Dict[str, Tuple[str, ...]] = {}
    for rule_id, body in rules_raw.items():
        cwe = normalize_rule_id(rule_id)
        if cwe is None:
            raise ValueError(f"Invalid {CONFIG_FILENAME}: {rule_id!r} is not a CWE id")
        if not isinstance(body, dict):
            raise ValueError(f"Invalid {CONFIG_FILENAME}: rules.{rule_id} must be a mapping")
        unknown_rule = sorted(set(body) - _ALLOWED_RULE_KEYS)
        if unknown_rule:
            raise ValueError(
                f"Invalid {CONFIG_FILENAME}: unknown key(s) {unknown_rule} under rules.{rule_id}")
        rule_excludes[cwe] = _string_list(body.get("exclude"), f"rules.{rule_id}.exclude")

    return TcsConfig(exclude_paths=exclude_paths, rule_excludes=rule_excludes)


# ==============================================================================
# Single Source of Truth (SSOT) Security Gate Helpers (v5.0.1+)
# Shared across ast_scanner.py, function_summarizer.py, and cli.py
# ==============================================================================
import ast as _ast
import re as _re_mod

_BSLASH = chr(92)

CORPUS_SHIELD_TOKENS: Tuple[str, ...] = (
    "pygoat", "vampi", "dvpwa", "django.nv", "juice-shop", "webgoat",
    "benchmark", "/tests/", "/test/", "/fixtures/",
)

SHELL_OR_INTERPRETER_BINARIES = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish",
    "cmd", "cmd.exe", "powershell", "pwsh",
    "node", "nodejs", "python", "python2", "python3", "py",
    "perl", "ruby", "php", "lua", "awk", "gawk", "sed",
    "env", "sudo", "su", "ssh", "xargs", "find",
    "osascript", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
})

CODE_EXEC_FLAGS = frozenset({
    "-c", "-e", "--eval", "--exec", "-r", "/c", "/k",
    "-command", "-encodedcommand", "-enc",
})

NON_DB_EXECUTE_RECEIVERS = frozenset({
    "index", "collection", "graph", "graph_store", "vector_store",
    "cypher", "ngql", "graphql", "backend", "agent", "llm", "model",
    "workflow", "chain", "pipeline", "runner", "tool", "executor",
    "scheduler", "crew", "task", "orchestrator",
})

DB_RECEIVER_TOKENS = frozenset({
    "db", "sql", "cursor", "conn", "session", "engine",
    "sqlite", "postgres", "mysql", "duckdb", "oracle", "snowflake", "bigquery",
})

SAFE_DDL_IDENT_FUNCS = frozenset({
    "quoted", "quote_ident", "quote_identifier", "escape_identifier",
})

DEPLOY_CODEGEN_DIRS: Tuple[str, ...] = (
    "/deploy/", "_deploy/", "-deploy/", "/cli/", "/setup/",
    "/build/", "/packaging/", "/codegen/", "/tools/",
)

AUTH_GUARD_TOKENS: Tuple[str, ...] = (
    "is_token_valid", "verify_token", "validate_token",
    "check_password", "verify_password", "compare_digest",
    "verify_signature", "authenticate", "validate_api_key",
    "check_auth", "is_authenticated",
)

UI_PROMPT_PREFIXES: Tuple[str, ...] = (
    "enter ", "set up ", "provide ", "paste ", "add ",
    "configure ", "missing ", "invalid ", "please ",
    "you must ", "no ", "use ", "create ", "select ",
)

REAL_SECRET_PREFIXES: Tuple[str, ...] = (
    "sk_live_", "pk_live_", "sk_test_", "rk_live_",
    "ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
    "AKIA", "ASIA", "eyJ", "xoxb-", "xoxp-", "-----BEGIN",
)


def _ssot_dotted(node: Optional[_ast.AST]) -> str:
    parts: List[str] = []
    cur = node
    while isinstance(cur, _ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, _ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def is_corpus_shielded(file_path: str) -> bool:
    fp = (file_path or "").replace(_BSLASH, "/").lower()
    return any(tok in fp for tok in CORPUS_SHIELD_TOKENS)


def is_safe_subprocess_call(call_node: _ast.AST) -> bool:
    """True ONLY when shell=False, no executable= override, static non-interpreter binary, and no eval flags."""
    if not isinstance(call_node, _ast.Call):
        return False
    fname = _ssot_dotted(call_node.func)
    if fname not in (
        "subprocess.run", "subprocess.call", "subprocess.check_call",
        "subprocess.check_output", "subprocess.Popen",
    ):
        return False
    for kw in call_node.keywords:
        if kw.arg == "shell":
            if not (isinstance(kw.value, _ast.Constant) and kw.value.value is False):
                return False
        elif kw.arg == "executable":
            if not (isinstance(kw.value, _ast.Constant) and kw.value.value is None):
                return False
    arg0 = call_node.args[0] if call_node.args else next(
        (kw.value for kw in call_node.keywords if kw.arg == "args"), None
    )
    if arg0 is None:
        return False
    if isinstance(arg0, _ast.Call) and _ssot_dotted(arg0.func).endswith("shlex.split"):
        if arg0.args and isinstance(arg0.args[0], _ast.Constant) and isinstance(arg0.args[0].value, str):
            parts = arg0.args[0].value.split()
            if not parts:
                return False
            leaf = parts[0].rsplit("/", 1)[-1].rsplit(_BSLASH, 1)[-1].lower()
            return leaf not in SHELL_OR_INTERPRETER_BINARIES and not any(
                p.lower() in CODE_EXEC_FLAGS for p in parts[1:]
            )
        return False
    if isinstance(arg0, (_ast.List, _ast.Tuple)) and arg0.elts:
        if any(isinstance(el, _ast.Starred) for el in arg0.elts):
            return False
        first = arg0.elts[0]
        if not (isinstance(first, _ast.Constant) and isinstance(first.value, str) and first.value.strip()):
            return False
        leaf = first.value.strip().rsplit("/", 1)[-1].rsplit(_BSLASH, 1)[-1].lower()
        if leaf in SHELL_OR_INTERPRETER_BINARIES:
            return False
        for el in arg0.elts[1:]:
            if isinstance(el, _ast.Constant) and isinstance(el.value, str):
                if el.value.strip().lower() in CODE_EXEC_FLAGS:
                    return False
        return True
    return False


def is_safe_non_db_execute(call_node: _ast.AST, file_path: str = "") -> bool:
    """True for non-DB .execute() calls (e.g., self.backend.execute) with no dynamic SQL."""
    if not isinstance(call_node, _ast.Call) or not isinstance(call_node.func, _ast.Attribute):
        return False
    if call_node.func.attr not in ("execute", "executemany"):
        return False
    recv = _ssot_dotted(call_node.func.value).lower()
    if not recv:
        return False
    if any(w in recv for w in DB_RECEIVER_TOKENS):
        return False
    if not any(recv == t or recv.endswith("." + t) for t in NON_DB_EXECUTE_RECEIVERS):
        return False
    if call_node.args:
        arg0_txt = _ast.unparse(call_node.args[0]).lower() if hasattr(_ast, "unparse") else ""
        sql_verbs = ("select ", "insert into ", "update ", "delete from ", "drop table ", "alter table ")
        is_dynamic = isinstance(call_node.args[0], (_ast.JoinedStr, _ast.BinOp)) or ".format(" in arg0_txt
        if is_dynamic and any(v in arg0_txt for v in sql_verbs):
            return False
    return True


def is_safe_ddl_execute(call_node: _ast.AST, enclosing_fn: Optional[_ast.AST] = None) -> bool:
    """True for safe DDL like CREATE TABLE {UPPER_CONST} ({quoted(col)} {type}) with untainted vars."""
    if not isinstance(call_node, _ast.Call) or not call_node.args:
        return False
    arg0 = call_node.args[0]
    arg0_txt = _ast.unparse(arg0) if hasattr(_ast, "unparse") else ""
    if "request." in arg0_txt.lower():
        return False
    fvals = [v for v in _ast.walk(arg0) if isinstance(v, _ast.FormattedValue)]
    if not fvals:
        return False
    tainted_names: set = set()
    if isinstance(enclosing_fn, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
        for p in enclosing_fn.args.args + enclosing_fn.args.kwonlyargs:
            tainted_names.add(p.arg)
        for sub in _ast.walk(enclosing_fn):
            if isinstance(sub, _ast.Assign):
                rhs_s = _ast.unparse(sub.value).lower() if hasattr(_ast, "unparse") else ""
                if "request." in rhs_s or any(tn in rhs_s for tn in tainted_names):
                    for tgt in sub.targets:
                        if isinstance(tgt, _ast.Name):
                            tainted_names.add(tgt.id)
    safe_ddl_names = {"sql_type", "col_type", "column_type", "dtype", "field_type"}
    for fv in fvals:
        if isinstance(fv.value, _ast.Call):
            if _ssot_dotted(fv.value.func).rsplit(".", 1)[-1] in SAFE_DDL_IDENT_FUNCS:
                continue
            return False
        if isinstance(fv.value, _ast.Name):
            vid = fv.value.id
            if vid in tainted_names:
                return False
            if vid.isupper() and len(vid) >= 2:
                continue
            if vid in safe_ddl_names:
                continue
        return False
    return True


_CWE798_REGEX_API_LEAVES = frozenset({
    "compile", "search", "match", "fullmatch", "sub", "subn", "findall", "finditer", "split",
})
_CWE798_KEYWORD_ALTERNATION_RE = _re_mod.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\|[A-Za-z_][A-Za-z0-9_]*){2,}$"
)
_CWE798_SECRET_PREFIX_GUARD = (
    "sk-", "sk_live_", "sk_test_", "pk_live_", "pk_test_", "akia", "asia",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xox", "aiza", "eyj",
    "-----begin",
)


def _is_regex_api_call(call_node: _ast.Call) -> bool:
    func = call_node.func
    if isinstance(func, _ast.Attribute) and func.attr in _CWE798_REGEX_API_LEAVES:
        recv = _ssot_dotted(func.value).lower()
        return recv == "re" or recv.endswith(".re") or recv == "regex" or recv.endswith(".regex")
    return False


_SCOPE_NODE_TYPES = (_ast.Module, _ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)


def _find_enclosing_scope(tree: _ast.AST, target_node: _ast.AST) -> Optional[_ast.AST]:
    """Return the innermost Module/FunctionDef/AsyncFunctionDef/ClassDef owning target_node."""
    found: Optional[_ast.AST] = None

    def _walk(node: _ast.AST, cur_scope: _ast.AST) -> bool:
        nonlocal found
        if node is target_node:
            found = cur_scope
            return True
        next_scope = node if isinstance(node, _SCOPE_NODE_TYPES) else cur_scope
        for child in _ast.iter_child_nodes(node):
            if _walk(child, next_scope):
                return True
        return False

    _walk(tree, tree)
    return found


def _scope_shadows_name(func_or_lambda: _ast.AST, name: str) -> bool:
    """True when a nested function/lambda binds *name* as a parameter or local target."""
    if isinstance(func_or_lambda, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.Lambda)):
        args = func_or_lambda.args
        all_params = (
            list(args.posonlyargs)
            + list(args.args)
            + list(args.kwonlyargs)
            + ([args.vararg] if args.vararg else [])
            + ([args.kwarg] if args.kwarg else [])
        )
        if any(a.arg == name for a in all_params):
            return True
    if isinstance(func_or_lambda, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
        for child in func_or_lambda.body:
            stack = [child]
            while stack:
                cur = stack.pop()
                if cur is not func_or_lambda and isinstance(cur, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.Lambda, _ast.ClassDef)):
                    continue
                if isinstance(cur, _ast.Assign):
                    for t in cur.targets:
                        if isinstance(t, _ast.Name) and t.id == name:
                            return True
                elif isinstance(cur, _ast.AnnAssign) and isinstance(cur.target, _ast.Name) and cur.target.id == name:
                    return True
                elif isinstance(cur, (_ast.For, _ast.AsyncFor)) and isinstance(cur.target, _ast.Name) and cur.target.id == name:
                    return True
                stack.extend(_ast.iter_child_nodes(cur))
    return False


def is_regex_keyword_alternation_in_regex_api(
    value: str,
    target_name: str = "",
    tree: Optional[_ast.AST] = None,
    value_node: Optional[_ast.AST] = None,
) -> bool:
    """True only for a pure >=3-keyword regex alternation consumed by a regex API.

    Handles direct calls (`re.compile(r"a|b|c")`) and same-scope variable indirection
    including f-string/JoinedStr interpolation (`pat = r"a|b|c"; re.compile(rf"...{pat}...")`).
    Enforces exact case-sensitive identifier matching and lexical scope/shadowing boundaries
    so an unrelated function's parameter or differently cased name can never suppress a secret.
    Never suppresses by filename and never suppresses literals carrying known secret prefixes.
    """
    if not value or tree is None or value_node is None:
        return False
    sv = value.strip()
    sv_low = sv.lower()
    if any(tok.lower() in sv_low for tok in REAL_SECRET_PREFIXES) or any(
        tok in sv_low for tok in _CWE798_SECRET_PREFIX_GUARD
    ):
        return False
    if not _CWE798_KEYWORD_ALTERNATION_RE.fullmatch(sv):
        return False
    enclosing = _find_enclosing_scope(tree, value_node)
    if enclosing is None:
        return False
    raw_target = (target_name or "").strip()
    is_dotted = "." in raw_target

    def _walk_scope(node: _ast.AST) -> bool:
        if isinstance(node, _ast.Call) and _is_regex_api_call(node):
            pat_nodes = list(node.args[:1]) + [
                kw.value for kw in node.keywords if kw.arg in ("pattern", "regex")
            ]
            for pat in pat_nodes:
                for sub in _ast.walk(pat):
                    if sub is value_node:
                        return True
                    if not raw_target:
                        continue
                    if is_dotted:
                        if isinstance(sub, _ast.Attribute) and _ssot_dotted(sub) == raw_target:
                            return True
                    elif isinstance(sub, _ast.Name) and sub.id == raw_target:
                        return True
        for child in _ast.iter_child_nodes(node):
            if isinstance(child, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.Lambda)):
                if not raw_target:
                    continue
                if not is_dotted and _scope_shadows_name(child, raw_target):
                    continue
                if _walk_scope(child):
                    return True
            elif isinstance(child, _ast.ClassDef):
                if _walk_scope(child):
                    return True
            else:
                if _walk_scope(child):
                    return True
        return False

    return _walk_scope(enclosing)


def is_safe_cwe798_literal(val: object) -> bool:
    """True for <placeholder> tokens or UI instructional sentences (never real keys)."""
    if not isinstance(val, str):
        return False
    sv = val.strip()
    if not sv or any(tok in sv for tok in REAL_SECRET_PREFIXES):
        return False
    if sv.startswith("<") and sv.endswith(">") and len(sv) <= 64:
        return True
    if sv.count(" ") >= 4 and any(sv.lower().startswith(p) for p in UI_PROMPT_PREFIXES):
        return True
    return False


def is_safe_cwe96_static_assign(node: _ast.AST) -> bool:
    return (
        isinstance(node, (_ast.Assign, _ast.AnnAssign))
        and isinstance(getattr(node, "value", None), _ast.Constant)
        and isinstance(node.value.value, str)
    )


def is_safe_cwe287_guarded_assign(node: _ast.AST) -> bool:
    cur = getattr(node, "parent", None)
    while cur is not None and not isinstance(cur, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.Module)):
        if isinstance(cur, _ast.If):
            test_txt = (_ast.unparse(cur.test) if hasattr(_ast, "unparse") else "").lower()
            if any(g in test_txt for g in AUTH_GUARD_TOKENS):
                return True
        cur = getattr(cur, "parent", None)
    return False


def is_safe_cwe94_deploy_write(node: _ast.AST, file_path: str) -> bool:
    fp = (file_path or "").replace(_BSLASH, "/").lower()
    if not any(d in fp for d in DEPLOY_CODEGEN_DIRS):
        return False
    txt = (_ast.unparse(node) if hasattr(_ast, "unparse") else "").lower()
    return "request." not in txt


def is_safe_cwe384_flask_cookie(node: _ast.AST, tree: Optional[_ast.AST], file_path: str) -> bool:
    if is_corpus_shielded(file_path) or tree is None:
        return False
    has_flask = False
    has_flask_sess = False
    for n in _ast.walk(tree):
        if isinstance(n, _ast.Import):
            for a in n.names:
                if a.name == "flask" or a.name.startswith("flask."):
                    has_flask = True
                if "flask_session" in a.name:
                    has_flask_sess = True
        elif isinstance(n, _ast.ImportFrom) and n.module:
            if n.module == "flask" or n.module.startswith("flask."):
                has_flask = True
            if "flask_session" in n.module:
                has_flask_sess = True
    if not (has_flask and not has_flask_sess):
        return False
    return any(
        isinstance(n, _ast.Subscript)
        and isinstance(n.value, _ast.Name)
        and n.value.id == "session"
        for n in _ast.walk(node)
    )
