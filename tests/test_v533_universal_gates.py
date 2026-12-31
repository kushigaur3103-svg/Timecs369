import ast
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import cli
import iac_auditor
from ast_scanner import TaintTracker
from function_summarizer import FunctionSummarizer
from scanners.secret_scanner import audit_secret_files
from secret_scanner import scan_text
from symbol_indexer import GlobalSymbolIndex
from tcs.analysis.def_use import KNOWN_SANITIZERS as DEF_USE_SANITIZERS
from tcs.analysis.function_contracts import CONTRACT_SANITIZERS


def _line_of(src: str, marker: str) -> int:
    for idx, line in enumerate(src.splitlines(), start=1):
        if marker in line:
            return idx
    raise AssertionError(f"Marker not found: {marker}")


def _sink_pairs_multi(file_map: dict):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        loaded = {}
        for rel, content in file_map.items():
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
            loaded[str(fp)] = content
        tracker = TaintTracker(files=loaded, audit_all=False)
        _sources, sinks, _edges = tracker.analyze()
        return {(Path(s.location.file).name, s.location.line_start, s.metadata.get("cwe")) for s in sinks}


class TestV533UniversalGates(unittest.TestCase):
    def test_path_normalization_not_treated_as_cwe22_sanitizer(self):
        for name in ("os.path.abspath", "os.path.realpath", "pathlib.Path.resolve"):
            self.assertNotIn(name, DEF_USE_SANITIZERS)
            self.assertNotIn(name, CONTRACT_SANITIZERS)
        self.assertIn("shlex.quote", DEF_USE_SANITIZERS)
        self.assertIn("html.escape", CONTRACT_SANITIZERS)

    def test_iac_entrypoint_drop_rejects_double_zero_and_quoted_root(self):
        df_ep = (
            "FROM python:3.12-slim\n"
            "COPY entrypoint.sh /usr/local/bin/entrypoint.sh\n"
            'ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]\n'
            'CMD ["python", "app.py"]\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dfp = root / "Dockerfile"
            ep = root / "entrypoint.sh"
            dfp.write_text(df_ep, encoding="utf-8")

            for bad_cmd in (
                'exec gosu 00 "$@"',
                'exec gosu "root" "$@"',
                "exec su-exec '0' \"$@\"",
                'exec s6-setuidgid 00 "$@"',
                'exec chpst -u "00" "$@"',
            ):
                ep.write_text(f"#!/bin/sh\n{bad_cmd}\n", encoding="utf-8")
                res = iac_auditor.audit_dockerfile(str(dfp), df_ep, audit_all=False)
                self.assertEqual([f["confidence"] for f in res if f["cwe"] == "CWE-250"], ["HIGH"], bad_cmd)

            ep.write_text('#!/bin/sh\nexec gosu appuser "$@"\n', encoding="utf-8")
            res_ok = iac_auditor.audit_dockerfile(str(dfp), df_ep, audit_all=False)
            self.assertEqual([f["confidence"] for f in res_ok if f["cwe"] == "CWE-250"], ["LOW"])

    def test_secret_scanner_pem_doc_placeholder_vs_real_key(self):
        doc_json = '{"example": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"}'
        self.assertEqual(scan_text(doc_json, "openapi.json"), [])

        doc_unclosed = '{"private_key": "-----BEGIN PRIVATE KEY-----\\n...\\n"}'
        self.assertEqual(scan_text(doc_unclosed, "openapi.json"), [])

        real_single = '{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\\n..."}'
        self.assertEqual(len(scan_text(real_single, "config.json")), 1)

        real_multi = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n"
        self.assertEqual(len(scan_text(real_multi, "server.key")), 1)

        # Multi-line `# ...` comment header followed by real body line MUST stay loud.
        real_comment_multi = (
            "-----BEGIN PRIVATE KEY----- # ...\n"
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n"
            "-----END PRIVATE KEY-----\n"
        )
        self.assertEqual(len(scan_text(real_comment_multi, "server.py")), 1)

        # Placeholder followed by a real key on the same JSON line must still report the real key.
        placeholder_then_real = (
            '{"doc": "-----BEGIN PRIVATE KEY-----\\n...\\n", '
            '"real": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\\n-----END PRIVATE KEY-----"}'
        )
        self.assertEqual(len(scan_text(placeholder_then_real, "mixed.json")), 1)

    def test_cli_confidence_truth_gate(self):
        def mk_sink(cat="SQL_INJECTION"):
            return SimpleNamespace(metadata={"sink_type": cat, "category": cat})

        pg_real = SimpleNamespace(nodes=[object()])
        src_real = SimpleNamespace(symbol="request.args")
        src_gen = SimpleNamespace(symbol="USER_INPUT")
        sources = {"SRC-1": src_real, "GEN-1": src_gen}

        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="S", proof_graph=pg_real), mk_sink(), sources),
            ("HIGH", "TAINT_PROOF"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="SRC-1", proof_graph=None), mk_sink(), sources),
            ("HIGH", "TAINT_PROOF"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="INSECURE_CONFIGURATION", proof_graph=None), mk_sink("SSL"), sources),
            ("HIGH", "CONTEXT_FREE"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="HARDCODED_CREDENTIAL_LEAK", proof_graph=None), mk_sink("HARDCODED_CREDENTIALS"), sources),
            ("HIGH", "CONTEXT_FREE"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="SENSITIVE_DATA_LOGGING", proof_graph=None), mk_sink("SENSITIVE_DATA_LOGGING"), sources),
            ("HIGH", "CONTEXT_FREE"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="OS_COMMAND_EXECUTION", proof_graph=None), mk_sink("COMMAND"), sources),
            ("MEDIUM", "SYNTHETIC_PATTERN"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="SQL_INJECTION_VULNERABILITY", proof_graph=None), mk_sink("SQL_INJECTION"), sources),
            ("MEDIUM", "SYNTHETIC_PATTERN"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="GEN-1", proof_graph=None), mk_sink(), sources),
            ("MEDIUM", "SYNTHETIC_PATTERN"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id="S", proof_graph=None), mk_sink("TIMING_ATTACK"), sources),
            ("LOW", "HEURISTIC_LOW"),
        )
        self.assertEqual(
            cli._classify_finding_confidence(SimpleNamespace(kind="POTENTIAL_DATA_FLOW", source_id="SRC-1", proof_graph=pg_real), mk_sink(), sources),
            ("MEDIUM", "POTENTIAL"),
        )

    def test_cwe89_augassign_fn_fix_and_where_param_builders(self):
        src = "\n".join([
            "from sqlalchemy import text",
            "def tp_augassign_sqli(conn, user_part):",
            "    where = '1=1'",
            "    where += user_part",
            "    conn.execute(text(f'SELECT * FROM t WHERE {where}'))  # TP_AUG",
            "def _in_sources(column, ids):",
            "    names = [f's{i}' for i in range(len(ids))]",
            "    return f\"{column} IN ({', '.join(':' + n for n in names)})\", dict(zip(names, ids))",
            "def fp_builders(conn, app_name, outside, ids):",
            "    conditions, params = [], {}",
            "    if app_name:",
            "        conditions.append('app_name = :app_name')",
            "        params['app_name'] = app_name",
            "    where = (' WHERE ' + ' AND '.join(conditions)) if conditions else ''",
            "    keys = {f'out{i}': n for i, n in enumerate(outside)}",
            "    where += (' AND ' if where else ' WHERE ') + f\"app_name NOT IN ({', '.join(':' + k for k in keys)})\"",
            "    sources, p2 = _in_sources('c.source_id', ids)",
            "    conn.execute(text(f'SELECT id FROM t{where} AND {sources}'), {**params, **keys, **p2})  # FP_BUILD",
            "def tp_bad_append(conn, raw_cond):",
            "    conditions = []",
            "    conditions.append(raw_cond)",
            "    where = ' WHERE ' + ' AND '.join(conditions)",
            "    conn.execute(text(f'SELECT id FROM t{where}'))  # TP_APPEND",
            "def tp_bad_dictcomp(conn, user_dict):",
            "    keys = {k: v for k, v in user_dict.items()}",
            "    conn.execute(text(f\"SELECT id FROM t WHERE a IN ({', '.join(':' + k for k in keys)})\"))  # TP_DICT",
            "def tp_bad_helper_col(conn, user_col, ids):",
            "    sources, p2 = _in_sources(user_col, ids)",
            "    conn.execute(text(f'SELECT id FROM t WHERE {sources}'), p2)  # TP_COL",
        ])
        pairs = _sink_pairs_multi({"app.py": src})
        self.assertIn(("app.py", _line_of(src, "TP_AUG"), "CWE-89"), pairs)
        self.assertIn(("app.py", _line_of(src, "TP_APPEND"), "CWE-89"), pairs)
        self.assertIn(("app.py", _line_of(src, "TP_DICT"), "CWE-89"), pairs)
        self.assertIn(("app.py", _line_of(src, "TP_COL"), "CWE-89"), pairs)
        self.assertNotIn(("app.py", _line_of(src, "FP_BUILD"), "CWE-89"), pairs)

    def test_cwe89_cross_module_constants_and_allowlist_guard(self):
        consts = "\n".join([
            "from sqlalchemy import text",
            "UNKNOWN_ERR = 'unknown_err'",
            "ACTIVE_PRED = text(\"state = 'active'\")",
            "def safe_tbl(gid: int) -> str:",
            "    if type(gid) is not int or gid < 1:",
            "        raise ValueError('bad')",
            "    return f'code_gen_{gid}'",
        ])
        svc = "\n".join([
            "from sqlalchemy import text",
            "import consts",
            "from consts import UNKNOWN_ERR, ACTIVE_PRED",
            "def fp_cross_mod(conn):",
            "    conn.execute(text(f\"SELECT * FROM t WHERE {ACTIVE_PRED.text} AND err = '{UNKNOWN_ERR}'\"))  # FP_XMOD",
            "def fp_allowlist(conn, gen, vid):",
            "    name = gen.tbl",
            "    if name not in {consts.safe_tbl(gen.id)}:",
            "        return",
            "    conn.execute(text(f'DELETE FROM {name} WHERE id = :id'), {'id': vid})  # FP_ALLOW",
            "def tp_reassigned(conn, gen, evil, vid):",
            "    name = gen.tbl",
            "    if name not in {consts.safe_tbl(gen.id)}:",
            "        return",
            "    name = evil",
            "    conn.execute(text(f'DELETE FROM {name} WHERE id = :id'), {'id': vid})  # TP_REASS",
            "def tp_nested_guard(conn, flag, gen, vid):",
            "    name = gen.tbl",
            "    if flag:",
            "        if name not in {consts.safe_tbl(gen.id)}:",
            "            return",
            "    conn.execute(text(f'DELETE FROM {name} WHERE id = :id'), {'id': vid})  # TP_NEST",
        ])
        pairs = _sink_pairs_multi({"consts.py": consts, "svc.py": svc})
        self.assertNotIn(("svc.py", _line_of(svc, "FP_XMOD"), "CWE-89"), pairs)
        self.assertNotIn(("svc.py", _line_of(svc, "FP_ALLOW"), "CWE-89"), pairs)
        self.assertIn(("svc.py", _line_of(svc, "TP_REASS"), "CWE-89"), pairs)
        self.assertIn(("svc.py", _line_of(svc, "TP_NEST"), "CWE-89"), pairs)

    def test_cwe89_taint_proof_and_no_duplicate_text_edge(self):
        src = "\n".join([
            "from flask import Flask, request",
            "from sqlalchemy import text",
            "app = Flask(__name__)",
            "@app.get('/u')",
            "def tp_req(conn):",
            "    uid = request.args['id']",
            "    conn.execute(text(f'SELECT * FROM users WHERE id = {uid}'))  # TP_REQ",
            "def tp_param(conn, tbl):",
            "    conn.execute(text(f'SELECT * FROM {tbl}'))  # TP_PARAM",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "app.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _sources, _sinks, edges = tr.analyze()
            findings = cli._findings_for(tr, edges)
        by_line = {f["line"]: f for f in findings if f["cwe"] == "CWE-89"}
        ln_req = _line_of(src, "TP_REQ")
        ln_param = _line_of(src, "TP_PARAM")
        self.assertIn(ln_req, by_line)
        self.assertEqual((by_line[ln_req]["confidence"], by_line[ln_req]["proof_kind"]), ("HIGH", "TAINT_PROOF"))
        self.assertTrue(by_line[ln_req].get("proof_graph", {}).get("nodes"))
        self.assertIn(ln_param, by_line)
        self.assertEqual((by_line[ln_param]["confidence"], by_line[ln_param]["proof_kind"]), ("MEDIUM", "SYNTHETIC_PATTERN"))
        # Ensure conn.execute(text(...)) on one line emits a single CWE-89 edge (no duplicate).
        sinks_by_id = {s.id: s for s in tr.sinks}
        param_edges = [
            e for e in edges
            if sinks_by_id.get(e.target_id) and sinks_by_id[e.target_id].location.line_start == ln_param
        ]
        self.assertEqual(len(param_edges), 1)

    def test_function_summarizer_exact_leaf_sanitizer_match(self):
        src = "\n".join([
            "def unquote(x): return x",
            "def unescape(x): return x",
            "def print_sql(x): return x",
            "def internal_query(x): return x",
            "def silent_exec(x): return x",
            "def quote(x): return x",
            "class HtmlHelper:",
            "    @staticmethod",
            "    def escape(x): return x",
        ])
        tree = ast.parse(src)
        with tempfile.TemporaryDirectory() as tmp:
            summarizer = FunctionSummarizer(GlobalSymbolIndex(tmp))
            summarizer.summarize_module("m", "m.py", tree)
        for fn_name in ("unquote", "unescape", "print_sql", "internal_query", "silent_exec"):
            self.assertFalse(summarizer.summaries[("m", fn_name)].is_sanitizer, fn_name)
        self.assertTrue(summarizer.summaries[("m", "quote")].is_sanitizer)
        self.assertTrue(summarizer.summaries[("m", "HtmlHelper.escape")].is_sanitizer)

    def test_cli_audit_secret_files_pem_placeholder_vs_real_key(self):
        doc_no_word = '{"example": "-----BEGIN PRIVATE KEY-----\\n...\\n"}'
        self.assertEqual(audit_secret_files({"static/openapi.json": doc_no_word}), [])

        doc_unicode_ellipsis = '{"example": "-----BEGIN RSA PRIVATE KEY-----\\n\u2026\\n-----END RSA PRIVATE KEY-----"}'
        self.assertEqual(audit_secret_files({"static/openapi.json": doc_unicode_ellipsis}), [])

        real_with_ellipsis = '{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\\n..."}'
        self.assertEqual(len(audit_secret_files({"config.json": real_with_ellipsis})), 1)

        placeholder_then_real = (
            '{"doc": "-----BEGIN PRIVATE KEY-----\\n...\\n", '
            '"real": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\\n-----END PRIVATE KEY-----"}'
        )
        self.assertEqual(len(audit_secret_files({"mixed.json": placeholder_then_real})), 1)

        real_multi = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n"
        self.assertEqual(len(audit_secret_files({"config.yaml": f"key: |\n  {real_multi}"})), 1)

        # Multi-line key whose header line carries a comment with ellipsis MUST stay loud.
        real_header_comment = (
            "key: |\n"
            "  -----BEGIN PRIVATE KEY----- # ... old\n"
            "  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n"
            "  -----END PRIVATE KEY-----\n"
        )
        self.assertEqual(len(audit_secret_files({"config.yaml": real_header_comment})), 1)

    def test_cwe89_prefix_mismatch_enum_tuple_predicate_fp_vs_tp(self):
        models = "\n".join([
            "from enum import Enum",
            "from sqlalchemy import text",
            "class JobState(Enum):",
            "    QUEUED = 'queued'",
            "    RUNNING = 'running'",
            "ACTIVE_STATES = (JobState.QUEUED, JobState.RUNNING)",
            "ACTIVE_PRED = text('state IN (' + ', '.join(f\"'{s.name}'\" for s in ACTIVE_STATES) + ')')",
            "BAD_ITEMS = [JobState.QUEUED, get_dynamic()]",
            "BAD_PRED = text('state IN (' + ', '.join(f\"'{s.name}'\" for s in BAD_ITEMS) + ')')",
        ])
        svc = "\n".join([
            "from sqlalchemy import text",
            "from app.db.models.jobs import ACTIVE_PRED, BAD_PRED",
            "def fp_enum_pred(conn):",
            "    a = ACTIVE_PRED.text",
            "    conn.execute(text(f'SELECT * FROM jobs WHERE {a}'))  # FP_ENUM",
            "def tp_bad_pred(conn):",
            "    b = BAD_PRED.text",
            "    conn.execute(text(f'SELECT * FROM jobs WHERE {b}'))  # TP_BAD",
        ])
        pairs = _sink_pairs_multi({
            "backend/app/db/models/jobs.py": models,
            "backend/app/modules/jobs/summary.py": svc,
        })
        self.assertNotIn(("summary.py", _line_of(svc, "FP_ENUM"), "CWE-89"), pairs)
        self.assertIn(("summary.py", _line_of(svc, "TP_BAD"), "CWE-89"), pairs)

    def test_c89_import_origins_blocks_evil_vendor_suffix_collision(self):
        local_mod = "from sqlalchemy import text\nSAFE_PRED = text(\"state = 'ok'\")\n"
        evil_svc = (
            "from sqlalchemy import text\n"
            "from evil_vendor.db.models.printing import SAFE_PRED\n"
            "def tp_evil(conn):\n"
            "    p = SAFE_PRED.text\n"
            "    conn.execute(text(f'SELECT * FROM t WHERE {p}'))  # TP_EVIL\n"
        )
        good_svc = (
            "from sqlalchemy import text\n"
            "from app.db.models.printing import SAFE_PRED\n"
            "def fp_good(conn):\n"
            "    p = SAFE_PRED.text\n"
            "    conn.execute(text(f'SELECT * FROM t WHERE {p}'))  # FP_GOOD\n"
        )
        pairs_evil = _sink_pairs_multi({
            "db/models/printing.py": local_mod,
            "svc.py": evil_svc,
        })
        self.assertIn(("svc.py", _line_of(evil_svc, "TP_EVIL"), "CWE-89"), pairs_evil)

        pairs_good = _sink_pairs_multi({
            "backend/app/db/models/printing.py": local_mod,
            "backend/app/modules/svc.py": good_svc,
        })
        self.assertNotIn(("svc.py", _line_of(good_svc, "FP_GOOD"), "CWE-89"), pairs_good)

    def test_cwe89_two_distinct_executes_same_line_not_collapsed(self):
        src = (
            "def tp_two(conn, q1, q2):\n"
            "    conn.execute(f'SELECT * FROM {q1}'); conn.execute(f'SELECT * FROM {q2}')  # TWO\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "app.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _s, sinks, edges = tr.analyze()
        ln = _line_of(src, "TWO")
        c89_sinks = [s for s in sinks if s.location.line_start == ln and s.metadata.get("cwe") == "CWE-89"]
        self.assertEqual(len(c89_sinks), 2)
        c89_edges = [e for e in edges if e.target_id in {s.id for s in c89_sinks}]
        self.assertEqual(len(c89_edges), 2)


    def test_cwe89_comp_key_injection_mutation_and_direct_enum_stay_loud(self):
        src = "\n".join([
            "from sqlalchemy import text",
            "def tp_dictcomp_key_inj(conn, user_keys, vals):",
            "    keys = {user_keys[i]: v for i, v in enumerate(vals)}",
            "    conn.execute(text(f\"SELECT id FROM t WHERE a IN ({', '.join(':' + k for k in keys)})\"))  # TP_DC_KEY",
            "def tp_listcomp_elt_inj(conn, user_names):",
            "    names = [user_names[i] for i in range(len(user_names))]",
            "    conn.execute(text(f\"SELECT id FROM t WHERE a IN ({', '.join(':' + n for n in names)})\"))  # TP_LC_ELT",
            "def tp_dict_mutated(conn, user_key):",
            "    keys = {'a': 1}",
            "    keys[user_key] = 2",
            "    conn.execute(text(f\"SELECT id FROM t WHERE a IN ({', '.join(':' + k for k in keys)})\"))  # TP_MUT",
            "def tp_direct_enumerate(conn, user_list):",
            "    conn.execute(text(f\"SELECT id FROM t WHERE a IN ({', '.join(f':{k}' for k in enumerate(user_list))})\"))  # TP_ENUM",
            "def tp_evil_range_attr(conn, evil, vals):",
            "    keys = {f'k{i}': v for i in evil.range(len(vals))}",
            "    conn.execute(text(f\"SELECT id FROM t WHERE a IN ({', '.join(':' + k for k in keys)})\"))  # TP_EVIL_RNG",
        ])
        pairs = _sink_pairs_multi({"app.py": src})
        for tag in ("TP_DC_KEY", "TP_LC_ELT", "TP_MUT", "TP_ENUM", "TP_EVIL_RNG"):
            self.assertIn(("app.py", _line_of(src, tag), "CWE-89"), pairs, tag)

    def test_cwe89_sqla_safe_orm_vs_raw_text_in_where(self):
        src = "\n".join([
            "from flask import Flask, request",
            "from sqlalchemy import insert, select, text",
            "app = Flask(__name__)",
            "class User: pass",
            "@app.get('/fp')",
            "def fp_orm(db):",
            "    u = request.args['name']",
            "    db.execute(select(User).filter_by(name=u))  # FP_FILTER_BY",
            "    db.execute(insert(User).values(name=u))  # FP_VALUES",
            "    db.execute(select(User).where(User.name == u))  # FP_ORM_WHERE",
            "@app.get('/tp')",
            "def tp_raw_where(db):",
            "    u = request.args['id']",
            "    db.execute(select(User).where(text(f'id = {u}')))  # TP_RAW_WHERE",
        ])
        pairs = _sink_pairs_multi({"orm_app.py": src})
        self.assertIn(("orm_app.py", _line_of(src, "TP_RAW_WHERE"), "CWE-89"), pairs)
        self.assertNotIn(("orm_app.py", _line_of(src, "FP_FILTER_BY"), "CWE-89"), pairs)
        self.assertNotIn(("orm_app.py", _line_of(src, "FP_VALUES"), "CWE-89"), pairs)
        self.assertNotIn(("orm_app.py", _line_of(src, "FP_ORM_WHERE"), "CWE-89"), pairs)


if __name__ == "__main__":
    unittest.main()
