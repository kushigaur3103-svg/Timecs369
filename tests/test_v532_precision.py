import ast
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import iac_auditor
from ast_scanner import TaintTracker, scope_module
from cli import _collect_auxiliary_files, consolidate_findings
from cross_file_engine import CrossFileTaintEngine
from scanners.container_scanner import audit_container_files


def _line_of(src: str, marker: str) -> int:
    for idx, line in enumerate(src.splitlines(), start=1):
        if marker in line:
            return idx
    raise AssertionError(f"Marker not found: {marker}")


def _sink_pairs(src: str):
    with tempfile.TemporaryDirectory() as tmp:
        fp = Path(tmp) / "sample_app.py"
        fp.write_text(src, encoding="utf-8")
        tracker = TaintTracker(files={str(fp): src}, audit_all=False)
        _sources, sinks, _edges = tracker.analyze()
        return {(s.location.line_start, s.metadata.get("cwe")) for s in sinks}


class TestV532Precision(unittest.TestCase):
    def test_scope_module_windows_and_posix(self):
        self.assertEqual(scope_module(r"C:\Users\a\printing.py:global"), r"C:\Users\a\printing.py")
        self.assertEqual(scope_module("C:/Users/a/printing.py:function:foo"), "C:/Users/a/printing.py")
        self.assertEqual(scope_module("C:.Users.a.printing:global"), "C:.Users.a.printing")
        self.assertEqual(scope_module("pkg.mod:global"), "pkg.mod")
        self.assertEqual(scope_module("C:global"), "C")
        self.assertEqual(scope_module("C:function:foo"), "C")

    def test_cwe89_hole_provenance_blocks_fp_keeps_tp(self):
        src = "\n".join([
            "from enum import Enum",
            "from flask import Flask, request",
            "from sqlalchemy import text",
            "app = Flask(__name__)",
            "class JobState(Enum):",
            "    FAILED = 'failed'",
            "STATE_PRED = text(f\"state = '{JobState.FAILED.name}'\")  # FP_STATE_PRED",
            "@app.get('/tp')",
            "def tp_sqli(conn):",
            "    uid = request.args['id']",
            "    conn.execute(text(f'SELECT * FROM users WHERE id = {uid}'))  # TP_SQLI_HTTP",
            "def tp_sqli_param(conn, tbl):",
            "    conn.execute(text(f'SELECT * FROM {tbl}'))  # TP_SQLI_PARAM",
            "def _table(gid: int) -> str:",
            "    if type(gid) is not int or gid < 1:",
            "        raise ValueError('bad')",
            "    return 'vec_gen_' + str(gid)",
            "def _mode(q: str) -> str:",
            "    return {'a': ':v', 'b': 'vec_int8(:v)'}[q]",
            "def fp_safe_sql(conn, gid: int, q: str):",
            "    tbl = _table(gid)",
            "    conn.execute(text(f'SELECT * FROM {tbl} WHERE {STATE_PRED.text} AND v = {_mode(q)}'))  # FP_SAFE_SQL",
        ])
        pairs = _sink_pairs(src)
        self.assertIn((_line_of(src, "TP_SQLI_HTTP"), "CWE-89"), pairs)
        self.assertIn((_line_of(src, "TP_SQLI_PARAM"), "CWE-89"), pairs)
        self.assertNotIn((_line_of(src, "FP_STATE_PRED"), "CWE-89"), pairs)
        self.assertNotIn((_line_of(src, "FP_SAFE_SQL"), "CWE-89"), pairs)

    def test_cwe312_tls_verified_vs_cert_none_mutation(self):
        src = "\n".join([
            "import asyncio, ssl, httpx",
            "def _ok_tls():",
            "    return httpx.create_ssl_context(verify=True, trust_env=False)",
            "async def tp_cleartext(host, port, password):",
            "    reader, writer = await asyncio.open_connection(host, port)",
            "    writer.write(password.encode())  # TP_CLEAR",
            "async def tp_cert_none(host, port, password):",
            "    ctx = ssl.create_default_context()",
            "    ctx.check_hostname = False",
            "    ctx.verify_mode = ssl.CERT_NONE",
            "    reader, writer = await asyncio.open_connection(host, port, ssl=ctx)",
            "    writer.write(password.encode())  # TP_CERT_NONE",
            "async def fp_tls_verified(host, port, password):",
            "    reader, writer = await asyncio.open_connection(host, port, ssl=_ok_tls())",
            "    writer.write(password.encode())  # FP_TLS",
        ])
        pairs = _sink_pairs(src)
        self.assertIn((_line_of(src, "TP_CLEAR"), "CWE-312"), pairs)
        self.assertIn((_line_of(src, "TP_CERT_NONE"), "CWE-312"), pairs)
        self.assertNotIn((_line_of(src, "FP_TLS"), "CWE-312"), pairs)

    def test_cwe532_safe_resp_meta_vs_token_leak(self):
        src = "\n".join([
            "import logging",
            "logger = logging.getLogger(__name__)",
            "async def tp_log_token(call, integration, body):",
            "    ans = await call(integration['bot_token'], 'send', body)",
            "    logger.error('fail: %s', ans.get('access_token'))  # TP_532",
            "async def fp_log_desc(call, integration, body):",
            "    ans = await call(integration['bot_token'], 'send', body)",
            "    logger.error('fail: %s', ans.get('description'))  # FP_532",
        ])
        pairs = _sink_pairs(src)
        self.assertIn((_line_of(src, "TP_532"), "CWE-532"), pairs)
        self.assertNotIn((_line_of(src, "FP_532"), "CWE-532"), pairs)

    def test_cross_file_exact_ast_taint_and_dto_guard(self):
        self.assertFalse(CrossFileTaintEngine._cfe_expr_has_taint(
            ast.parse("user_id", mode="eval").body, {"id"}, {"request.args"}
        ))
        self.assertTrue(CrossFileTaintEngine._cfe_expr_has_taint(
            ast.parse("id", mode="eval").body, {"id"}, {"request.args"}
        ))
        self.assertFalse(CrossFileTaintEngine._cfe_expr_has_taint(
            ast.parse("'request.args'", mode="eval").body, set(), {"request.args"}
        ))
        self.assertFalse(CrossFileTaintEngine._cfe_expr_has_taint(
            ast.parse("my_request.args", mode="eval").body, set(), {"request.args"}
        ))
        self.assertTrue(CrossFileTaintEngine._cfe_expr_has_taint(
            ast.parse("request.args.get('x')", mode="eval").body, set(), {"request.args"}
        ))

        mod = ast.parse("\n".join([
            "def f_dto(self, request: MetricRequest): pass",
            "@app.get('/x')",
            "def f_route(request: MetricRequest): pass",
            "def f_req(request: Request): pass",
            "def f_any(request: Any): pass",
        ]))
        funcs = {n.name: n for n in mod.body if isinstance(n, ast.FunctionDef)}
        self.assertTrue(CrossFileTaintEngine._cfe_is_non_http_request_dto(funcs["f_dto"].args.args[1], funcs["f_dto"]))
        self.assertFalse(CrossFileTaintEngine._cfe_is_non_http_request_dto(funcs["f_route"].args.args[0], funcs["f_route"]))
        self.assertFalse(CrossFileTaintEngine._cfe_is_non_http_request_dto(funcs["f_req"].args.args[0], funcs["f_req"]))
        self.assertFalse(CrossFileTaintEngine._cfe_is_non_http_request_dto(funcs["f_any"].args.args[0], funcs["f_any"]))

    def test_cli_dedup_multiple_cross_file_callers(self):
        rows = [
            {
                "file": "a.py", "line": 10, "cwe": "CWE-89",
                "severity": "MEDIUM", "confidence": "MEDIUM",
                "category": "cross_file", "message": "m1",
                "flow_trace": [{"role": "SOURCE", "file": "a.py", "line": 10}, {"role": "SINK", "file": "db.py", "line": 50}],
            },
            {
                "file": "b.py", "line": 20, "cwe": "CWE-89",
                "severity": "HIGH", "confidence": "HIGH",
                "category": "cross_file", "message": "m2",
                "flow_trace": [{"role": "SOURCE", "file": "b.py", "line": 20}, {"role": "SINK", "file": "db.py", "line": 50}],
            },
        ]
        merged = consolidate_findings(rows)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["severity"], "HIGH")
        self.assertEqual(merged[0]["confidence"], "HIGH")
        self.assertEqual(merged[0]["caller_count"], 2)
        self.assertEqual(len(merged[0]["additional_callers"]), 1)

    def test_cli_collect_auxiliary_files_nonprod_rel_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")
            compose_dir = root / "deploy" / "manual-testing"
            compose_dir.mkdir(parents=True)
            (compose_dir / "compose.yml").write_text("services:\n  db:\n    image: postgres:16\n", encoding="utf-8")

            _t, iac_skip, _m, sec_skip, _s = _collect_auxiliary_files(root, skip_non_production=True)
            self.assertEqual(len(iac_skip), 0)
            self.assertEqual(len(sec_skip), 0)

            _t, iac_keep, _m, sec_keep, _s = _collect_auxiliary_files(root, skip_non_production=False)
            self.assertGreaterEqual(len(iac_keep) + len(sec_keep), 1)

    def test_dockerfile_bom_nonroot_and_entrypoint_drop(self):
        df_bom = '\ufeffFROM nginxinc/nginx-unprivileged:alpine\nCMD ["nginx"]\n'
        df_evil = 'FROM evil-nginxinc/nginx-unprivileged:alpine\nCMD ["app"]\n'
        df_anc_root = 'FROM nginxinc/nginx-unprivileged:alpine AS base\nUSER root\nFROM base\nCMD ["nginx"]\n'
        df_final_root = 'FROM nginxinc/nginx-unprivileged:alpine AS base\nFROM base\nUSER root\nCMD ["nginx"]\n'
        df_plain_root = 'FROM python:3.12-slim\nCMD ["python", "app.py"]\n'

        self.assertEqual(iac_auditor.audit_dockerfile("Dockerfile", df_bom, audit_all=False), [])
        self.assertEqual(audit_container_files({"Dockerfile": df_bom}), [])
        self.assertEqual(len(audit_container_files({"Dockerfile": df_evil})), 1)
        self.assertEqual(len(iac_auditor.audit_dockerfile("Dockerfile", df_evil, audit_all=False)), 1)
        self.assertEqual(len(audit_container_files({"Dockerfile": df_anc_root})), 1)
        self.assertEqual(len(audit_container_files({"Dockerfile": df_final_root})), 1)
        plain = iac_auditor.audit_dockerfile("Dockerfile", df_plain_root, audit_all=False)
        self.assertEqual([f["confidence"] for f in plain if f["cwe"] == "CWE-250"], ["HIGH"])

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

            ep.write_text('#!/bin/sh\nexec setpriv --reuid=1000 --regid=1000 --clear-groups "$@"\n', encoding="utf-8")
            res_low = iac_auditor.audit_dockerfile(str(dfp), df_ep, audit_all=False)
            self.assertEqual([f["confidence"] for f in res_low if f["cwe"] == "CWE-250"], ["LOW"])
            res_all = iac_auditor.audit_dockerfile(str(dfp), df_ep, audit_all=True)
            self.assertEqual([f["confidence"] for f in res_all if f["cwe"] == "CWE-250"], ["HIGH"])

            ep.write_text('#!/bin/sh\nexec setpriv --reuid=0 "$@"\n', encoding="utf-8")
            res_zero = iac_auditor.audit_dockerfile(str(dfp), df_ep, audit_all=False)
            self.assertEqual([f["confidence"] for f in res_zero if f["cwe"] == "CWE-250"], ["HIGH"])

            ep.write_text('#!/bin/sh\n# exec gosu app "$@"\nexec "$@"\n', encoding="utf-8")
            res_cmt = iac_auditor.audit_dockerfile(str(dfp), df_ep, audit_all=False)
            self.assertEqual([f["confidence"] for f in res_cmt if f["cwe"] == "CWE-250"], ["HIGH"])


if __name__ == "__main__":
    unittest.main()
