"""Paired FP-block + TP-keep regression tests for the 10-repo real-world audit fixes (v5.3.0)."""

from __future__ import annotations

import ast
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ast_scanner import TaintTracker
import cli
from cross_file_engine import CrossFileTaintEngine
from function_summarizer import FunctionSummarizer
import iac_auditor
from scanners.container_scanner import audit_container_files
import symbol_indexer
from tcs.parallel_scanner import _parse_files_sequential


def _scan(files: dict[str, str], audit_all: bool = False) -> list[dict]:
    with contextlib.redirect_stderr(io.StringIO()):
        tracker = TaintTracker(files=files, parser_mode="hybrid", audit_all=audit_all)
        _, _, edges = tracker.analyze()
        return cli._findings_for(tracker, edges)


def _cwes(files: dict[str, str], audit_all: bool = False) -> list[str]:
    return [f["cwe"] for f in _scan(files, audit_all=audit_all)]


class TestCleanDefaultPolicyAndScope(unittest.TestCase):
    def test_clean_default_surfaces_web_cwe770_and_cwe614(self):
        for cwe in ("CWE-770", "CWE-614"):
            for exposure in ("EXPOSED_PUBLIC_ROUTE", "AUTH_PROTECTED_ROUTE"):
                row = {"cwe": cwe, "severity": "HIGH", "confidence": "HIGH", "exposure": exposure}
                self.assertTrue(cli._clean_default_keep(row), f"{cwe} {exposure} should surface")

    def test_clean_default_holds_internal_cwe770_cwe614_and_cwe117(self):
        for cwe in ("CWE-770", "CWE-614", "CWE-117"):
            row = {"cwe": cwe, "severity": "HIGH", "confidence": "HIGH", "exposure": "INTERNAL_NON_WEB"}
            self.assertFalse(cli._clean_default_keep(row), f"INTERNAL_NON_WEB {cwe} should be held")

    def test_clean_default_keeps_web_cwe117(self):
        row = {"cwe": "CWE-117", "severity": "HIGH", "confidence": "HIGH", "exposure": "EXPOSED_PUBLIC_ROUTE"}
        self.assertTrue(cli._clean_default_keep(row))

    def test_held_back_by_cwe_breakdown(self):
        held = [{"cwe": "CWE-614"}, {"cwe": "CWE-770"}, {"cwe": "CWE-614"}, {"cwe": "CWE-328"}]
        breakdown = cli._held_back_by_cwe(held)
        self.assertEqual(breakdown, {"CWE-614": 2, "CWE-328": 1, "CWE-770": 1})
        note = cli.clean_default_note(held)
        self.assertIn("CWE-614: 2", note)

    def test_nonprod_dirs_matches_symbol_indexer(self):
        self.assertEqual(cli.NON_PRODUCTION_DIRS, symbol_indexer.NON_PRODUCTION_DIRS)

    def test_nonprod_rel_paths_and_mock_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pruned = [
                "alembic/versions/0001_init.py",
                ".agents/evals/run_eval.py",
                "deploy/manual-testing/smoke.py",
                "pkg_testkit/helpers.py",
                "mock_printer.py",
            ]
            kept = [
                "alembic/env.py",
                "app/printer.py",
            ]
            for rel in pruned + kept:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("x = 1\n", encoding="utf-8")
            found = {
                p.relative_to(root).as_posix()
                for p in cli._iter_tree_files(
                    root,
                    prune_dirs=cli._discovery_prune_set(True, False),
                    nonprod_markers=True,
                )
            }
            for rel in pruned:
                if rel == "mock_printer.py":
                    self.assertTrue(cli._is_nonprod_filename(rel))
                else:
                    self.assertNotIn(rel, found, f"{rel} should be pruned")
            for rel in kept:
                self.assertIn(rel, found, f"{rel} should remain scanned")


class TestDockerfileConfidence(unittest.TestCase):
    def test_dockerfile_final_runtime_no_user_is_high_confidence(self):
        src = "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD [\"python\", \"app.py\"]\n"
        legacy = iac_auditor.audit_dockerfile("proxy/Dockerfile", src)
        c250 = [f for f in legacy if f["cwe"] == "CWE-250"]
        self.assertTrue(c250)
        self.assertEqual(c250[0]["confidence"], "HIGH")
        modern = audit_container_files({"proxy/Dockerfile": src})
        mc250 = [f for f in modern if f["cwe"] == "CWE-250"]
        self.assertTrue(mc250)
        self.assertEqual(mc250[0]["confidence"], "HIGH")

    def test_dockerfile_scratch_or_non_root_final_stage_stays_clean(self):
        scratch_df = "FROM golang:1.22 AS builder\nRUN echo build\nFROM scratch\nCOPY --from=builder /app /app\nENTRYPOINT [\"/app\"]\n"
        non_root_df = "FROM python:3.12 AS builder\nRUN echo build\nFROM python:3.12-slim\nUSER appuser\nCMD [\"python\", \"app.py\"]\n"
        self.assertEqual([f for f in audit_container_files({"Dockerfile": scratch_df}) if f["cwe"] == "CWE-250"], [])
        self.assertEqual([f for f in audit_container_files({"Dockerfile": non_root_df}) if f["cwe"] == "CWE-250"], [])


class TestCwe614CookieClearing(unittest.TestCase):
    def test_cwe614_logout_max_age_zero_suppressed(self):
        src = (
            "from fastapi import FastAPI, Response\n"
            "app = FastAPI()\n"
            "@app.post('/logout')\n"
            "def logout(response: Response):\n"
            "    response.set_cookie('auth_token', '', max_age=0, httponly=True)\n"
        )
        self.assertNotIn("CWE-614", _cwes({"server/auth_routes.py": src}))

    def test_cwe614_session_cookie_without_secure_kept(self):
        src = (
            "from fastapi import FastAPI, Response\n"
            "app = FastAPI()\n"
            "@app.post('/login')\n"
            "def login(response: Response, token: str):\n"
            "    response.set_cookie('auth_token', token, max_age=3600, httponly=True)\n"
        )
        self.assertIn("CWE-614", _cwes({"server/auth_routes.py": src}))

    def test_cwe614_nonempty_token_with_max_age_zero_kept(self):
        src = (
            "from fastapi import FastAPI, Response\n"
            "app = FastAPI()\n"
            "@app.post('/x')\n"
            "def set_tok(response: Response, tok: str):\n"
            "    response.set_cookie('session', tok, max_age=0, httponly=True)\n"
        )
        self.assertIn("CWE-614", _cwes({"server/auth_routes.py": src}))


class TestCwe759PasswordScope(unittest.TestCase):
    def test_cwe759_base_url_in_init_with_password_param_suppressed(self):
        src = (
            "import hashlib\n"
            "class TasmotaClient:\n"
            "    def __init__(self, endpoint, password=None):\n"
            "        self.id = hashlib.sha256(endpoint.base_url.encode()).hexdigest()\n"
        )
        self.assertNotIn("CWE-759", _cwes({"app/tasmota.py": src}))

    def test_cwe759_indirect_password_hash_kept(self):
        src = (
            "import hashlib\n"
            "def store_user(password: str):\n"
            "    pw = password\n"
            "    return hashlib.sha256(pw.encode()).hexdigest()\n"
        )
        self.assertIn("CWE-759", _cwes({"app/auth.py": src}))

    def test_cwe759_rate_limit_login_hashing_password_kept(self):
        src = (
            "import hashlib\n"
            "def rate_limit_login(password: str):\n"
            "    return hashlib.sha256(password.encode()).hexdigest()\n"
        )
        self.assertIn("CWE-759", _cwes({"app/auth.py": src}))


class TestCwe312StorageAndTls(unittest.TestCase):
    def test_cwe312_hashed_password_insert_suppressed(self):
        src = (
            "import hashlib, secrets\n"
            "def hash_password(password: str) -> str:\n"
            "    salt = secrets.token_hex(16)\n"
            "    return salt + ':' + hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 120000).hex()\n"
            "def create_user(conn, user, password):\n"
            "    conn.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', (user, hash_password(password)))\n"
        )
        self.assertNotIn("CWE-312", _cwes({"src/auth.py": src}))

    def test_cwe312_plaintext_password_insert_kept(self):
        src = (
            "def create_user(conn, user, password):\n"
            "    conn.execute('INSERT INTO users (username, password) VALUES (?, ?)', (user, password))\n"
        )
        self.assertIn("CWE-312", _cwes({"src/auth.py": src}))

    def test_cwe312_tls_socket_write_suppressed(self):
        src = (
            "import ssl\n"
            "def send_cmd(host, password):\n"
            "    ctx = ssl.create_default_context()\n"
            "    tls_sock = ctx.wrap_socket(None, server_hostname=host)\n"
            "    tls_sock.write(password.encode())\n"
        )
        self.assertNotIn("CWE-312", _cwes({"app/mqtt_transport.py": src}))

    def test_cwe312_file_write_secret_kept(self):
        src = (
            "def dump_secret(password):\n"
            "    with open('creds.txt', 'w') as f:\n"
            "        f.write(password)\n"
        )
        self.assertIn("CWE-312", _cwes({"app/storage.py": src}))

    def test_cwe312_unencrypted_password_insert_kept(self):
        src = (
            "def unencrypted_password(pw):\n"
            "    return pw\n"
            "def create_user(conn, user, pw):\n"
            "    conn.execute('INSERT INTO users (username, password) VALUES (?, ?)', (user, unencrypted_password(pw)))\n"
        )
        self.assertIn("CWE-312", _cwes({"src/auth.py": src}))

    def test_cwe312_unrelated_verify_true_plain_socket_kept(self):
        src = (
            "import httpx\n"
            "def unrelated():\n"
            "    return httpx.get('https://example.com', verify=True)\n"
            "def send_cmd(tls_sock, password):\n"
            "    tls_sock.write(password.encode())\n"
        )
        self.assertIn("CWE-312", _cwes({"app/net.py": src}))

    def test_cwe312_tls_socket_cert_none_kept(self):
        src = (
            "import ssl\n"
            "def send_cmd(host, password):\n"
            "    ctx = ssl.create_default_context()\n"
            "    ctx.verify_mode = ssl.CERT_NONE\n"
            "    tls_sock = ctx.wrap_socket(None, server_hostname=host)\n"
            "    tls_sock.write(password.encode())\n"
        )
        self.assertIn("CWE-312", _cwes({"app/net.py": src}))

    def test_cwe312_bare_hash_insert_kept(self):
        src = (
            "def create_user(conn, user, password):\n"
            "    conn.execute('INSERT INTO users (username, password) VALUES (?, ?)', (user, hash(password)))\n"
        )
        self.assertIn("CWE-312", _cwes({"src/auth.py": src}))


class TestCwe532TokensAndIsatty(unittest.TestCase):
    def test_cwe532_llm_used_tokens_suppressed_request_tokens_kept(self):
        used_src = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def report_usage(used_tokens):\n"
            "    logger.info('usage=%s', used_tokens)\n"
        )
        req_src = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def report_req(request_tokens):\n"
            "    logger.info('req=%s', request_tokens)\n"
        )
        self.assertNotIn("CWE-532", _cwes({"app/llm_step.py": used_src}))
        self.assertIn("CWE-532", _cwes({"app/llm_step.py": req_src}))

    def test_cwe532_singular_request_token_and_access_tokens_kept(self):
        src = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def leak(request_token, access_tokens):\n"
            "    logger.info('t=%s a=%s', request_token, access_tokens)\n"
        )
        self.assertIn("CWE-532", _cwes({"app/auth_log.py": src}))

    def test_cwe532_cli_isatty_print_suppressed_web_kept(self):
        cli_src = (
            "import sys\n"
            "def show(secret_token):\n"
            "    if sys.stdout.isatty():\n"
            "        print('token:', secret_token)\n"
        )
        web_src = (
            "import sys\n"
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/t')\n"
            "def show(secret_token):\n"
            "    if sys.stdout.isatty():\n"
            "        print('token:', secret_token)\n"
        )
        self.assertNotIn("CWE-532", _cwes({"cli_main.py": cli_src}))
        self.assertIn("CWE-532", _cwes({"web_app.py": web_src}))

    def test_cwe532_isatty_else_and_file_kw_kept(self):
        else_src = (
            "import sys\n"
            "def show(secret_token):\n"
            "    if sys.stdout.isatty():\n"
            "        pass\n"
            "    else:\n"
            "        print('token:', secret_token)\n"
        )
        file_src = (
            "import sys\n"
            "def show(secret_token, log_f):\n"
            "    if sys.stdout.isatty():\n"
            "        print(secret_token, file=log_f)\n"
        )
        self.assertIn("CWE-532", _cwes({"cli_else.py": else_src}))
        self.assertIn("CWE-532", _cwes({"cli_file.py": file_src}))

    def test_cwe532_stderr_under_stdout_isatty_kept(self):
        src = (
            "import sys\n"
            "def show(secret_token):\n"
            "    if sys.stdout.isatty():\n"
            "        print(secret_token, file=sys.stderr)\n"
        )
        self.assertIn("CWE-532", _cwes({"cli_err.py": src}))


class TestCwe208AndCwe915(unittest.TestCase):
    def test_cwe208_sqlalchemy_where_token_eq_suppressed(self):
        src = (
            "from sqlalchemy import select\n"
            "class SharedSnippet:\n"
            "    token = None\n"
            "def lookup(session, token):\n"
            "    return session.execute(select(SharedSnippet).where(SharedSnippet.token == token))\n"
        )
        self.assertNotIn("CWE-208", _cwes({"app/share.py": src}))

    def test_cwe208_plain_token_eq_kept(self):
        src = "def verify(api_token, expected_token):\n    return api_token == expected_token\n"
        self.assertIn("CWE-208", _cwes({"app/auth.py": src}))

    def test_cwe915_const_allowlist_setattr_suppressed(self):
        src = (
            "ALLOWED_FIELDS = ('name', 'description')\n"
            "def update_project(project, payload):\n"
            "    for field in ALLOWED_FIELDS:\n"
            "        if field in payload:\n"
            "            setattr(project, field, payload[field])\n"
        )
        self.assertNotIn("CWE-915", _cwes({"app/projects.py": src}))

    def test_cwe915_unbounded_setattr_loop_kept(self):
        src = (
            "from flask import request\n"
            "def update_project(project):\n"
            "    for key, val in request.json.items():\n"
            "        setattr(project, key, val)\n"
        )
        self.assertIn("CWE-915", _cwes({"app/projects.py": src}))

    def test_cwe915_local_shadowed_allowlist_kept(self):
        src = (
            "from flask import request\n"
            "ALLOWED_FIELDS = ('name', 'description')\n"
            "def update_project(project):\n"
            "    ALLOWED_FIELDS = request.json()\n"
            "    for field in ALLOWED_FIELDS:\n"
            "        setattr(project, field, 'x')\n"
        )
        self.assertIn("CWE-915", _cwes({"app/projects.py": src}))

    def test_cwe915_owner_id_in_allowlist_kept(self):
        src = (
            "from flask import request\n"
            "ALLOWED_FIELDS = ('name', 'owner_id')\n"
            "def update_project(project):\n"
            "    payload = request.json\n"
            "    for field in ALLOWED_FIELDS:\n"
            "        if field in payload:\n"
            "            setattr(project, field, payload[field])\n"
        )
        self.assertIn("CWE-915", _cwes({"app/projects.py": src}))

    def test_cwe915_local_shadowed_allowlist_kept(self):
        src = (
            "from flask import request\n"
            "ALLOWED_FIELDS = ('name', 'description')\n"
            "def update_project(project):\n"
            "    ALLOWED_FIELDS = request.json()\n"
            "    for field in ALLOWED_FIELDS:\n"
            "        setattr(project, field, 'x')\n"
        )
        self.assertIn("CWE-915", _cwes({"app/projects.py": src}))


class TestCwe89DdlAndEnum(unittest.TestCase):
    def test_cwe89_ddl_trigger_and_function_template_match(self):
        re_ddl = TaintTracker._C89_DDL_TEMPLATE_RE
        self.assertTrue(re_ddl.search("CREATE OR REPLACE FUNCTION audit_fn() RETURNS trigger"))
        self.assertTrue(re_ddl.search("CREATE TRIGGER trg_u AFTER INSERT ON items"))
        self.assertTrue(re_ddl.search("DROP TRIGGER IF EXISTS trg_u"))
        self.assertTrue(re_ddl.search("CREATE VIRTUAL TABLE docs USING fts5(content)"))

    def test_cwe89_enum_member_name_safe_tainted_kept(self):
        safe_src = (
            "from sqlalchemy import text\n"
            "def run(conn, OperatorGateState):\n"
            "    return conn.execute(text(f\"SELECT * FROM gates WHERE state = '{OperatorGateState.PENDING.name}'\"))\n"
        )
        bad_src = (
            "from flask import request\n"
            "from sqlalchemy import text\n"
            "def run(conn):\n"
            "    state = request.args.get('state')\n"
            "    return conn.execute(text(f\"SELECT * FROM gates WHERE state = '{state}'\"))\n"
        )
        self.assertNotIn("CWE-89", _cwes({"app/gates.py": safe_src}))
        self.assertIn("CWE-89", _cwes({"app/gates.py": bad_src}))


class TestCwe918Cwe939AndCwe611(unittest.TestCase):
    def test_cwe918_getenv_url_deployment_config_suppressed(self):
        src = (
            "import os, requests\n"
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "EVAL_REGRESSION_WEBHOOK_URL = os.getenv('EVAL_REGRESSION_WEBHOOK_URL')\n"
            "@app.post('/notify')\n"
            "def notify():\n"
            "    return requests.post(f'{EVAL_REGRESSION_WEBHOOK_URL}/hook', json={'ok': True})\n"
        )
        self.assertNotIn("CWE-918", _cwes({"app/dashboard_server.py": src}))

    def test_cwe918_non_env_non_literal_base_url_kept(self):
        src = (
            "import requests\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "BASE_URL = other_var\n"
            "@app.post('/notify')\n"
            "def notify():\n"
            "    other_var = request.args.get('host')\n"
            "    return requests.post(f'{BASE_URL}/hook', json={'ok': True})\n"
        )
        self.assertIn("CWE-918", _cwes({"app/dashboard_server.py": src}))

    def test_cwe918_getenv_nonconst_default_kept(self):
        src = (
            "import os, requests\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.post('/notify')\n"
            "def notify():\n"
            "    user_url = request.args.get('url')\n"
            "    base = os.getenv('API_BASE_URL', user_url)\n"
            "    return requests.post(f'{base}/hook', json={'ok': True})\n"
        )
        self.assertIn("CWE-918", _cwes({"app/dashboard_server.py": src}))

    def test_cwe918_user_tainted_url_kept(self):
        src = (
            "import requests\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/fetch')\n"
            "def fetch():\n"
            "    url = request.args.get('url')\n"
            "    return requests.get(url).text\n"
        )
        self.assertIn("CWE-918", _cwes({"app/routes.py": src}))

    def test_cwe939_does_not_double_fire_with_cwe918_urlopen(self):
        src = (
            "import urllib.request\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/proxy')\n"
            "def proxy():\n"
            "    url = request.args.get('url')\n"
            "    return urllib.request.urlopen(url).read()\n"
        )
        cwes = _cwes({"app/proxy.py": src})
        self.assertFalse("CWE-918" in cwes and "CWE-939" in cwes, f"double-fire: {cwes}")

    def test_cwe776_explicit_doctype_reject_guard_suppressed(self):
        src = (
            "import xml.etree.ElementTree as ET\n"
            "def safe_parse(raw: str):\n"
            "    if '<!doctype' in raw.lower() or '<!entity' in raw.lower():\n"
            "        raise ValueError('forbidden DTD')\n"
            "    return ET.fromstring(raw)\n"
        )
        self.assertNotIn("CWE-776", _cwes({"app/book_deconstruction.py": src}))

    def test_cwe776_negated_doctype_check_kept(self):
        src = (
            "import xml.etree.ElementTree as ET\n"
            "def unsafe_parse(raw: str):\n"
            "    if '<!doctype' not in raw.lower():\n"
            "        return None\n"
            "    return ET.fromstring(raw)\n"
        )
        cwes = _cwes({"app/book_deconstruction.py": src})
        self.assertTrue("CWE-611" in cwes or "CWE-776" in cwes, f"expected CWE-611/776, got {cwes}")

    def test_cwe776_neq_doctype_check_kept(self):
        src = (
            "import xml.etree.ElementTree as ET\n"
            "def unsafe_parse(raw: bytes):\n"
            "    if b'<!doctype' != raw.lower():\n"
            "        return None\n"
            "    return ET.fromstring(raw)\n"
        )
        cwes = _cwes({"app/xml_view.py": src})
        self.assertTrue("CWE-611" in cwes or "CWE-776" in cwes, f"expected CWE-611/776, got {cwes}")

    def test_cwe611_lxml_resolve_entities_true_kept(self):
        src = (
            "from lxml import etree\n"
            "def unsafe_parse(payload):\n"
            "    return etree.fromstring(payload, parser=etree.XMLParser(resolve_entities=True))\n"
        )
        self.assertIn("CWE-611", _cwes({"app/xml_view.py": src}))


class TestExposureAndCrossFileAndTelemetry(unittest.TestCase):
    def test_exposure_cors_middleware_and_api_request_context(self):
        src = (
            "from fastapi import FastAPI, Depends\n"
            "from starlette.middleware.cors import CORSMiddleware\n"
            "app = FastAPI()\n"
            "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
            "@app.get('/items')\n"
            "def items(ctx = Depends(get_api_request_context)):\n"
            "    return {'ok': True}\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            tracker = TaintTracker(files={"app/main.py": src}, parser_mode="hybrid")
            _, _, edges = tracker.analyze()
            # Verify exposure helper directly for CORSMiddleware (fn=None) & Depends(get_api_request_context)
            tree = tracker.modules["app.main"]
            fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "items")
            self.assertTrue(tracker._func_has_auth_guard(fn, [], "app.main", tree))
            class _FakeSink:
                location = type("Loc", (), {"file": "app/main.py", "line_start": 4})()
                symbol = "CORSMiddleware"
                operation = "PERMISSIVE_CORS_POLICY"
                metadata = {"cwe": "CWE-942"}
            self.assertEqual(tracker.classify_sink_exposure(_FakeSink()), "EXPOSED_PUBLIC_ROUTE")

    def _summarize(self, mod_name: str, rel_path: str, src: str):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(src, encoding="utf-8")
            indexer = symbol_indexer.GlobalSymbolIndex(root)
            indexer.build()
            summarizer = FunctionSummarizer(indexer)
            return summarizer.summarize_module(mod_name, rel_path, ast.parse(src))[0]

    def test_summarizer_sqlmodel_exec_not_cwe94_builtin_exec_kept(self):
        safe_src = (
            "from sqlmodel import select\n"
            "def load(session, Model):\n"
            "    return session.exec(select(Model))\n"
        )
        bad_src = "def run(code):\n    return exec(code)\n"
        safe_s = self._summarize("app", "app.py", safe_src)
        bad_s = self._summarize("app", "app.py", bad_src)
        self.assertFalse(any(e.sink_cwe == "CWE-94" for e in safe_s.param_sinks))
        self.assertTrue(any(e.sink_cwe == "CWE-94" for e in bad_s.param_sinks))

    def test_summarizer_sqlalchemy_select_and_worker_execute_not_cwe89(self):
        orm_src = (
            "from sqlalchemy import select\n"
            "def get_rows(session, Model):\n"
            "    return session.execute(select(Model))\n"
        )
        worker_src = (
            "def dispatch(worker, payload):\n"
            "    return worker.execute(payload)\n"
        )
        sql_src = (
            "import sqlite3\n"
            "def query(cursor, q):\n"
            "    return cursor.execute(q)\n"
        )
        orm_s = self._summarize("app.repo", "app/repo.py", orm_src)
        wrk_s = self._summarize("app.dispatcher", "app/dispatcher.py", worker_src)
        sql_s = self._summarize("app.db", "app/db.py", sql_src)
        self.assertFalse(any(e.sink_cwe == "CWE-89" for e in orm_s.param_sinks))
        self.assertFalse(any(e.sink_cwe == "CWE-89" for e in wrk_s.param_sinks))
        self.assertTrue(any(e.sink_cwe == "CWE-89" for e in sql_s.param_sinks))

    def test_cross_file_attribute_no_bare_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "recovery.py").write_text(
                "import sqlite3\ndef execute(q):\n    conn = sqlite3.connect(':memory:')\n    return conn.execute(q)\n",
                encoding="utf-8",
            )
            (root / "dispatcher.py").write_text(
                "from recovery import execute\n"
                "def dispatch(worker, request):\n"
                "    return worker.execute(request.args['x'])\n",
                encoding="utf-8",
            )
            with contextlib.redirect_stderr(io.StringIO()):
                engine = CrossFileTaintEngine(root)
                findings = engine.run()
            self.assertEqual(findings, [])

    def test_sequential_parse_stats_has_initial_final_used(self):
        _, _, _, stats = _parse_files_sequential({"a.py": "x = 1\n"})
        self.assertEqual(stats["workers_initial"], 1)
        self.assertEqual(stats["workers_final"], 1)
        self.assertEqual(stats["workers_used"], 1)
        self.assertEqual(stats["governor_events"], 0)




class TestV531CatalogAndMultistage(unittest.TestCase):
    def test_c89_sqlite_master_count_loop_suppressed(self):
        src = (
            "import sqlite3\n"
            "def inspect_db(path):\n"
            "    con = sqlite3.connect(path)\n"
            "    tabs = [r[0] for r in con.execute(\"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name\")]\n"
            "    out = {}\n"
            "    for t in tabs:\n"
            "        out[t] = con.execute(f'SELECT COUNT(*) FROM \"{t}\"').fetchone()[0]\n"
            "    return out\n"
        )
        self.assertNotIn("CWE-89", _cwes({"maintain.py": src}))

    def test_c89_sqlite_master_mutated_or_tainted_kept(self):
        src = (
            "import sqlite3\n"
            "def inspect_db(path, user_table):\n"
            "    con = sqlite3.connect(path)\n"
            "    tabs = [r[0] for r in con.execute(\"SELECT name FROM sqlite_master WHERE type='table'\")]\n"
            "    tabs.append(user_table)\n"
            "    for t in tabs:\n"
            "        con.execute(f'SELECT COUNT(*) FROM \"{t}\"')\n"
        )
        self.assertIn("CWE-89", _cwes({"maintain.py": src}))

    def test_iac_multistage_builder_user_does_not_mask_root_final(self):
        from iac_auditor import audit_dockerfile
        df = (
            "FROM python:3.11-slim AS builder\n"
            "USER app\n"
            "FROM python:3.11-slim\n"
            "CMD [\"python\", \"app.py\"]\n"
        )
        rows = audit_dockerfile("Dockerfile", df)
        self.assertTrue(any(r.get("cwe") == "CWE-250" and r.get("confidence") == "HIGH" for r in rows), rows)

    def test_iac_multistage_inherited_builder_user_stays_clean(self):
        from iac_auditor import audit_dockerfile
        df = (
            "FROM python:3.11-slim AS builder\n"
            "USER app\n"
            "FROM builder\n"
            "CMD [\"python\", \"app.py\"]\n"
        )
        rows = audit_dockerfile("Dockerfile", df)
        self.assertEqual(rows, [])



class TestV531Cwe434DbSessionSave(unittest.TestCase):
    _UPLOAD_SIBLING = (
        "from fastapi import APIRouter, Depends, UploadFile\n"
        "from sqlmodel import Session\n"
        "router = APIRouter()\n"
        "@router.post('/_other')\n"
        "def _other(request):\n"
        "    return request.files['f']\n"
    )

    def _save_line_hit(self, path: str, body: str) -> bool:
        src = self._UPLOAD_SIBLING + body
        target = next(i for i, ln in enumerate(src.splitlines(), 1) if ".save(" in ln)
        rows = _scan({path: src}, audit_all=False)
        return any(r.get("cwe") == "CWE-434" and r.get("line") == target for r in rows)

    def test_c434_db_session_service_save_suppressed(self):
        body = (
            "@router.patch('/records/{rid}')\n"
            "def update_record(rid: int, payload, session: Session = Depends()):\n"
            "    return record_repo.save(session, rid, payload.name)\n"
        )
        self.assertFalse(self._save_line_hit("api/v1/records.py", body))

    def test_c434_file_upload_save_and_path_named_session_kept(self):
        src_upload = (
            "from fastapi import APIRouter, UploadFile\n"
            "from sqlmodel import Session\n"
            "router = APIRouter()\n"
            "@router.post('/upload')\n"
            "def upload_item(uploaded_file: UploadFile):\n"
            "    uploaded_file.save('/tmp/' + uploaded_file.filename)\n"
        )
        self.assertIn("CWE-434", _cwes({"api/v1/u1.py": src_upload}))
        self.assertTrue(self._save_line_hit(
            "api/v1/u2.py",
            "@router.post('/upload2')\n"
            "def upload_item2(name: str, obj):\n"
            "    session = '/uploads/' + name\n"
            "    obj.save(session)\n",
        ))
        self.assertTrue(self._save_line_hit(
            "api/v1/u3.py",
            "@router.post('/upload3')\n"
            "def upload_item3(session: Session, upload_file: UploadFile):\n"
            "    svc.save(session, upload_file)\n",
        ))
        self.assertTrue(self._save_line_hit(
            "api/v1/rec2.py",
            "@router.patch('/records2/{rid}')\n"
            "def update_record2(rid: int, payload, session: Session = Depends()):\n"
            "    return upload_storage.save(session, payload.name)\n",
        ))

if __name__ == "__main__":
    unittest.main()
