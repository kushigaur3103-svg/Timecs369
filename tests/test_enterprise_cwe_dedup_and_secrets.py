"""Regression suite for enterprise CWE coverage, 0-FP guards, dedup/consolidation parity, and secret scanning."""
from __future__ import annotations

import os
import sys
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


if __name__ == "__main__":
    unittest.main()
