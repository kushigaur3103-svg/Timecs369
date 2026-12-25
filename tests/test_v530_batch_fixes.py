"""Positive and negative regression tests for the TimeCS v5.3.0 single-batch fix."""

from __future__ import annotations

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
from sca_reachability.engine import refine_sca_findings_with_reachability
from scanners import cve_index
from scanners.sca_scanner import audit_sca_files


def _scan(files: dict[str, str], audit_all: bool = False) -> list[dict]:
    with contextlib.redirect_stderr(io.StringIO()):
        tracker = TaintTracker(files=files, parser_mode="hybrid", audit_all=audit_all)
        _, _, edges = tracker.analyze()
        return cli._findings_for(tracker, edges)


def _cwes(files: dict[str, str], audit_all: bool = False) -> list[str]:
    return [f["cwe"] for f in _scan(files, audit_all=audit_all)]


class TestPartACwe502FalseNegatives(unittest.TestCase):
    """Part A: ensure CWE-502 detects pickle magic-byte fallback & decompress wrapping."""

    def test_pickle_magic_byte_fallback_detected(self):
        src = (
            "import pickle\n"
            "class DatabaseBackend:\n"
            "    def _decode_stored_result(self, payload):\n"
            "        if payload is None:\n"
            "            return payload\n"
            "        payload = ensure_bytes(payload)\n"
            "        try:\n"
            "            return self.decode(payload)\n"
            "        except Exception:\n"
            "            if payload[:1] != b'\\x80':\n"
            "                raise\n"
            "            return pickle.loads(payload)\n"
        )
        for audit_all in (False, True):
            cwes = _cwes({"celery/backends/database/__init__.py": src}, audit_all=audit_all)
            self.assertIn("CWE-502", cwes, f"missed with audit_all={audit_all}")
        # Local non-param DB row fetch (`self.get_row(task_id)`) is silent in clean-default, visible in --all.
        local_src = (
            "import pickle\n"
            "class DatabaseBackend:\n"
            "    def _get_meta(self, task_id):\n"
            "        payload = self.get_row(task_id)\n"
            "        return pickle.loads(payload)\n"
        )
        self.assertNotIn("CWE-502", _cwes({"pkg/backends/database/__init__.py": local_src}, audit_all=False))
        self.assertIn("CWE-502", _cwes({"pkg/backends/database/__init__.py": local_src}, audit_all=True))

    def test_pickle_loads_wrapping_decompress_in_worker_dir_detected(self):
        src = (
            "import pickle\n"
            "class WorkerState:\n"
            "    def _merge_revoked_v1(self, data):\n"
            "        pass\n"
            "    def restore(self, zrevoked):\n"
            "        self._merge_revoked_v1(pickle.loads(self.decompress(zrevoked)))\n"
        )
        for audit_all in (False, True):
            cwes = _cwes({"pkg/worker/state.py": src}, audit_all=audit_all)
            self.assertIn("CWE-502", cwes, f"missed with audit_all={audit_all}")

    def test_apscheduler_and_peewee_pickle_tps_retained(self):
        ap_src = "import pickle\ndef loads(serialized):\n    return pickle.loads(serialized)\n"
        pw_src = (
            "import pickle\n"
            "class PickleField:\n"
            "    def python_value(self, value):\n"
            "        if value is not None:\n"
            "            return pickle.loads(value)\n"
        )
        self.assertIn("CWE-502", _cwes({"apscheduler/serializers/pickle.py": ap_src}))
        self.assertIn("CWE-502", _cwes({"peewee/playhouse/fields.py": pw_src}))

    def test_pickle_roundtrip_stays_clean(self):
        src = (
            "import pickle\n"
            "def roundtrip(obj):\n"
            "    raw = pickle.dumps(obj)\n"
            "    return pickle.loads(raw)\n"
        )
        self.assertNotIn("CWE-502", _cwes({"app/cache.py": src}))


class TestPartB1Cwe862MissingAuth(unittest.TestCase):
    """Part B1: exempt public read-only GET / @jwt_optional / auth entrypoints; keep mutating routes."""

    def test_jwt_optional_article_get_clean(self):
        src = (
            "from flask import Blueprint\n"
            "from flask_jwt_extended import jwt_optional\n"
            "bp = Blueprint('articles', __name__)\n"
            "@bp.route('/api/articles/<slug>', methods=('GET',))\n"
            "@jwt_optional\n"
            "def get_article(slug):\n"
            "    return Article.query.filter_by(slug=slug).first()\n"
        )
        self.assertNotIn("CWE-862", _cwes({"conduit/articles/views.py": src}))

    def test_readonly_comments_get_clean(self):
        src = (
            "from flask import Blueprint\n"
            "bp = Blueprint('articles', __name__)\n"
            "@bp.route('/api/articles/<slug>/comments', methods=('GET',))\n"
            "def get_comments(slug):\n"
            "    return Article.query.filter_by(slug=slug).first().comments\n"
        )
        self.assertNotIn("CWE-862", _cwes({"conduit/articles/views.py": src}))

    def test_jwt_optional_profile_get_clean(self):
        src = (
            "from flask import Blueprint\n"
            "from flask_jwt_extended import jwt_optional\n"
            "bp = Blueprint('profile', __name__)\n"
            "@bp.route('/api/profiles/<username>', methods=('GET',))\n"
            "@jwt_optional\n"
            "def get_profile(username):\n"
            "    return User.query.filter_by(username=username).first()\n"
        )
        self.assertNotIn("CWE-862", _cwes({"conduit/profile/views.py": src}))

    def test_login_post_entrypoint_clean(self):
        src = (
            "from flask import Blueprint, request\n"
            "bp = Blueprint('user', __name__)\n"
            "@bp.route('/api/users/login', methods=('POST',))\n"
            "def login_user():\n"
            "    return User.query.filter_by(email=request.json['email']).first()\n"
        )
        self.assertNotIn("CWE-862", _cwes({"conduit/user/views.py": src}))

    def test_unauthenticated_mutating_flask_route_still_flagged(self):
        src = (
            "from flask import Blueprint\n"
            "bp = Blueprint('items', __name__)\n"
            "@bp.route('/api/items/<item_id>', methods=('DELETE',))\n"
            "def delete_item(item_id):\n"
            "    item = Item.query.filter_by(id=item_id).first()\n"
            "    item.delete()\n"
        )
        self.assertIn("CWE-862", _cwes({"app/views.py": src}))

    def test_unauthenticated_sensitive_get_route_still_flagged(self):
        src = (
            "from flask import Blueprint\n"
            "bp = Blueprint('admin', __name__)\n"
            "@bp.route('/api/admin/billing/<acct_id>', methods=('GET',))\n"
            "def get_billing(acct_id):\n"
            "    return Account.query.filter_by(id=acct_id).first()\n"
        )
        self.assertIn("CWE-862", _cwes({"app/views.py": src}))


class TestPartB2Cwe78CommandInjection(unittest.TestCase):
    """Part B2: SSH Channel, Popen(shell=shell) default-False, and CLI os.execv self-reexec."""

    def test_ssh_channel_exec_command_clean(self):
        src = (
            "class SSHClient:\n"
            "    def exec_command(self, command):\n"
            "        chan = self._transport.open_session()\n"
            "        chan.exec_command(command)\n"
        )
        self.assertNotIn("CWE-78", _cwes({"lib/client.py": src}))

    def test_popen_shell_param_defaults_false_clean(self):
        src = (
            "from subprocess import Popen\n"
            "class Git:\n"
            "    def execute(self, command, shell=False):\n"
            "        return Popen(command, shell=shell)\n"
        )
        self.assertNotIn("CWE-78", _cwes({"lib/cmd.py": src}))

    def test_popen_shell_param_called_with_true_still_flagged(self):
        src = (
            "from subprocess import Popen\n"
            "class Runner:\n"
            "    def execute(self, command, shell=False):\n"
            "        return Popen(command, shell=shell)\n"
            "    def dangerous(self, cmd):\n"
            "        return self.execute(cmd, shell=True)\n"
        )
        self.assertIn("CWE-78", _cwes({"lib/cmd.py": src}))

    def test_cli_os_execv_array_self_reexec_clean(self):
        src = (
            "import os\n"
            "def reexec(path, argv):\n"
            "    os.execv(path, [path] + argv)\n"
        )
        self.assertNotIn("CWE-78", _cwes({"pkg/bin/worker.py": src}))

    def test_real_popen_shell_true_tainted_still_flagged(self):
        src = (
            "import subprocess\n"
            "from flask import request\n"
            "def run():\n"
            "    return subprocess.Popen(request.args['cmd'], shell=True)\n"
        )
        self.assertIn("CWE-78", _cwes({"app/cmd.py": src}))


class TestPartB3Cwe94AndCategory(unittest.TestCase):
    """Part B3 & C1/C3: untainted __import__, scaffold writes, and consistent CODE_INJECTION category."""

    def test_bare_import_object_helper_not_critical_and_category_consistent(self):
        src = "def import_object(name):\n    return __import__(name)\n"
        self.assertNotIn("CWE-94", _cwes({"lib/util.py": src}, audit_all=False))
        all_findings = [f for f in _scan({"lib/util.py": src}, audit_all=True) if f["cwe"] == "CWE-94"]
        self.assertTrue(all_findings)
        for f in all_findings:
            self.assertEqual(f["category"], "CODE_INJECTION")
            self.assertNotEqual(f["severity"], "CRITICAL")

    def test_dev_scaffold_file_write_clean_in_default(self):
        src = (
            'TEMPLATE = """%s"""\nfrom peewee import *\n'
            "def scaffold(name, body=None):\n"
            "    with open(f'{name}.py', 'w') as fh:\n"
            "        fh.write(body or (TEMPLATE % name))\n"
        )
        self.assertNotIn("CWE-94", _cwes({"lib/migrations.py": src}, audit_all=False))

    def test_tainted_eval_exec_still_flagged(self):
        src = (
            "from flask import request\n"
            "def handler():\n"
            "    return eval(request.args['expr'])\n"
        )
        self.assertIn("CWE-95", _cwes({"app/views.py": src}))


class TestPartB4Cwe295InsecureTransport(unittest.TestCase):
    """Part B4: disable_warnings downgraded to LOW; get_ciphers() inspection clean; real verify=False kept."""

    def test_urllib3_disable_warnings_is_low_not_high(self):
        src = "import urllib3\nurllib3.disable_warnings()\n"
        findings = [f for f in _scan({"pkg/client.py": src}, audit_all=False) if f["cwe"] == "CWE-295"]
        self.assertTrue(findings)
        self.assertTrue(all(f["severity"] == "LOW" for f in findings))
        kept, _ = cli._apply_clean_default(findings)
        self.assertEqual(kept, [])

    def test_ssl_context_get_ciphers_inspection_clean(self):
        src = (
            "class Helper:\n"
            "    @classmethod\n"
            "    def get_available_ciphers(cls):\n"
            "        return cls._create_ssl_context(verify=False).get_ciphers()\n"
        )
        self.assertNotIn("CWE-295", _cwes({"pkg/ssl_.py": src}, audit_all=False))

    def test_hardcoded_verify_false_and_class_attr_tps_retained(self):
        req_src = (
            "import requests\n"
            "def check(url):\n"
            "    return requests.get(url, verify=False)\n"
        )
        cls_src = (
            "class Backend:\n"
            "    verify = False\n"
            "    def connect(self, Connection):\n"
            "        return Connection(verify=self.verify)\n"
        )
        f1 = [f for f in _scan({"httpie/internal/update_warnings.py": req_src}) if f["cwe"] == "CWE-295"]
        f2 = [f for f in _scan({"celery/backends/arangodb.py": cls_src}) if f["cwe"] == "CWE-295"]
        self.assertTrue(any(f["severity"] == "HIGH" for f in f1))
        self.assertTrue(any(f["severity"] == "HIGH" for f in f2))


class TestPartB5ToB8MiscRules(unittest.TestCase):
    """Part B5-B8: CWE-117 %r/ascii, CWE-269 verification probe, CWE-916 WSSE digest, CWE-400 client body.read."""

    def test_cwe117_percent_r_and_ascii_sanitize_specific_arg(self):
        safe_src = (
            "import logging\n"
            "log = logging.getLogger(__name__)\n"
            "def h(req_protocols, known):\n"
            "    log.warning('Protocols %r vs %r', req_protocols, known)\n"
        )
        mixed_safe_src = (
            "import logging\n"
            "log = logging.getLogger(__name__)\n"
            "def h(request, req_protocols, known):\n"
            "    log.warning('%s: protocols %r vs %r', request.remote, req_protocols, known)\n"
        )
        unsafe_src = (
            "import logging\n"
            "from flask import request\n"
            "log = logging.getLogger(__name__)\n"
            "def h():\n"
            "    log.warning('User: %s proto: %r', request.args['user'], request.args['p'])\n"
        )
        self.assertNotIn("CWE-117", _cwes({"app/ws.py": safe_src}, audit_all=False))
        self.assertNotIn("CWE-117", _cwes({"app/ws.py": mixed_safe_src}, audit_all=False))
        self.assertIn("CWE-117", _cwes({"app/ws.py": unsafe_src}, audit_all=False))

    def test_cwe269_privilege_drop_probe_clean_but_bare_setuid_flagged(self):
        probe_src = (
            "import os, errno\n"
            "def drop(uid):\n"
            "    os.setuid(uid)\n"
            "    try:\n"
            "        os.setuid(0)\n"
            "    except OSError as exc:\n"
            "        if exc.errno != errno.EPERM:\n"
            "            raise\n"
            "    else:\n"
            "        raise RuntimeError('Still root!')\n"
        )
        bad_src = "import os\ndef escalate():\n    os.setuid(0)\n"
        bad_swallow_src = (
            "import os\n"
            "def escalate():\n"
            "    try:\n"
            "        os.setuid(0)\n"
            "    except OSError:\n"
            "        pass\n"
        )
        self.assertNotIn("CWE-269", _cwes({"pkg/platforms.py": probe_src}))
        self.assertIn("CWE-269", _cwes({"pkg/priv.py": bad_src}))
        self.assertIn("CWE-269", _cwes({"pkg/priv.py": bad_swallow_src}))

    def test_cwe916_wsse_protocol_digest_clean_but_password_storage_flagged(self):
        wsse_src = (
            "import hashlib\n"
            "def _wsse_username_token(cnonce, iso_now, password):\n"
            "    return hashlib.sha1((cnonce + iso_now + password).encode('utf-8')).digest()\n"
        )
        pw_src = (
            "import hashlib\n"
            "def hash_password(password):\n"
            "    return hashlib.sha1(password.encode()).hexdigest()\n"
        )
        paramiko_src = (
            "from hashlib import sha1\n"
            "def hash_host(tohash):\n"
            "    return sha1(tohash.encode())\n"
        )
        self.assertNotIn("CWE-916", _cwes({"pkg/http.py": wsse_src}))
        self.assertIn("CWE-916", _cwes({"pkg/auth.py": pw_src}))
        self.assertIn("CWE-328", _cwes({"paramiko/config.py": paramiko_src}))

    def test_cwe400_client_request_body_read_clean_in_non_web_module(self):
        client_src = (
            "import zlib\n"
            "def compress_request(request):\n"
            "    return zlib.compress(request.body.read())\n"
        )
        server_src = (
            "from flask import Flask\n"
            "def handle(request):\n"
            "    return request.body.read()\n"
        )
        self.assertNotIn("CWE-400", _cwes({"pkg/uploads.py": client_src}))
        self.assertIn("CWE-400", _cwes({"app/views.py": server_src}))


class TestPartB9ScaDedupAndPartC2TDir(unittest.TestCase):
    """Part B9: SCA dedup across environment markers & dev manifest hold; Part C2: test-root `t/` pruning."""

    def test_sca_deduplicates_same_package_cve_across_markers(self):
        manifest = (
            "pyyaml==5.3.1; python_version < '3.9'\n"
            "pyyaml==5.3.1; python_version >= '3.9' and python_version < '3.11'\n"
            "pyyaml==5.3.1; python_version >= '3.11'\n"
        )
        findings = audit_sca_files({"requirements-test.txt": manifest})
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["lines"], [1, 2, 3])
        self.assertEqual(f["line"], 1)
        self.assertEqual(len(f["markers"]), 3)
        # Simulate import-level REACHABLE then verify dev manifest hold in clean-default.
        f["reachability"] = "REACHABLE"
        f["confidence"] = "HIGH"
        refine_sca_findings_with_reachability(
            findings,
            {"requirements-test.txt": manifest},
            {"app.py": "import yaml\n"},
            filter_unused_cves=True,
        )
        self.assertEqual(f["dependency_scope"], "dev_manifest")
        self.assertEqual(f["sca_hold_reason"], "DEV_MANIFEST_ONLY")
        self.assertEqual(f["confidence"], "LOW")

    def test_test_root_t_dir_pruned_only_when_test_like(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "t" / "unit").mkdir(parents=True)
            (root / "t" / "unit" / "worker.py").write_text("x = 1\n", encoding="utf-8")
            (root / "pkg" / "t").mkdir(parents=True)
            (root / "pkg" / "t" / "prod.py").write_text("y = 2\n", encoding="utf-8")
            paths = {
                p.relative_to(root).as_posix()
                for p in cli._iter_tree_files(root, prune_dirs=cli.NON_PRODUCTION_DIRS, nonprod_markers=True)
            }
            self.assertNotIn("t/unit/worker.py", paths)
            self.assertIn("pkg/t/prod.py", paths)


class TestPartERemainingGuardrails(unittest.TestCase):
    """Additional Part E positive guardrails: CWE-798 SECRET_KEY and CWE-732 chmod 0o666."""

    def test_hardcoded_secret_key_retained(self):
        from scanners.secret_scanner import audit_secret_files
        src = "SECRET_KEY = 'django-insecure-abcdef1234567890abcdef1234567890'\n"
        findings = audit_secret_files({"conduit/settings.py": src})
        ast_cwes = _cwes({"conduit/settings.py": src})
        self.assertTrue(
            "CWE-798" in ast_cwes or any(f.get("cwe") == "CWE-798" for f in findings)
        )

    def test_chmod_0666_retained(self):
        src = "import os\ndef bind_sock(path):\n    os.chmod(path, 0o666)\n"
        self.assertIn("CWE-732", _cwes({"uvicorn/config.py": src}))


class TestForensicAuditPoisonedCases(unittest.TestCase):
    """Expanded poisoned/edge/positive cases from the v5.3.0 forensic audit."""

    # --- Phase 2: CWE-502 true root cause ---
    def test_cwe502_reassigned_param_without_magic_byte_and_aliases(self):
        variants = [
            ("import pickle\nclass B:\n    def d(self, payload):\n"
             "        payload = ensure_bytes(payload)\n"
             "        try:\n            return self.decode(payload)\n"
             "        except Exception:\n            return pickle.loads(payload)\n"),
            ("import _pickle\nclass B:\n    def d(self, payload):\n"
             "        payload = ensure_bytes(payload)\n"
             "        return _pickle.loads(payload)\n"),
            ("import cPickle\nclass B:\n    def d(self, payload):\n"
             "        payload = ensure_bytes(payload)\n"
             "        return cPickle.loads(payload)\n"),
            ("from pickle import loads\nclass B:\n    def d(self, payload):\n"
             "        payload = ensure_bytes(payload)\n"
             "        return loads(payload)\n"),
        ]
        for path in ("celery/backends/database/__init__.py", r"celery\backends\database\__init__.py"):
            for src in variants:
                for aa in (False, True):
                    self.assertIn("CWE-502", _cwes({path: src}, audit_all=aa), f"{path} aa={aa}")

    def test_cwe502_worker_non_ml_fires_and_ml_worker_stays_suppressed(self):
        decomp_src = (
            "import pickle, zlib, gzip, bz2, lzma, base64\n"
            "class WorkerState:\n"
            "    def r1(self, data): return pickle.loads(zlib.decompress(data))\n"
            "    def r2(self, data): return pickle.loads(gzip.decompress(data))\n"
            "    def r3(self, data): return pickle.loads(bz2.decompress(data))\n"
            "    def r4(self, data): return pickle.loads(lzma.decompress(data))\n"
            "    def r5(self, data): return pickle.loads(base64.b64decode(data))\n"
        )
        plain_src = "import pickle\nclass W:\n    def r(self, data): return pickle.loads(data)\n"
        for path in ("celery/worker/state.py", r"celery\worker\state.py"):
            for aa in (False, True):
                self.assertIn("CWE-502", _cwes({path: decomp_src}, audit_all=aa))
                self.assertIn("CWE-502", _cwes({path: plain_src}, audit_all=aa))
        for ml_path in ("ray/worker/state.py", r"ray\worker\state.py", "vllm/worker/state.py", r"vllm\worker\state.py"):
            self.assertNotIn("CWE-502", _cwes({ml_path: plain_src}, audit_all=False))
            self.assertNotIn("CWE-502", _cwes({ml_path: plain_src}, audit_all=True))

    # --- Phase 3.1: CWE-862 ---
    def test_cwe862_sensitive_gets_and_spoofed_routes_still_fire(self):
        routes = [
            ("GET", "/api/admin/users", "return User.query.filter_by(id=1).all()"),
            ("GET", "/api/invoices/<id>", "return Invoice.query.filter_by(id=id).first()"),
            ("GET", "/api/orders/<id>", "return Order.query.filter_by(id=id).first()"),
            ("GET", "/api/export", "return Report.query.filter_by(id=1).all()"),
            ("GET", "/api/users/<id>/email", "return User.query.filter_by(id=id).first()"),
            ("GET", "/api/account/profile", "return Account.query.filter_by(id=1).first()"),
            ("GET", "/api/billing", "return Billing.query.filter_by(id=1).first()"),
            ("GET", "/api/secrets", "return Secret.query.filter_by(id=1).first()"),
            ("POST", "/api/admin/register", "return User.query.filter_by(id=1).first()"),
            ("POST", "/api/users/<id>/token", "return User.query.filter_by(id=id).first()"),
            ("POST", "/api/admin/login-as", "return User.query.filter_by(id=1).first()"),
            ("POST", "/api/register", "u = User.query.filter_by(id=1).first()\n    u.role = 'admin'\n    return u"),
            ("POST", "/api/register", "u = User.query.filter_by(id=1).first()\n    u.is_staff = True\n    return u"),
            ("POST", "/api/register", "u = User.query.filter_by(id=1).first()\n    u.delete()\n    return u"),
            ("PUT", "/api/articles/<slug>", "return Article.query.filter_by(slug=slug).first()"),
            ("PATCH", "/api/articles/<slug>", "return Article.query.filter_by(slug=slug).first()"),
            ("DELETE", "/api/articles/<slug>", "return Article.query.filter_by(slug=slug).first()"),
            ("POST", "/api/login_bypass", "return User.query.filter_by(id=1).first()"),
            ("POST", "/api/unlogin", "return User.query.filter_by(id=1).first()"),
            ("POST", "/api/admin/tokens/revoke", "return Token.query.filter_by(id=1).first()"),
            ("POST", "/api/catalog/register-webhook", "return Hook.query.filter_by(id=1).first()"),
        ]
        for method, path, body in routes:
            src = (
                "from flask import Blueprint\n"
                "bp = Blueprint('x', __name__)\n"
                f"@bp.route('{path}', methods=('{method}',))\n"
                "def view(id=1, slug='s'):\n"
                f"    {body}\n"
            )
            self.assertIn("CWE-862", _cwes({"app/views.py": src}), f"missed {method} {path}")

    def test_cwe862_jwt_optional_unconditional_private_leak_fires(self):
        src = (
            "from flask import Blueprint\n"
            "from flask_jwt_extended import jwt_optional\n"
            "bp = Blueprint('u', __name__)\n"
            "@bp.route('/api/profiles/<username>', methods=('GET',))\n"
            "@jwt_optional\n"
            "def profile(username):\n"
            "    u = User.query.filter_by(username=username).first()\n"
            "    return u.email\n"
        )
        self.assertIn("CWE-862", _cwes({"app/views.py": src}))

    # --- Phase 3.2: CWE-78 ---
    def test_cwe78_tainted_ssh_channel_and_sshclient_fire(self):
        chan_tainted = (
            "from flask import request\n"
            "class S:\n"
            "    def run(self):\n"
            "        chan = self._transport.open_session()\n"
            "        chan.exec_command(request.args['cmd'])\n"
        )
        ssh_client = (
            "import paramiko\n"
            "def run(user_input):\n"
            "    client = paramiko.SSHClient()\n"
            "    client.exec_command(user_input)\n"
        )
        typed_chan_clean = (
            "from paramiko import Channel\n"
            "def run(chan: Channel, command):\n"
            "    chan.exec_command(command)\n"
        )
        self.assertIn("CWE-78", _cwes({"app/ssh.py": chan_tainted}))
        self.assertIn("CWE-78", _cwes({"app/ssh.py": ssh_client}))
        self.assertNotIn("CWE-78", _cwes({"lib/ssh.py": typed_chan_clean}))

    def test_cwe78_cross_file_shell_true_fires(self):
        files = {
            "lib/cmd.py": (
                "from subprocess import Popen\n"
                "def run_cmd(command, shell=False):\n"
                "    return Popen(command, shell=shell)\n"
            ),
            "app/caller.py": (
                "from lib.cmd import run_cmd\n"
                "def go(cmd):\n"
                "    return run_cmd(cmd, shell=True)\n"
            ),
        }
        self.assertIn("CWE-78", _cwes(files))

    def test_cwe78_tainted_os_execv_variants_fire(self):
        for fn in ("execv", "execvp", "execve", "execvpe"):
            extra = ", {}" if fn.endswith("e") else ""
            for expr in ("sys.argv[1]", "os.environ.get('CMD')", "input()", "sys.stdin.readline()"):
                src = (
                    "import os, sys\n"
                    "def go(argv):\n"
                    f"    path = {expr}\n"
                    f"    os.{fn}(path, [path] + argv{extra})\n"
                )
                self.assertIn("CWE-78", _cwes({"bin/run.py": src}), f"missed os.{fn} with {expr}")

    # --- Phase 3.3: CWE-94 ---
    def test_cwe94_tainted_dynamic_import_stays_high_and_non_http_py_write_fires(self):
        imp_src = (
            "from flask import request\n"
            "def load():\n"
            "    return __import__(request.args['mod'])\n"
        )
        imp_findings = [f for f in _scan({"app/views.py": imp_src}, audit_all=False) if f["cwe"] == "CWE-94"]
        self.assertTrue(imp_findings)
        self.assertTrue(all(f["severity"] != "LOW" for f in imp_findings))

        importlib_src = (
            "import importlib\n"
            "from flask import request\n"
            "def load():\n"
            "    return importlib.import_module(request.args['mod'])\n"
        )
        self.assertIn("CWE-94", _cwes({"app/views.py": importlib_src}, audit_all=False))

        write_argv = (
            "import sys\n"
            "def gen():\n"
            "    data = sys.argv[1]\n"
            "    with open('out.py', 'w') as fh:\n"
            "        fh.write(data)\n"
        )
        write_http = (
            "import requests\n"
            "def gen(url):\n"
            "    data = requests.get(url).text\n"
            "    with open('out.py', 'w') as fh:\n"
            "        fh.write(data)\n"
        )
        self.assertIn("CWE-94", _cwes({"tools/gen.py": write_argv}, audit_all=False))
        self.assertIn("CWE-94", _cwes({"tools/gen.py": write_http}, audit_all=False))

    # --- Phase 3.4: CWE-295 ---
    def test_cwe295_disable_warnings_does_not_mask_verify_false_and_reused_ctx_fires(self):
        mixed = (
            "import urllib3, requests\n"
            "urllib3.disable_warnings()\n"
            "def fetch(url):\n"
            "    return requests.get(url, verify=False)\n"
        )
        c295 = [f for f in _scan({"pkg/client.py": mixed}, audit_all=False) if f["cwe"] == "CWE-295"]
        self.assertTrue(any(f["severity"] in ("HIGH", "CRITICAL") for f in c295))

        reused1 = (
            "class H:\n"
            "    def f(self, sock):\n"
            "        ctx = self._create_ssl_context(verify=False)\n"
            "        ctx.get_ciphers()\n"
            "        return ctx.wrap_socket(sock)\n"
        )
        reused2 = (
            "import ssl\n"
            "def f():\n"
            "    ctx = ssl._create_unverified_context()\n"
            "    _ = ctx.get_ciphers()\n"
            "    return ctx\n"
        )
        self.assertIn("CWE-295", _cwes({"pkg/ssl_.py": reused1}))
        self.assertIn("CWE-295", _cwes({"pkg/ssl_.py": reused2}))

    # --- Phase 3.5: CWE-117 ---
    def test_cwe117_percent_and_format_edge_cases(self):
        cases_fire = [
            "log.warning('%s %% %r', request.args['u'], proto)",
            "log.warning('%*s %r', width, request.args['u'], proto)",
            "log.warning('%(a)r %(b)s', {'a': proto, 'b': request.args['u']})",
            "log.warning('{}'.format(request.args['u']))",
            "log.warning(f\"{request.args['u']!s}\")",
        ]
        cases_safe = [
            "log.warning('%r %r', request.args['u'], proto)",
            "log.warning('{0!r}'.format(request.args['u']))",
            "log.warning(f\"{request.args['u']!r}\")",
            "log.warning(f\"{request.args['u']!a}\")",
        ]
        hdr = "import logging\nfrom flask import request\nlog = logging.getLogger(__name__)\ndef h(proto, width):\n    "
        for stmt in cases_fire:
            self.assertIn("CWE-117", _cwes({"app/ws.py": hdr + stmt + "\n"}, audit_all=False), stmt)
        for stmt in cases_safe:
            self.assertNotIn("CWE-117", _cwes({"app/ws.py": hdr + stmt + "\n"}, audit_all=False), stmt)

    # --- Phase 3.6: CWE-269 ---
    def test_cwe269_poisoned_handlers_and_setreuid_still_fire(self):
        bad_cases = [
            "import os\ndef f():\n    try:\n        os.setuid(0)\n    except Exception:\n        pass\n",
            ("import os, errno\ndef f():\n    try:\n        os.setuid(0)\n"
             "    except OSError as e:\n        if e.errno != errno.EPERM:\n            raise\n"),
            ("import os, errno\ndef f():\n    try:\n        os.setuid(0)\n"
             "    except OSError as e:\n        if e.errno == errno.EPERM:\n            raise\n"
             "    else:\n        raise RuntimeError('root')\n"),
            "import os\ndef f(): os.seteuid(0)\n",
            "import os\ndef f(): os.setreuid(0, 0)\n",
        ]
        for src in bad_cases:
            self.assertIn("CWE-269", _cwes({"pkg/priv.py": src}), src)

    # --- Phase 3.7: CWE-916 ---
    def test_cwe916_wsse_in_func_a_does_not_suppress_md5_password_in_func_b(self):
        src = (
            "import hashlib\n"
            "def _wsse_username_token(cnonce, iso_now, password):\n"
            "    return hashlib.sha1((cnonce + iso_now + password).encode()).digest()\n"
            "def store_password(pw):\n"
            "    return hashlib.md5(pw.encode()).hexdigest()\n"
        )
        findings = _scan({"pkg/auth.py": src})
        # Unsalted `md5(pw.encode())` is classified as CWE-759 (HIGH) + CWE-328 (MEDIUM) in Function B;
        # Function A's `_wsse_username_token` MUST NOT suppress Function B.
        self.assertTrue(any(f["cwe"] in ("CWE-916", "CWE-759") and f["line"] >= 4 for f in findings), findings)
        self.assertTrue(any(f["cwe"] == "CWE-328" and f["line"] >= 4 for f in findings), findings)

    # --- Phase 3.8: CWE-400 ---
    def test_cwe400_server_upload_helper_without_flask_import_still_fires(self):
        src = "def handle_upload(request):\n    return request.body.read()\n"
        self.assertIn("CWE-400", _cwes({"pkg/helpers.py": src}))

    # --- Phase 3.9: SCA ---
    def test_sca_partial_cve_overlap_no_duplicate_and_prod_manifest_protection(self):
        from unittest import mock
        adv_map = {
            ((1, 0), 4, 0): [
                ("CVE-A", "CWE-502", "HIGH", "2.0", "pkg", "desc A"),
                ("CVE-B", "CWE-502", "MEDIUM", "2.0", "pkg", "desc B"),
            ],
            ((1, 1), 4, 0): [
                ("CVE-A", "CWE-502", "HIGH", "2.0", "pkg", "desc A"),
            ],
        }
        def fake_match(eco, name, lower, upper, inc):
            return adv_map.get(lower, [])
        manifest = "demo==1.0; python_version < '3.10'\ndemo==1.1; python_version >= '3.10'\n"
        with mock.patch("scanners.sca_scanner.matching_advisories", side_effect=fake_match):
            findings = audit_sca_files({"requirements.txt": manifest})
        all_cves = [c for f in findings for c in f["cves"]]
        self.assertEqual(len(all_cves), len(set(all_cves)), f"Duplicate CVEs: {all_cves}")
        self.assertEqual(set(all_cves), {"CVE-A", "CVE-B"})

        # Production/hybrid manifests must NEVER be classified DEV_MANIFEST_ONLY.
        for prod_name in (
            "requirements.txt", "requirements-prod.txt", "requirements-dev-prod.txt",
            "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock",
        ):
            f = {"file": prod_name, "line": 1, "package": "yaml", "cwe": "CWE-502", "severity": "HIGH",
                 "category": "SCA_VULNERABLE_DEPENDENCY", "ecosystem": "pypi",
                 "confidence": "HIGH", "reachability": "REACHABLE", "message": "m"}
            refine_sca_findings_with_reachability([f], {prod_name: "pyyaml==5.3.1\n"}, {"app.py": "import yaml\n"}, filter_unused_cves=True)
            self.assertNotEqual(f.get("sca_hold_reason"), "DEV_MANIFEST_ONLY", prod_name)

        # DEV_MANIFEST_ONLY must preserve full original severity under --all (filter_unused_cves=False).
        f_dev = {"file": "requirements-dev.txt", "line": 1, "package": "yaml", "cwe": "CWE-502", "severity": "CRITICAL",
                 "category": "SCA_VULNERABLE_DEPENDENCY", "ecosystem": "pypi",
                 "confidence": "HIGH", "reachability": "REACHABLE", "message": "m"}
        refine_sca_findings_with_reachability([f_dev], {"requirements-dev.txt": "pyyaml==5.3.1\n"}, {"app.py": "import yaml\n"}, filter_unused_cves=False)
        self.assertEqual(f_dev["severity"], "CRITICAL")
        self.assertEqual(f_dev["dependency_scope"], "dev_manifest")
        self.assertEqual(f_dev["sca_hold_reason"], "DEV_MANIFEST_ONLY")

    # --- Phase 4: t/ pruning edge cases ---
    def test_t_dir_pruning_include_tests_and_filename_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                "celery/t/unit/worker/test_x.py",
                "pkg/t/auth.py",
                "pkg/t/unit_converter.py",
                "pkg/t/functional_helpers.py",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("x = 1\n", encoding="utf-8")
            default_paths = {
                p.relative_to(root).as_posix()
                for p in cli._iter_tree_files(root, prune_dirs=cli.NON_PRODUCTION_DIRS, nonprod_markers=True)
            }
            include_paths = {
                p.relative_to(root).as_posix()
                for p in cli._iter_tree_files(root, prune_dirs=cli.IGNORED_DIRS, nonprod_markers=False)
            }
            self.assertNotIn("celery/t/unit/worker/test_x.py", default_paths)
            self.assertIn("celery/t/unit/worker/test_x.py", include_paths)
            self.assertIn("pkg/t/auth.py", default_paths)
            self.assertIn("pkg/t/unit_converter.py", default_paths)
            self.assertIn("pkg/t/functional_helpers.py", default_paths)


class TestClosingPassBlockersAndEdgeCases(unittest.TestCase):
    """Tests for the v5.3.0 final closing pass (Tasks 1, 2, and 3)."""

    def test_task1_cross_file_cwe94_via_real_cli(self):
        import json, os, subprocess
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT)
        for loader_src in (
            "def load_plugin(name):\n    return __import__(name)\n",
            "import importlib\ndef load_plugin(name):\n    return importlib.import_module(name)\n",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / "loader.py").write_text(loader_src, encoding="utf-8")
                (d / "app.py").write_text(
                    "from flask import Flask, request\n"
                    "from loader import load_plugin\n\n"
                    "app = Flask(__name__)\n\n"
                    "@app.route('/run')\n"
                    "def run():\n"
                    "    mod = request.args.get('mod')\n"
                    "    return str(load_plugin(mod))\n",
                    encoding="utf-8",
                )
                for extra in ([], ["--all"]):
                    proc = subprocess.run(
                        [sys.executable, str(REPO_ROOT / "cli.py"),
                         "scan", str(d), "--no-cache", "--format", "json", *extra],
                        capture_output=True, text=True, env=env, cwd=str(REPO_ROOT), shell=False,
                    )
                    self.assertIn(proc.returncode, (0, 1), proc.stderr)
                    fs = json.loads(proc.stdout)["findings"]
                    c94 = [f for f in fs if f["cwe"] == "CWE-94"]
                    self.assertTrue(c94, f"Missing CWE-94 for extra={extra} loader={loader_src!r}: {fs}")
                    self.assertTrue(
                        any(f["severity"] in ("HIGH", "CRITICAL") and f["category"] == "CODE_INJECTION" for f in c94),
                        f"Wrong severity/category for extra={extra}: {c94}",
                    )
        # Untainted helper stays quiet in clean-default and LOW in --all via real CLI.
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "util.py").write_text("def import_object(name):\n    return __import__(name)\n", encoding="utf-8")
            p_def = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cli.py"),
                 "scan", str(d), "--no-cache", "--format", "json"],
                capture_output=True, text=True, env=env, cwd=str(REPO_ROOT), shell=False,
            )
            p_all = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cli.py"),
                 "scan", str(d), "--no-cache", "--format", "json", "--all"],
                capture_output=True, text=True, env=env, cwd=str(REPO_ROOT), shell=False,
            )
            self.assertEqual(json.loads(p_def.stdout)["findings"], [])
            all_c94 = [f for f in json.loads(p_all.stdout)["findings"] if f["cwe"] == "CWE-94"]
            self.assertTrue(all_c94 and all(f["severity"] == "LOW" for f in all_c94), all_c94)

    def test_task2_safe_equivalents_stay_quiet(self):
        self.assertNotIn("CWE-95", _cwes({"safe/eval.py": "x = eval('1 + 2')\n"}))
        self.assertNotIn("CWE-78", _cwes({
            "safe/proc.py": (
                "import asyncio\n"
                "def ok():\n"
                "    loop = asyncio.new_event_loop()\n"
                "    loop.run_until_complete(loop.subprocess_exec(lambda: P(), ['echo', 'hi']))\n"
            )
        }))
        self.assertNotIn("CWE-295", _cwes({
            "safe/http.py": (
                "import requests\n"
                "def ok():\n"
                "    return requests.get('http://localhost:8000/health', verify=False)\n"
            )
        }))

    def test_task3_t_dir_regular_file_named_unit_not_pruned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            t_dir = root / "pkg" / "t"
            t_dir.mkdir(parents=True)
            (t_dir / "unit").write_text("not a dir\n", encoding="utf-8")
            (t_dir / "prod.py").write_text("x = 1\n", encoding="utf-8")
            paths = {
                p.relative_to(root).as_posix()
                for p in cli._iter_tree_files(root, prune_dirs=cli.NON_PRODUCTION_DIRS, nonprod_markers=True)
            }
            self.assertIn("pkg/t/prod.py", paths)

    def test_task3_sca_pep503_normalization_and_merged_message(self):
        from unittest import mock
        adv = [("CVE-X", "CWE-502", "HIGH", "2.0", "foo-bar", "desc X")]
        manifest = "Foo_Bar==1.0; python_version < '3.10'\nfoo-bar==1.1; python_version >= '3.10'\n"
        with mock.patch("scanners.sca_scanner.matching_advisories", return_value=adv):
            findings = audit_sca_files({"requirements.txt": manifest})
        self.assertEqual(len(findings), 1)
        self.assertIn("also declared as:", findings[0]["message"])
        self.assertEqual(findings[0]["lines"], [1, 2])
        # DEV_MANIFEST_ONLY message no longer claims "only declared in".
        f_dev = {"file": "requirements-dev.txt", "line": 1, "package": "yaml", "cwe": "CWE-502",
                 "severity": "HIGH", "category": "SCA_VULNERABLE_DEPENDENCY", "ecosystem": "pypi",
                 "confidence": "HIGH", "reachability": "REACHABLE", "message": "m"}
        refine_sca_findings_with_reachability([f_dev], {"requirements-dev.txt": "pyyaml==5.3.1\n"}, {}, filter_unused_cves=True)
        self.assertNotIn("only declared in", f_dev["message"])
        self.assertIn("from dev/test manifest", f_dev["message"])

    def test_task3_cwe862_unguarded_return_after_if_and_dynamic_role(self):
        uncond_src = (
            "from flask import Blueprint\n"
            "from flask_jwt_extended import jwt_optional, current_user\n"
            "bp = Blueprint('u', __name__)\n"
            "@bp.route('/api/profiles/<username>', methods=('GET',))\n"
            "@jwt_optional\n"
            "def profile(username):\n"
            "    if current_user:\n"
            "        log.info('authed')\n"
            "    u = User.query.filter_by(username=username).first()\n"
            "    return u.email\n"
        )
        dyn_role_src = (
            "from flask import Blueprint, request\n"
            "bp = Blueprint('u', __name__)\n"
            "@bp.route('/api/register', methods=('POST',))\n"
            "def register():\n"
            "    u = User.query.filter_by(id=1).first()\n"
            "    u.role = request.json.get('role')\n"
            "    return u\n"
        )
        self.assertIn("CWE-862", _cwes({"app/views.py": uncond_src}))
        self.assertIn("CWE-862", _cwes({"app/views.py": dyn_role_src}))

    def test_task3_cwe78_cross_file_dynamic_shell_and_kwargs(self):
        for call_stmt in ("return run_cmd(cmd, shell=flag)", "return run_cmd(cmd, **kw)"):
            files = {
                "lib/cmd.py": (
                    "from subprocess import Popen\n"
                    "def run_cmd(command, shell=False):\n"
                    "    return Popen(command, shell=shell)\n"
                ),
                "app/caller.py": (
                    "from lib.cmd import run_cmd\n"
                    "def go(cmd, flag=False, **kw):\n"
                    f"    {call_stmt}\n"
                ),
            }
            self.assertIn("CWE-78", _cwes(files), call_stmt)
        # Non-web CLI daemon self-reexec stays clean.
        self.assertNotIn("CWE-78", _cwes({
            "pkg/daemon.py": "import os\ndef _exec_daemon(path, argv):\n    os.execv(path, [path] + argv)\n"
        }))

    def test_task3_cwe502_celery_db_backend_via_real_cli(self):
        import json, os, subprocess
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT)
        db_src = (
            "import logging, pickle\n"
            "logger = logging.getLogger(__name__)\n"
            "def ensure_bytes(s): return s\n"
            "class DatabaseBackend:\n"
            "    def decode(self, payload): return payload\n"
            "    def _get_task_meta_for(self, tid): return self._decode_stored_result(tid)\n"
            "    def _decode_stored_result(self, payload):\n"
            "        if payload is None: return payload\n"
            "        payload = ensure_bytes(payload)\n"
            "        try:\n"
            "            return self.decode(payload)\n"
            "        except Exception:\n"
            "            if payload[:1] != b'\\x80': raise\n"
            "            logger.warning('falling back', exc_info=True)\n"
            "            return pickle.loads(payload)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "celery" / "backends" / "database" / "__init__.py"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(db_src, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cli.py"),
                 "scan", str(tmp), "--no-cache", "--all", "--format", "json"],
                capture_output=True, text=True, env=env, cwd=str(REPO_ROOT), shell=False,
            )
            self.assertIn(proc.returncode, (0, 1), proc.stderr)
            fs = json.loads(proc.stdout)["findings"]
            self.assertTrue(any(f["cwe"] == "CWE-502" for f in fs), fs)


class TestV530FinalHardeningFixes(unittest.TestCase):
    """Focused tests for the 3 final surgical hardening fixes."""

    def test_fix1_cwe94_cross_file_wrapped_expressions(self):
        cases = [
            "def load_plugin(name):\n    return __import__(name.strip())\n",
            "import importlib\ndef load_plugin(name):\n    return importlib.import_module(f'plugins.{name}')\n",
            "import importlib\ndef load_plugin(name):\n    return importlib.import_module('plugins.' + name)\n",
            "def load_plugin(name):\n    return __import__(str(name))\n",
        ]
        app_src = (
            "from flask import Flask, request\n"
            "from loader import load_plugin\n"
            "app = Flask(__name__)\n"
            "@app.route('/load')\n"
            "def run():\n"
            "    mod = request.args['mod']\n"
            "    return load_plugin(mod)\n"
        )
        for loader_src in cases:
            for audit_all in (False, True):
                fs = [
                    f for f in _scan({"app.py": app_src, "loader.py": loader_src}, audit_all=audit_all)
                    if f["cwe"] == "CWE-94"
                ]
                self.assertTrue(fs, f"missed CWE-94 (audit_all={audit_all}) for:\n{loader_src}")
                self.assertTrue(
                    any(f["severity"] == "CRITICAL" and f["category"] == "CODE_INJECTION" for f in fs),
                    f"expected CRITICAL CODE_INJECTION (audit_all={audit_all}) in {fs}",
                )

    def test_fix1_cwe94_untainted_and_allowlist_safe(self):
        untainted = "def import_object(name):\n    return __import__(name.strip())\n"
        self.assertNotIn("CWE-94", _cwes({"lib/util.py": untainted}, audit_all=False))
        all_fs = [f for f in _scan({"lib/util.py": untainted}, audit_all=True) if f["cwe"] == "CWE-94"]
        self.assertTrue(all_fs)
        self.assertTrue(all(f["severity"] == "LOW" for f in all_fs))

        allow_loader = (
            "ALLOWED = {'a': 'pkg.a'}\n"
            "def load_plugin(name):\n"
            "    return __import__(ALLOWED[name])\n"
        )
        app_src = (
            "from flask import Flask, request\n"
            "from loader import load_plugin\n"
            "app = Flask(__name__)\n"
            "@app.route('/load')\n"
            "def run():\n"
            "    return load_plugin(request.args['mod'])\n"
        )
        self.assertNotIn("CWE-94", _cwes({"app.py": app_src, "loader.py": allow_loader}, audit_all=False))

    def test_fix2_cwe95_fstring_and_format_deterministic(self):
        tp_cases = [
            "def run(op):\n    return eval(f'run_{op}()')\n",
            "def run(tmpl, x):\n    return eval(tmpl.format(x))\n",
            "def run():\n    return eval('run_{}()'.format('ok'))\n",
        ]
        for src in tp_cases:
            self.assertIn("CWE-95", _cwes({"app/expr.py": src}), src)

        safe_cases = [
            "eval('1 + 2')\n",
            "eval(f'1 + {2}')\n",
            "eval('{0} + {1}'.format(1, 2))\n",
            "from decimal import Decimal\ndef calc(val: Decimal):\n    return eval(f'{val} + 1')\n",
        ]
        for src in safe_cases:
            self.assertNotIn("CWE-95", _cwes({"app/expr.py": src}), src)

    def test_fix3_cwe295_proxymanager_alias_resolution(self):
        import_alias = (
            "import ssl\n"
            "from urllib3 import ProxyManager as PM\n"
            "http = PM('http://localhost:3128/', cert_reqs=ssl.CERT_NONE)\n"
        )
        var_alias = (
            "import ssl, urllib3\n"
            "PM = urllib3.ProxyManager\n"
            "http = PM('http://localhost:3128/', cert_reqs=ssl.CERT_NONE)\n"
        )
        localhost_req = (
            "import requests\n"
            "requests.get('http://localhost:8000/health', verify=False)\n"
        )
        self.assertIn("CWE-295", _cwes({"app/net.py": import_alias}, audit_all=False))
        self.assertIn("CWE-295", _cwes({"app/net.py": var_alias}, audit_all=False))
        self.assertNotIn("CWE-295", _cwes({"app/net.py": localhost_req}, audit_all=False))


if __name__ == "__main__":
    unittest.main()
