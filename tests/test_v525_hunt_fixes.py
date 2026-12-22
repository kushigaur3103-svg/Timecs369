"""Focused positive/negative regression tests for v5.2.5 batch (Items A, B, C, D, F1, F3).

Item E (CWE-78 constant-only cross-file callers) was intentionally paused at the
stop-gate because `cross_file_engine.py` does not expose a reusable reverse caller map.
"""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ast_scanner import TaintTracker
import cli
from scanners import cve_index
import secret_scanner


def _scan(files: dict[str, str]):
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        tracker = TaintTracker(files=files, parser_mode="hybrid")
        _, _, edges = tracker.analyze()
        findings = cli._findings_for(tracker, edges)
    return findings


class TestItemF1CleanDefaultSeverityFloor(unittest.TestCase):
    """LOW/UNKNOWN findings must never bypass min-severity via early allowlist returns."""

    def test_low_reachable_sca_dropped_at_medium_floor(self):
        finding = {
            "cwe": "CWE-918",
            "category": cli.SCA_CATEGORY,
            "reachability": "REACHABLE",
            "severity": "LOW",
            "confidence": "HIGH",
        }
        self.assertFalse(cli._clean_default_keep(finding, min_severity="MEDIUM"))
        self.assertTrue(cli._clean_default_keep(finding, min_severity="LOW"))

    def test_low_and_unknown_exploitable_medium_cwes_dropped(self):
        for sev in ("LOW", "UNKNOWN", ""):
            finding = {
                "cwe": "CWE-601",
                "severity": sev,
                "confidence": "HIGH",
            }
            self.assertFalse(cli._clean_default_keep(finding, min_severity="MEDIUM"))

    def test_medium_exploitable_and_high_critical_kept(self):
        for cwe, sev in (
            ("CWE-601", "MEDIUM"),
            ("CWE-776", "MEDIUM"),
            ("CWE-918", "HIGH"),
            ("CWE-78", "CRITICAL"),
        ):
            finding = {
                "cwe": cwe,
                "severity": sev,
                "confidence": "HIGH",
            }
            self.assertTrue(cli._clean_default_keep(finding, min_severity="MEDIUM"))
        reachable_med = {
            "cwe": "CWE-918",
            "category": cli.SCA_CATEGORY,
            "reachability": "REACHABLE",
            "severity": "MEDIUM",
            "confidence": "HIGH",
        }
        self.assertTrue(cli._clean_default_keep(reachable_med, min_severity="MEDIUM"))


class TestItemF3OsvCweSpecificity(unittest.TestCase):
    """_extract_osv_cwe prefers concrete weakness CWEs over broad umbrellas."""

    def test_prefers_specific_over_broad(self):
        self.assertEqual(
            cve_index._extract_osv_cwe({"database_specific": {"cwe_ids": ["CWE-200", "CWE-611"]}}),
            "CWE-611",
        )
        self.assertEqual(
            cve_index._extract_osv_cwe({"database_specific": {"cwe_ids": ["CWE-20", "CWE-502"]}}),
            "CWE-502",
        )

    def test_preserves_upstream_order_tie_breaker(self):
        self.assertEqual(
            cve_index._extract_osv_cwe({"database_specific": {"cwe_ids": ["CWE-79", "CWE-89"]}}),
            "CWE-79",
        )
        self.assertEqual(
            cve_index._extract_osv_cwe({"database_specific": {"cwe_ids": ["CWE-200"]}}),
            "CWE-200",
        )
        self.assertEqual(
            cve_index._extract_osv_cwe({"database_specific": {"cwe_ids": []}}),
            "CWE-1395",
        )


class TestItemDCwe798RegexAlternation(unittest.TestCase):
    """Pure >=3-keyword regex alternations in regex APIs are suppressed; real secrets stay loud."""

    def test_regex_alternation_fstring_re_compile_clean(self):
        src = (
            "import re\n"
            "secret_names = (\n"
            "    r'password|passwd|secret|secret_key|api_key|apikey|'\n"
            "    r'access_token|auth_token|token'\n"
            ")\n"
            "PAT = re.compile(rf'(?i)(?:{secret_names})\\s*=\\s*(\\S+)')\n"
        )
        sec_hits = [
            f for f in secret_scanner.scan_text(src, "pkg/sanitize.py")
            if f.detector == "hardcoded_credential_variable"
        ]
        self.assertEqual(sec_hits, [])
        ast_hits = [f for f in _scan({"pkg/sanitize.py": src}) if f["cwe"] == "CWE-798"]
        self.assertEqual(ast_hits, [])

    def test_real_secret_in_sanitize_py_still_flagged(self):
        fake_key = "sk-" + "AbCdEf1234567890" + "ZyXwVu9876543210"
        src = f'api_key = "{fake_key}"\n'
        sec_hits = secret_scanner.scan_text(src, "pkg/sanitize.py")
        self.assertTrue(sec_hits)
        ast_hits = [f for f in _scan({"pkg/sanitize.py": src}) if f["cwe"] == "CWE-798"]
        self.assertTrue(ast_hits)

    def test_pipe_delimited_secret_outside_regex_api_still_flagged(self):
        src = 'password = "alpha|beta|gamma"\n'
        sec_hits = [
            f for f in secret_scanner.scan_text(src, "pkg/config.py")
            if f.detector == "hardcoded_credential_variable"
        ]
        self.assertTrue(sec_hits)
        ast_hits = [f for f in _scan({"pkg/config.py": src}) if f["cwe"] == "CWE-798"]
        self.assertTrue(ast_hits)

    def test_cross_scope_and_case_mismatch_regex_bypass_still_flagged(self):
        src = (
            "import re\n"
            "def fn_a():\n"
            '    SECRET_KEY = "alpha|beta|gamma"\n'
            "    return SECRET_KEY\n"
            "def fn_b(secret_key):\n"
            '    return re.compile(rf"({secret_key})")\n'
        )
        sec_hits = [
            f for f in secret_scanner.scan_text(src, "pkg/app.py")
            if f.detector == "hardcoded_credential_variable"
        ]
        self.assertTrue(sec_hits, "secret_scanner must flag fn_a SECRET_KEY")
        ast_hits = [f for f in _scan({"pkg/app.py": src}) if f["cwe"] == "CWE-798"]
        self.assertTrue(ast_hits, "ast_scanner must flag fn_a SECRET_KEY")

    def test_nested_shadowed_param_does_not_suppress_outer_secret(self):
        src = (
            "import re\n"
            "def outer():\n"
            '    secret_key = "alpha|beta|gamma"\n'
            "    def inner(secret_key):\n"
            '        return re.compile(rf"({secret_key})")\n'
            "    return secret_key, inner\n"
        )
        sec_hits = [
            f for f in secret_scanner.scan_text(src, "pkg/app.py")
            if f.detector == "hardcoded_credential_variable"
        ]
        self.assertTrue(sec_hits)
        ast_hits = [f for f in _scan({"pkg/app.py": src}) if f["cwe"] == "CWE-798"]
        self.assertTrue(ast_hits)

    def test_module_constant_exact_case_in_function_re_compile_clean(self):
        src = (
            "import re\n"
            'SECRET_NAMES = "password|passwd|secret|api_key"\n'
            "def build():\n"
            '    return re.compile(rf"({SECRET_NAMES})")\n'
        )
        sec_hits = [
            f for f in secret_scanner.scan_text(src, "pkg/sanitize.py")
            if f.detector == "hardcoded_credential_variable"
        ]
        self.assertEqual(sec_hits, [])
        ast_hits = [f for f in _scan({"pkg/sanitize.py": src}) if f["cwe"] == "CWE-798"]
        self.assertEqual(ast_hits, [])

    def test_dotted_attr_does_not_match_bare_local_in_re_compile(self):
        import ast as _ast
        from tcs_config import is_regex_keyword_alternation_in_regex_api

        src = (
            "import re\n"
            "class Cfg:\n"
            "    def __init__(self, password):\n"
            '        self.password = "alpha|beta|gamma"\n'
            '        self.pat = re.compile(rf"{password}")\n'
        )
        tree = _ast.parse(src)
        assign = next(n for n in _ast.walk(tree) if isinstance(n, _ast.Assign) and isinstance(n.targets[0], _ast.Attribute))
        self.assertFalse(
            is_regex_keyword_alternation_in_regex_api(
                "alpha|beta|gamma", "self.password", tree=tree, value_node=assign.value
            )
        )
        ast_hits = [f for f in _scan({"pkg/cfg.py": src}) if f["cwe"] == "CWE-798"]
        self.assertTrue(ast_hits, "ast_scanner must flag self.password")
        # Note: secret_scanner.py:1046-1052 only collects ast.Name targets, not ast.Attribute.
        sec_hits = [
            f for f in secret_scanner.scan_text(src, "pkg/cfg.py")
            if f.detector == "hardcoded_credential_variable"
        ]
        self.assertEqual(sec_hits, [])


class TestItemACwe22FastApiUploadFile(unittest.TestCase):
    """FastAPI UploadFile (single or container-unpacked) filename flows into file writes."""

    def test_list_uploadfile_endswith_join_open_flagged(self):
        src = (
            "import os\n"
            "import shutil\n"
            "from typing import List\n"
            "from fastapi import FastAPI, File, UploadFile\n"
            "app = FastAPI()\n"
            "UPLOAD_FOLDER = '/tmp/uploads'\n"
            "@app.post('/upload')\n"
            "async def upload(files: List[UploadFile] = File(default=[])):\n"
            "    for file in files:\n"
            "        if not file.filename.endswith(('.txt', '.pdf')):\n"
            "            raise ValueError('bad')\n"
            "        file_path = os.path.join(UPLOAD_FOLDER, file.filename)\n"
            "        with open(file_path, 'wb') as f:\n"
            "            shutil.copyfileobj(file.file, f)\n"
        )
        hits = [f for f in _scan({"app.py": src}) if f["cwe"] == "CWE-22"]
        self.assertTrue(hits, "Expected CWE-22 for List[UploadFile] -> for file in files -> open('wb')")
        self.assertTrue(any(f["severity"] in ("HIGH", "CRITICAL") for f in hits))

    def test_single_uploadfile_path_div_write_bytes_flagged(self):
        src = (
            "from pathlib import Path\n"
            "from fastapi import FastAPI, UploadFile\n"
            "app = FastAPI()\n"
            "BASE = Path('/tmp/uploads')\n"
            "@app.post('/up')\n"
            "async def up(file: UploadFile):\n"
            "    target = BASE / file.filename\n"
            "    target.write_bytes(b'data')\n"
        )
        hits = [f for f in _scan({"app.py": src}) if f["cwe"] == "CWE-22"]
        self.assertTrue(hits, "Expected CWE-22 for UploadFile -> Path / filename -> write_bytes")

    def test_safe_uuid_and_contained_basename_clean(self):
        src = (
            "import os\n"
            "import uuid\n"
            "from pathlib import Path\n"
            "from typing import List\n"
            "from fastapi import FastAPI, File, UploadFile\n"
            "app = FastAPI()\n"
            "BASE = Path('/tmp/uploads').resolve()\n"
            "@app.post('/safe')\n"
            "async def safe_upload(files: List[UploadFile] = File(default=[])):\n"
            "    for file in files:\n"
            "        safe_name = str(uuid.uuid4()) + '.txt'\n"
            "        target = (BASE / os.path.basename(safe_name)).resolve()\n"
            "        if not target.is_relative_to(BASE):\n"
            "            raise ValueError('escape')\n"
            "        with open(target, 'wb') as f:\n"
            "            f.write(b'ok')\n"
        )
        hits = [f for f in _scan({"app.py": src}) if f["cwe"] == "CWE-22"]
        self.assertEqual(hits, [])

    def test_uploadfile_resolve_is_relative_to_write_bytes_clean(self):
        src = (
            "from pathlib import Path\n"
            "from fastapi import FastAPI, UploadFile\n"
            "app = FastAPI()\n"
            "BASE = Path('/tmp/uploads').resolve()\n"
            "@app.post('/safe2')\n"
            "async def safe2(file: UploadFile):\n"
            "    target = (BASE / file.filename).resolve()\n"
            "    if not target.is_relative_to(BASE):\n"
            "        raise ValueError('escape')\n"
            "    target.write_bytes(b'ok')\n"
        )
        hits = [f for f in _scan({"app.py": src}) if f["cwe"] == "CWE-22"]
        self.assertEqual(hits, [])

    def test_uploadfile_is_relative_to_without_resolve_still_flagged(self):
        src = (
            "from pathlib import Path\n"
            "from fastapi import FastAPI, UploadFile\n"
            "app = FastAPI()\n"
            "BASE = Path('/tmp/uploads').resolve()\n"
            "@app.post('/bad')\n"
            "async def bad(file: UploadFile):\n"
            "    target = BASE / file.filename\n"
            "    if not target.is_relative_to(BASE):\n"
            "        raise ValueError('escape')\n"
            "    target.write_bytes(b'ok')\n"
        )
        hits = [f for f in _scan({"app.py": src}) if f["cwe"] == "CWE-22"]
        self.assertTrue(hits, "is_relative_to without resolve() must stay flagged")


class TestItemBAiAgentReplTools(unittest.TestCase):
    """LangChain Python REPL tool instantiations flagged CWE-94 HIGH."""

    def test_repl_tools_and_alias_flagged_high(self):
        src = (
            "from langchain_experimental.tools import PythonREPLTool as PR, PythonAstREPLTool\n"
            "import langchain_community.utilities as lc_utils\n"
            "t1 = PR()\n"
            "t2 = PythonAstREPLTool()\n"
            "t3 = lc_utils.PythonREPL()\n"
        )
        hits = [f for f in _scan({"agent.py": src}) if f["cwe"] == "CWE-94"]
        lines = sorted(h["line"] for h in hits)
        self.assertEqual(lines, [3, 4, 5])
        for h in hits:
            self.assertEqual(h["severity"], "HIGH")

    def test_ordinary_tool_import_only_and_user_class_clean(self):
        src_tool = (
            "from langchain.tools import Tool\n"
            "def get_current_time():\n"
            "    return 'now'\n"
            "t = Tool(name='time', func=get_current_time, description='time')\n"
        )
        self.assertEqual([f for f in _scan({"agent.py": src_tool}) if f["cwe"] == "CWE-94"], [])

        src_import_only = (
            "from langchain_experimental.tools import PythonREPLTool\n"
            "# PythonREPLTool() mentioned in comment only\n"
            'DOC = "PythonAstREPLTool() in string"\n'
        )
        self.assertEqual([f for f in _scan({"agent.py": src_import_only}) if f["cwe"] == "CWE-94"], [])

        src_unrelated = (
            "class PythonREPLTool:\n"
            "    pass\n"
            "x = PythonREPLTool()\n"
        )
        self.assertEqual([f for f in _scan({"custom.py": src_unrelated}) if f["cwe"] == "CWE-94"], [])


class TestItemCJoblibLoadCwe502(unittest.TestCase):
    """joblib.load is registered as CWE-502; constant literal stays suppressed."""

    def test_tainted_joblib_load_flagged(self):
        src = (
            "import joblib\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.route('/load')\n"
            "def load_model():\n"
            "    p = request.args.get('model')\n"
            "    return joblib.load(p)\n"
        )
        hits = [f for f in _scan({"serve.py": src}) if f["cwe"] == "CWE-502"]
        self.assertTrue(hits, "Expected CWE-502 for tainted joblib.load")

    def test_constant_joblib_load_clean(self):
        src = (
            "import joblib\n"
            "m = joblib.load('model.pkl')\n"
        )
        hits = [f for f in _scan({"local.py": src}) if f["cwe"] == "CWE-502"]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
