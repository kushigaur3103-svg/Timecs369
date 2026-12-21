"""Regression tests for TimeCodeSecurity v5.2.4 minimal patch (Gaps 1, 2, 3, 5).

Designed to be fast, deterministic, RAM-safe, and runnable both locally and in
GitHub Actions cloud (`python -m unittest tests/test_v524_regressions.py`).
No hardcoded personal paths or static secret literals are used anywhere.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import ast_scanner
from ast_scanner import TaintTracker, _ast_parse_compat, _normalize_future_py_syntax
import cli
from cross_file_engine import CrossFileTaintEngine
from scanners import cve_index, sca_scanner
from symbol_indexer import GlobalSymbolIndex, _read_and_parse_one
from tcs.parallel_scanner import compute_effective_parse_plan


def _scan_tracker(files: dict[str, str], parser_mode: str = "hybrid"):
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        tracker = TaintTracker(files=files, parser_mode=parser_mode)
        _, _, edges = tracker.analyze()
        findings = cli._findings_for(tracker, edges)
    return tracker, findings, stderr_buf.getvalue()


class TestGap1ParserRescueAndCrossFile(unittest.TestCase):
    """Gap 1: provenance logging, token-safe compat rewrite, and CrossEngine coverage."""

    def test_ast_parse_compat_preserves_strings_comments_and_lines(self):
        src = (
            'NOTE = "except A, B: t\\"not_a_tstring\\""\n'
            '# comment: t"still a comment"\n'
            'MULTILINE = """\n'
            'lazy import os\n'
            'except A, B:\n'
            'type X = int\n'
            '"""\n'
            'def fn():\n'
            '    try:\n'
            '        return 1\n'
            '    except LookupError, TypeError:\n'
            '        return 2\n'
        )
        norm = _normalize_future_py_syntax(src)
        # Line count must be unchanged.
        self.assertEqual(len(src.splitlines()), len(norm.splitlines()))
        # String literals, comments, and multiline strings must stay untouched.
        self.assertIn('NOTE = "except A, B: t\\"not_a_tstring\\""', norm)
        self.assertIn('# comment: t"still a comment"', norm)
        self.assertIn("lazy import os\nexcept A, B:\ntype X = int\n", norm)
        # Real Python 3.14 unparenthesized multi-except is normalized.
        self.assertIn("except (LookupError, TypeError):", norm)
        tree = _ast_parse_compat(src, "compat_check.py")
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef))
        self.assertEqual(fn.lineno, 8)
        handler = fn.body[0].handlers[0]
        self.assertEqual(handler.lineno, 11)

    @unittest.skipIf(sys.version_info >= (3, 14), "Python 3.14 parses unparenthesized except natively")
    def test_py314_except_rescued_as_compat_and_finds_cwe295_and_crossfile(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fetch_py = root / "fetch.py"
            routes_py = root / "routes.py"
            fetch_src = (
                "import httpx\n"
                "def do_fetch(url):\n"
                "    try:\n"
                "        return httpx.get(url, verify=False)\n"
                "    except LookupError, TypeError:\n"
                "        return None\n"
            )
            routes_src = (
                "from flask import Flask, request\n"
                "from fetch import do_fetch\n"
                "app = Flask(__name__)\n"
                "@app.route('/')\n"
                "def index():\n"
                "    return str(do_fetch(request.args.get('url')))\n"
            )
            fetch_py.write_text(fetch_src, encoding="utf-8")
            routes_py.write_text(routes_src, encoding="utf-8")

            # Use >10 files so parallel_scanner triggers the native-parse -> rescue path.
            files = {str(fetch_py): fetch_src, str(routes_py): routes_src}
            for i in range(10):
                p = root / f"pad_{i}.py"
                s = f"VALUE_{i} = {i}\n"
                p.write_text(s, encoding="utf-8")
                files[str(p)] = s

            tracker, findings, stderr = _scan_tracker(files)
            self.assertEqual(tracker.rescued_files.get(str(fetch_py)), "compat")
            self.assertIn("[RESCUED-SYNTAX-COMPAT]", stderr)
            self.assertIn("rescued_compat=1", stderr)
            self.assertNotIn("[RESCUED-TREESITTER] " + str(fetch_py), stderr)
            self.assertEqual(tracker.skipped_files, {})
            self.assertTrue(any(f["cwe"] == "CWE-295" for f in findings), findings)

            # _cross_scan_ast_trees must include compat-rescued complete ASTs.
            cross_trees = cli._cross_scan_ast_trees(tracker)
            self.assertIsNotNone(cross_trees)
            self.assertIn(str(fetch_py.resolve()), cross_trees)

            # SymbolIndex + _read_and_parse_one must also index the rescued file.
            entry = _read_and_parse_one(str(fetch_py))
            self.assertIsNotNone(entry["tree"])
            idx = GlobalSymbolIndex(root).build(ast_trees=cross_trees)
            self.assertIn("fetch", idx.modules)
            self.assertIn("do_fetch", idx.modules["fetch"].definitions)

            # CrossFileTaintEngine must not drop the rescued module.
            engine = CrossFileTaintEngine(root, ast_trees=cross_trees)
            engine.run()
            self.assertIn("fetch", engine.indexer.modules)

    @unittest.skipIf(sys.version_info >= (3, 12), "Python 3.12+ parses PEP 695 natively")
    def test_pep695_rescued_by_treesitter_and_included_in_cross_index(self):
        pep695_src = (
            "class Box[T]:\n"
            "    def get(self, item: T) -> T:\n"
            "        return item\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod_p = root / "modern.py"
            mod_p.write_text(pep695_src, encoding="utf-8")
            files = {str(mod_p): pep695_src}
            for i in range(11):
                p = root / f"helper_{i}.py"
                s = f"H_{i} = {i}\n"
                p.write_text(s, encoding="utf-8")
                files[str(p)] = s
            tracker, _findings, stderr = _scan_tracker(files)
            self.assertEqual(tracker.rescued_files.get(str(mod_p)), "treesitter")
            self.assertIn("[RESCUED-TREESITTER]", stderr)
            self.assertIn("rescued_treesitter=1", stderr)
            cross_trees = cli._cross_scan_ast_trees(tracker)
            self.assertIn(str(mod_p.resolve()), cross_trees)
            entry = _read_and_parse_one(str(mod_p))
            self.assertIsNotNone(entry["tree"])

    def test_unrecoverable_broken_syntax_stays_skipped_and_excluded_from_cross(self):
        broken = "\n".join(f"def broken_{i}(:\n    pass" for i in range(40)) + "\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bp = root / "broken.py"
            bp.write_text(broken, encoding="utf-8")
            gp = root / "good.py"
            good = "def ok():\n    return 1\n"
            gp.write_text(good, encoding="utf-8")
            tracker, _findings, _stderr = _scan_tracker({str(bp): broken, str(gp): good})
            self.assertIn(str(bp), tracker.skipped_files)
            self.assertEqual(tracker.parse_stats["unparseable"], 1)
            cross_trees = cli._cross_scan_ast_trees(tracker)
            self.assertNotIn(str(bp.resolve()), cross_trees)
            self.assertIn(str(gp.resolve()), cross_trees)


class TestGap2PrecisionAndZeroFN(unittest.TestCase):
    """Gap 2: paired negative (FP) and positive (TP) regression tests."""

    def test_ast_parse_compat_preserves_multiline_fstring_and_raw_tstring(self):
        src = (
            'def fn(x):\n'
            '    msg = f"""\n'
            'except A, B:\n'
            'lazy import os\n'
            '{x}\n'
            '"""\n'
            '    raw = tr"hi {x}"\n'
            '    return msg, raw\n'
        )
        norm = _normalize_future_py_syntax(src)
        self.assertIn('raw = rf"hi {x}"', norm)
        if getattr(tokenize_mod := __import__("tokenize"), "FSTRING_START", None) is not None:
            self.assertIn("except A, B:\nlazy import os\n", norm)
        else:
            # On Python 3.11 multiline f-strings emit a single STRING token and stay untouched too.
            self.assertIn("except A, B:\nlazy import os\n", norm)

    def test_fk_disabler_dual_dialect_safe_vs_tainted_mutation(self):
        safe_src = (
            "from sqlalchemy import text\n"
            "class ForeignKeyDisabler:\n"
            "    def __init__(self, connection, dialect_name):\n"
            "        self.connection = connection\n"
            "        self.is_postgres = dialect_name == 'postgresql'\n"
            "        self._initial_fk_state = None\n"
            "    def __enter__(self):\n"
            "        if self.is_postgres:\n"
            "            self._initial_fk_state = self.connection.execute(text('SHOW session_replication_role;')).scalar()\n"
            "            self.connection.execute(text(\"SET session_replication_role = 'replica';\"))\n"
            "        else:\n"
            "            self._initial_fk_state = self.connection.execute(text('PRAGMA foreign_keys;')).scalar()\n"
            "            self.connection.execute(text('PRAGMA foreign_keys = OFF;'))\n"
            "    def __exit__(self, exc_type, exc_val, exc_tb):\n"
            "        if self.is_postgres:\n"
            "            initial_state = self._initial_fk_state or 'origin'\n"
            "            self.connection.execute(text(f\"SET session_replication_role = '{initial_state}';\"))\n"
            "        else:\n"
            "            initial_state = self._initial_fk_state or 'ON'\n"
            "            self.connection.execute(text(f'PRAGMA foreign_keys = {initial_state};'))\n"
        )
        _, safe_findings, _ = _scan_tracker({"fk_safe.py": safe_src})
        self.assertEqual([f for f in safe_findings if f["cwe"] == "CWE-89"], [], safe_findings)

        # Positive TP: tainted write to self._initial_fk_state in another method must stay loud.
        vuln_src = safe_src.replace(
            "self._initial_fk_state = None",
            "self._initial_fk_state = None\n    def override(self, req):\n        self._initial_fk_state = req.args.get('role')",
        )
        _, vuln_findings, _ = _scan_tracker({"fk_vuln.py": vuln_src})
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in vuln_findings), vuln_findings)

        # Positive TP: tuple-unpacked write to self._initial_fk_state must fail closed.
        unpack_src = safe_src.replace(
            "self._initial_fk_state = None",
            "self._initial_fk_state = None\n    def unpack(self, request):\n        self._initial_fk_state, _ = request.args.get('x'), 1",
        )
        _, unpack_findings, _ = _scan_tracker({"fk_unpack.py": unpack_src})
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in unpack_findings), unpack_findings)

        # Positive TP: setattr write to self._initial_fk_state must fail closed.
        setattr_src = safe_src.replace(
            "self._initial_fk_state = None",
            "self._initial_fk_state = None\n    def dynset(self, request):\n        setattr(self, '_initial_fk_state', request.args.get('x'))",
        )
        _, setattr_findings, _ = _scan_tracker({"fk_setattr.py": setattr_src})
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in setattr_findings), setattr_findings)

    def test_literal_sequences_comp_safe_vs_mutated_or_tainted(self):
        safe_src = (
            "from textwrap import dedent\n"
            "from sqlalchemy import text\n"
            "class Exporter:\n"
            "    def restore(self, connection, data, table_name):\n"
            "        table = self.meta.tables[table_name]\n"
            "        sequences = [('a_id_seq', 'a'), ('b_id_seq', 'b')]\n"
            "        sql = '\\n'.join([\n"
            "            f\"SELECT SETVAL('{seq}', (SELECT MAX(id) FROM {table}));\"\n"
            "            for seq, table in sequences\n"
            "        ])\n"
            "        connection.execute(text(dedent(sql)))\n"
        )
        _, safe_findings, _ = _scan_tracker({"seq_safe.py": safe_src})
        self.assertEqual([f for f in safe_findings if f["cwe"] == "CWE-89"], [], safe_findings)

        # Positive TP 1: .append() mutation on sequences must stay loud.
        mutated_src = safe_src.replace(
            "sql = '\\n'.join([",
            "sequences.append((table_name, table_name))\n        sql = '\\n'.join([",
        )
        _, mut_findings, _ = _scan_tracker({"seq_mut.py": mutated_src})
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in mut_findings), mut_findings)

        # Positive TP 2: dynamic/untrusted element in tuple must stay loud.
        tainted_src = safe_src.replace(
            "[('a_id_seq', 'a'), ('b_id_seq', 'b')]",
            "[('a_id_seq', table_name), ('b_id_seq', 'b')]",
        )
        _, taint_findings, _ = _scan_tracker({"seq_taint.py": tainted_src})
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in taint_findings), taint_findings)

        # Positive TP 3: bare RHS alias mutation (`alias = sequences; alias.append(...)`) stays loud.
        alias_src = safe_src.replace(
            "sql = '\\n'.join([",
            "alias = sequences\n        alias.append((table_name, table_name))\n        sql = '\\n'.join([",
        )
        _, alias_findings, _ = _scan_tracker({"seq_alias.py": alias_src})
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in alias_findings), alias_findings)

    def test_mark_safe_escaped_literal_replaces_safe_vs_tainted(self):
        safe_src = (
            "from django.utils.html import escape\n"
            "from django.utils.safestring import mark_safe\n"
            "def mangle_link(s):\n"
            "    escaped = str(escape(s))\n"
            "    for fragment in ('.', '://'):\n"
            "        escaped = escaped.replace(fragment, f'<span>{fragment}</span>')\n"
            "    return mark_safe(escaped)\n"
        )
        _, safe_findings, _ = _scan_tracker({"xss_safe.py": safe_src})
        self.assertEqual([f for f in safe_findings if f["cwe"] == "CWE-79"], [], safe_findings)

        vuln_src = (
            "from django.utils.html import escape\n"
            "from django.utils.safestring import mark_safe\n"
            "def mangle_link(request):\n"
            "    escaped = str(escape('ok'))\n"
            "    escaped = escaped.replace('.', request.GET.get('x'))\n"
            "    return mark_safe(escaped)\n"
        )
        _, vuln_findings, _ = _scan_tracker({"xss_vuln.py": vuln_src})
        self.assertTrue(any(f["cwe"] == "CWE-79" for f in vuln_findings), vuln_findings)

    def test_whoogle_regex_guard_with_dot_and_dollar_stays_detected_cwe22(self):
        src = (
            "import os, re\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.route('/config')\n"
            "def config():\n"
            "    name = os.path.normpath(request.args.get('name'))\n"
            "    if not re.match(r'^[A-Za-z0-9_.+-]+$', name):\n"
            "        return 'bad', 400\n"
            "    with open(os.path.join('/cfg', name), 'r', encoding='utf-8') as f:\n"
            "        return f.read()\n"
        )
        _, findings, _ = _scan_tracker({"routes.py": src})
        self.assertTrue(any(f["cwe"] == "CWE-22" for f in findings), findings)


class TestGap3ScaMessagingAndJsonFields(unittest.TestCase):
    """Gap 3: honest transitive & import-level wording plus additive JSON fields."""

    def test_unreachable_and_import_level_reachable_messages(self):
        manifests = {"requirements.txt": "certifi==2025.8.3\ncryptography==41.0.0\n"}
        findings = sca_scanner.audit_sca_files(manifests)
        self.assertTrue(findings)
        # Only cryptography is imported directly; certifi is not.
        sca_scanner.tag_reachability(
            findings,
            {"cryptography": ("app.py", 1)},
            include_floor_note=False,
        )
        by_pkg = {f["package"]: f for f in findings}
        if "certifi" in by_pkg:
            msg = by_pkg["certifi"]["message"]
            self.assertEqual(by_pkg["certifi"]["reachability"], "UNREACHABLE_MANIFEST_ONLY")
            self.assertIn("no direct import found", msg)
            self.assertIn("transitive usage", msg)
            self.assertNotIn("dormant pin", msg)
            self.assertNotIn("default table confidence floor", msg)
        crypto = by_pkg["cryptography"]
        self.assertEqual(crypto["reachability"], "REACHABLE")
        self.assertEqual(crypto["reachability_granularity"], "import_level")
        self.assertIn("import-level", crypto["message"])
        self.assertIn("specific vulnerable API usage not verified", crypto["message"])

    def test_extract_osv_cwe_preserves_upstream_id(self):
        data = {"database_specific": {"cwe_ids": ["CWE-252", "CWE-787"]}}
        self.assertEqual(cve_index._extract_osv_cwe(data), "CWE-252")
        self.assertEqual(cve_index._extract_osv_cwe({}), "CWE-1395")

    def test_scope_sca_json_exposes_import_scan_python_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "requirements.txt").write_text("pyyaml==5.3\n", encoding="utf-8")
            (root / "app.py").write_text("import yaml\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cli.py"), "scan", str(root),
                 "--scope", "sca", "--no-cache", "--format", "json"],
                capture_output=True, text=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["scope_breakdown"]["python"]["discovered"], 0)
            self.assertEqual(payload["import_scan_python_files"], 1)
            msg = payload["findings"][0]["message"]
            self.assertNotIn("default table confidence floor", msg)
            self.assertEqual(payload["findings"][0]["reachability_granularity"], "import_level")


class TestGap5UxLogsAndMissingPath(unittest.TestCase):
    """Gap 5: single-source parse plan, auxiliary reconciliation, missing path order."""

    def test_effective_parse_plan_single_and_treesitter_use_one_worker(self):
        p_single = compute_effective_parse_plan(1, 4, "hybrid")
        self.assertEqual(p_single["effective_workers"], 1)
        self.assertEqual(p_single["parse_threads"], 1)
        p_ts = compute_effective_parse_plan(50, 4, "treesitter")
        self.assertEqual(p_ts["effective_workers"], 1)
        self.assertEqual(p_ts["parse_mode"], "single")

    def test_missing_path_fails_before_banner_or_policy(self):
        missing = Path(tempfile.gettempdir()) / "timecs_definitely_missing_v524_xyz"
        env = dict(os.environ)
        env["TIMECS_FORCE_BANNER"] = "1"
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "cli.py"), "scan", str(missing), "--format", "json"],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "incomplete")
        self.assertNotIn("workers", proc.stderr)
        self.assertNotIn("[INF] policy", proc.stderr)
        self.assertNotIn("TIMECS", proc.stderr.splitlines()[0] if proc.stderr else "")


class TestGap6SyntheticSecretLock(unittest.TestCase):
    """Runtime-constructed synthetic secret lock (no literal tokens in repo)."""

    def test_runtime_github_token_detected_in_env_and_py(self):
        tok = "ghp_" + ("a1B2c3D4" * 4) + "xYz9"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").write_text(f"GITHUB_TOKEN={tok}\n", encoding="utf-8")
            (root / "app.py").write_text(f'TOKEN = "{tok}"\n', encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cli.py"), "scan", str(root),
                 "--all", "--no-cache", "--format", "json"],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            files_with_798 = {
                Path(f["file"]).name for f in payload["findings"] if f["cwe"] == "CWE-798"
            }
            self.assertTrue({".env", "app.py"}.issubset(files_with_798), files_with_798)


if __name__ == "__main__":
    unittest.main()
