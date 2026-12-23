"""Positive and negative regression tests for the v5.2.5 root-cause batch (Items 1-6)."""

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
from cross_file_engine import CrossFileTaintEngine
import secret_scanner


def _scan(files: dict[str, str], audit_all: bool = False):
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        tracker = TaintTracker(files=files, parser_mode="hybrid", audit_all=audit_all)
        _, _, edges = tracker.analyze()
        findings = cli._findings_for(tracker, edges)
    return findings


def _scan_cross_file_suppressed(file_map: dict[str, str]):
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        abs_files: dict[str, str] = {}
        for rel, src in file_map.items():
            full = root / rel
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_text(src, encoding="utf-8")
            abs_files[str(full.resolve())] = src
        findings = _scan(abs_files)
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            engine = CrossFileTaintEngine(root)
            engine.run()
            findings = cli._suppress_cross_file_sanitized(findings, engine)
        return findings


class TestItem1LocalCliJoblibAndPythonStartup(unittest.TestCase):
    """Item 1: local-CLI joblib.load & PYTHONSTARTUP eval(compile(...)) FPs stay clean;
    web/UploadFile/HTTP/MCP/arbitrary-env cases remain flagged."""

    def test_local_cli_argparse_joblib_load_clean(self):
        src = (
            "import argparse\n"
            "import joblib\n"
            "def run_from_up_bin(binary_path: str):\n"
            "    return joblib.load(binary_path)\n"
            "def run(path: str):\n"
            "    return run_from_up_bin(path)\n"
            "def main():\n"
            "    parser = argparse.ArgumentParser()\n"
            "    parser.add_argument('path')\n"
            "    args = parser.parse_args()\n"
            "    return run(args.path)\n"
        )
        hits = [f for f in _scan({"console_run.py": src}) if f["cwe"] == "CWE-502"]
        self.assertEqual(hits, [])

    def test_web_upload_http_mcp_joblib_load_still_flagged(self):
        src_http = (
            "import joblib\n"
            "from fastapi import FastAPI, UploadFile\n"
            "app = FastAPI()\n"
            "@app.post('/load')\n"
            "async def load_model(file: UploadFile):\n"
            "    return joblib.load(file.file)\n"
        )
        self.assertTrue([f for f in _scan({"web.py": src_http}) if f["cwe"] == "CWE-502"])

        src_mcp = (
            "import joblib\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('demo')\n"
            "@mcp.tool()\n"
            "def load_model(model_path: str):\n"
            "    return joblib.load(model_path)\n"
        )
        self.assertTrue([f for f in _scan({"srv.py": src_mcp}) if f["cwe"] == "CWE-502"])

        src_lib = (
            "import joblib\n"
            "def load_model(model_path: str):\n"
            "    return joblib.load(model_path)\n"
        )
        self.assertTrue([f for f in _scan({"lib.py": src_lib}) if f["cwe"] == "CWE-502"])

    def test_local_cli_joblib_load_imported_by_other_module_stays_flagged(self):
        files = {
            "cli_runner.py": (
                "import argparse\n"
                "import joblib\n"
                "def run_from_up_bin(binary_path: str):\n"
                "    return joblib.load(binary_path)\n"
                "def main():\n"
                "    parser = argparse.ArgumentParser()\n"
                "    parser.add_argument('path')\n"
                "    args = parser.parse_args()\n"
                "    return run_from_up_bin(args.path)\n"
            ),
            "web_caller.py": (
                "from cli_runner import run_from_up_bin\n"
                "def handle(p: str):\n"
                "    return run_from_up_bin(p)\n"
            ),
        }
        hits = [f for f in _scan(files) if f["cwe"] == "CWE-502"]
        self.assertTrue(hits, "Imported CLI joblib helper must fail safe and stay flagged")

    def test_click_command_pythonstartup_eval_clean(self):
        src = (
            "import os\n"
            "import click\n"
            "@click.command('shell')\n"
            "def shell_command():\n"
            "    ctx = {}\n"
            "    startup = os.environ.get('PYTHONSTARTUP')\n"
            "    if startup and os.path.isfile(startup):\n"
            "        with open(startup) as f:\n"
            "            eval(compile(f.read(), startup, 'exec'), ctx)\n"
        )
        hits = [f for f in _scan({"cli_shell.py": src}) if f["cwe"] == "CWE-95"]
        self.assertEqual(hits, [])

    def test_arbitrary_env_and_http_eval_still_flagged(self):
        src_env = (
            "import os\n"
            "import click\n"
            "@click.command('shell')\n"
            "def shell_command():\n"
            "    ctx = {}\n"
            "    startup = os.environ.get('USER_SCRIPT')\n"
            "    if startup and os.path.isfile(startup):\n"
            "        with open(startup) as f:\n"
            "            eval(compile(f.read(), startup, 'exec'), ctx)\n"
        )
        self.assertTrue([f for f in _scan({"cli_bad.py": src_env}) if f["cwe"] == "CWE-95"])

        src_http = (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.route('/eval')\n"
            "def do_eval():\n"
            "    code = request.args.get('code')\n"
            "    return str(eval(code))\n"
        )
        self.assertTrue([f for f in _scan({"app.py": src_http}) if f["cwe"] == "CWE-95"])

        src_mcp = (
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('demo')\n"
            "@mcp.tool()\n"
            "def run_code(code: str):\n"
            "    return str(eval(code))\n"
        )
        self.assertTrue([f for f in _scan({"mcp_eval.py": src_mcp}) if f["cwe"] == "CWE-95"])

    def test_pythonstartup_edge_cases_stay_flagged(self):
        # 1. Default arg on os.environ.get("PYTHONSTARTUP", "/tmp/x.py")
        src_default = (
            "import os\n"
            "import click\n"
            "@click.command('shell')\n"
            "def shell_command():\n"
            "    ctx = {}\n"
            "    startup = os.environ.get('PYTHONSTARTUP', '/tmp/fallback.py')\n"
            "    if startup and os.path.isfile(startup):\n"
            "        with open(startup) as f:\n"
            "            eval(compile(f.read(), startup, 'exec'), ctx)\n"
        )
        self.assertTrue([f for f in _scan({"cli_def.py": src_default}) if f["cwe"] == "CWE-95"])

        # 2. Fake .command decorator without click/typer import
        src_fake_cmd = (
            "import os\n"
            "class Fake:\n"
            "    def command(self, name): return lambda f: f\n"
            "fake = Fake()\n"
            "@fake.command('shell')\n"
            "def shell_command():\n"
            "    ctx = {}\n"
            "    startup = os.environ.get('PYTHONSTARTUP')\n"
            "    if startup:\n"
            "        with open(startup) as f:\n"
            "            eval(compile(f.read(), startup, 'exec'), ctx)\n"
        )
        self.assertTrue([f for f in _scan({"cli_fake.py": src_fake_cmd}) if f["cwe"] == "CWE-95"])

        # 3. Reassigned startup variable before eval
        src_rebind_startup = (
            "import os\n"
            "import click\n"
            "@click.command('shell')\n"
            "def shell_command(other_path):\n"
            "    ctx = {}\n"
            "    startup = os.environ.get('PYTHONSTARTUP')\n"
            "    startup = other_path\n"
            "    with open(startup) as f:\n"
            "        eval(compile(f.read(), startup, 'exec'), ctx)\n"
        )
        self.assertTrue([f for f in _scan({"cli_rebind.py": src_rebind_startup}) if f["cwe"] == "CWE-95"])

        # 4. f rebound inside with-block
        src_rebind_f = (
            "import os\n"
            "import click\n"
            "@click.command('shell')\n"
            "def shell_command(other_path):\n"
            "    ctx = {}\n"
            "    startup = os.environ.get('PYTHONSTARTUP')\n"
            "    with open(startup) as f:\n"
            "        f = open(other_path)\n"
            "        eval(compile(f.read(), startup, 'exec'), ctx)\n"
        )
        self.assertTrue([f for f in _scan({"cli_rebind_f.py": src_rebind_f}) if f["cwe"] == "CWE-95"])

        # 5. eval outside the matching with-block
        src_outside = (
            "import os\n"
            "import click\n"
            "@click.command('shell')\n"
            "def shell_command(other_path):\n"
            "    ctx = {}\n"
            "    startup = os.environ.get('PYTHONSTARTUP')\n"
            "    with open(startup) as f:\n"
            "        pass\n"
            "    f = open(other_path)\n"
            "    eval(compile(f.read(), startup, 'exec'), ctx)\n"
        )
        self.assertTrue([f for f in _scan({"cli_out.py": src_outside}) if f["cwe"] == "CWE-95"])


class TestItem2DocsSiteNonProdExclusion(unittest.TestCase):
    """Item 2: `docs_site` is pruned by default and restored with `--include-tests`."""

    def test_docs_site_excluded_by_default_included_with_flag(self):
        self.assertIn("docs_site", cli.EXTRA_NON_PRODUCTION_DIRS)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir).resolve()
            (root / "src").mkdir()
            (root / "docs_site").mkdir()
            (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (root / "docs_site" / "build.py").write_text("y = 2\n", encoding="utf-8")

            default_files = [
                Path(p).relative_to(root).as_posix()
                for p in cli._collect_files(root, skip_non_production=True)
            ]
            include_files = [
                Path(p).relative_to(root).as_posix()
                for p in cli._collect_files(root, skip_non_production=False)
            ]
            self.assertIn("src/app.py", default_files)
            self.assertNotIn("docs_site/build.py", default_files)
            self.assertIn("docs_site/build.py", include_files)


class TestItem3McpToolSourcesAndNaiveSqlGuard(unittest.TestCase):
    """Item 3: @mcp.tool()/@mcp.resource() params are untrusted sources;
    `.strip().lower().startswith('select')` is NOT a SQLi sanitizer; parameterized stays clean."""

    def test_mcp_tool_naive_select_prefix_flags_cwe89(self):
        src = (
            "import sqlite3\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "conn = sqlite3.connect('db.sqlite')\n"
            "mcp = FastMCP('SQLite')\n"
            "@mcp.tool()\n"
            "def sql_query(query: str) -> str:\n"
            "    if not query.strip().lower().startswith('select'):\n"
            "        return 'denied'\n"
            "    return str(conn.execute(query).fetchall())\n"
        )
        hits = [f for f in _scan({"sqlite_srv.py": src}) if f["cwe"] == "CWE-89"]
        self.assertTrue(hits, "Expected CWE-89 for @mcp.tool() conn.execute(query)")

    def test_mcp_resource_fstring_sql_flags_cwe89(self):
        src = (
            "import sqlite3\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "conn = sqlite3.connect('db.sqlite')\n"
            "mcp = FastMCP('SQLite')\n"
            "@mcp.resource('schema://sqlite/{table}')\n"
            "def get_schema(table: str) -> str:\n"
            "    return str(conn.execute(f'SELECT * FROM {table}').fetchall())\n"
        )
        hits = [f for f in _scan({"sqlite_res.py": src}) if f["cwe"] == "CWE-89"]
        self.assertTrue(hits, "Expected CWE-89 for @mcp.resource() f-string SQL")

    def test_mcp_resource_parameterized_query_clean(self):
        src = (
            "import sqlite3\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "conn = sqlite3.connect('db.sqlite')\n"
            "mcp = FastMCP('SQLite')\n"
            "@mcp.resource('schema://sqlite/{table}')\n"
            "def get_schema(table: str) -> str:\n"
            "    return str(conn.execute('SELECT sql FROM sqlite_master WHERE name=?', (table,)).fetchone())\n"
        )
        hits = [f for f in _scan({"sqlite_safe.py": src}) if f["cwe"] == "CWE-89"]
        self.assertEqual(hits, [])

    def test_mcp_custom_server_alias_tool_flags_cwe89(self):
        src = (
            "import sqlite3\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "conn = sqlite3.connect('db.sqlite')\n"
            "server = FastMCP('SQLite')\n"
            "@server.tool()\n"
            "def run_sql(query: str) -> str:\n"
            "    return str(conn.execute(query).fetchall())\n"
        )
        hits = [f for f in _scan({"custom_srv.py": src}) if f["cwe"] == "CWE-89"]
        self.assertTrue(hits, "Expected CWE-89 for @server.tool() with FastMCP import")


class TestItem4ConstantOnlyCwe78Callers(unittest.TestCase):
    """Item 4 (Item E): internal `subprocess.run(cmd.split())` suppressed ONLY when
    >=1 caller exists and ALL call sites pass compile-time constant string literals."""

    def test_internal_helper_all_constant_callers_suppressed(self):
        files = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls', timeout=10):\n"
                "    return subprocess.run(cmd.split(), check=False, capture_output=True, text=True, timeout=timeout)\n"
            ),
            "pkg/sysinfo.py": (
                "from pkg.util import run_cmd\n"
                "def collect(flag):\n"
                "    a = run_cmd('nvidia-smi')\n"
                "    cmd = 'git diff'\n"
                "    if flag:\n"
                "        cmd += ' --submodule=diff'\n"
                "    b = run_cmd(cmd + ' HEAD')\n"
                "    return a, b\n"
            ),
        }
        hits = [f for f in _scan_cross_file_suppressed(files) if f["cwe"] == "CWE-78"]
        self.assertEqual(hits, [])

    def test_dynamic_or_uncalled_or_entrypoint_still_flagged(self):
        dynamic_files = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "pkg/sysinfo.py": (
                "from pkg.util import run_cmd\n"
                "def collect(user_arg):\n"
                "    run_cmd('ls')\n"
                "    return run_cmd(user_arg)\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(dynamic_files) if f["cwe"] == "CWE-78"])

        uncalled_files = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(uncalled_files) if f["cwe"] == "CWE-78"])

        exported_files = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "__all__ = ['run_cmd']\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "pkg/sysinfo.py": (
                "from pkg.util import run_cmd\n"
                "def collect():\n"
                "    return run_cmd('ls')\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(exported_files) if f["cwe"] == "CWE-78"])

    def test_pkg_import_reexport_bare_attr_lambda_and_global_stay_flagged(self):
        # Package import `from pkg import util` with dynamic arg must stay flagged.
        pkg_dyn = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "pkg/caller.py": (
                "from pkg import util\n"
                "def f(x):\n"
                "    util.run_cmd('ls')\n"
                "    return util.run_cmd(x)\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(pkg_dyn) if f["cwe"] == "CWE-78"])

        # Re-export `from pkg import run_cmd` via __init__.py with dynamic arg must stay flagged.
        reexp_dyn = {
            "pkg/__init__.py": "from pkg.util import run_cmd\n",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "app.py": (
                "from pkg import run_cmd\n"
                "def f(x):\n"
                "    return run_cmd(x)\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(reexp_dyn) if f["cwe"] == "CWE-78"])

        # Bare attribute reference `cb = util.run_cmd` must fail safe.
        bare_attr = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "pkg/caller.py": (
                "from pkg import util\n"
                "def f():\n"
                "    util.run_cmd('ls')\n"
                "    cb = util.run_cmd\n"
                "    return cb\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(bare_attr) if f["cwe"] == "CWE-78"])

        # Lambda calling run_cmd must fail safe.
        lam_files = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "pkg/caller.py": (
                "from pkg.util import run_cmd\n"
                "def f():\n"
                "    run_cmd('ls')\n"
                "    return lambda x: run_cmd(x)\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(lam_files) if f["cwe"] == "CWE-78"])

        # Module-level global variable passed to run_cmd must fail safe (mutable externally).
        global_files = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "pkg/caller.py": (
                "from pkg.util import run_cmd\n"
                "CMD = 'ls'\n"
                "def f():\n"
                "    return run_cmd(CMD)\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(global_files) if f["cwe"] == "CWE-78"])

        # Dynamic getattr(util, name) must fail safe.
        dyn_getattr = {
            "pkg/__init__.py": "",
            "pkg/util.py": (
                "import subprocess\n"
                "def run_cmd(cmd='ls'):\n"
                "    return subprocess.run(cmd.split(), check=False)\n"
            ),
            "pkg/caller.py": (
                "from pkg import util\n"
                "def f(name):\n"
                "    util.run_cmd('ls')\n"
                "    return getattr(util, name)\n"
            ),
        }
        self.assertTrue([f for f in _scan_cross_file_suppressed(dyn_getattr) if f["cwe"] == "CWE-78"])


class TestItem5CrossFileCorsDefault(unittest.TestCase):
    """Item 5: `allow_origins=settings.ALLOWED_ORIGINS` traced to fallback `['*']`
    emits CWE-942 at MEDIUM severity; explicit safe origin stays clean."""

    def test_cross_file_parse_list_from_env_wildcard_default_emits_medium(self):
        files = {
            "app/core/config.py": (
                "import os\n"
                "def parse_list_from_env(key, default=None):\n"
                "    val = os.getenv(key)\n"
                "    return val.split(',') if val else (default or [])\n"
                "class Settings:\n"
                "    def __init__(self):\n"
                "        self.ALLOWED_ORIGINS = parse_list_from_env('ALLOWED_ORIGINS', ['*'])\n"
                "settings = Settings()\n"
            ),
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from fastapi.middleware.cors import CORSMiddleware\n"
                "from app.core.config import settings\n"
                "app = FastAPI()\n"
                "app.add_middleware(\n"
                "    CORSMiddleware,\n"
                "    allow_origins=settings.ALLOWED_ORIGINS,\n"
                "    allow_credentials=True,\n"
                "    allow_methods=['*'],\n"
                "    allow_headers=['*'],\n"
                ")\n"
            ),
        }
        hits = [f for f in _scan(files) if f["cwe"] == "CWE-942"]
        self.assertTrue(hits, "Expected CWE-942 for cross-file wildcard default")
        self.assertTrue(all(h.get("severity") == "MEDIUM" for h in hits), f"Expected MEDIUM severity, got {hits}")

    def test_cross_file_pydantic_field_wildcard_default_emits_medium(self):
        files = {
            "app/config.py": (
                "from pydantic import Field\n"
                "class Settings:\n"
                "    ALLOWED_ORIGINS: list[str] = Field(default=['*'])\n"
                "settings = Settings()\n"
            ),
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from fastapi.middleware.cors import CORSMiddleware\n"
                "from app.config import settings\n"
                "app = FastAPI()\n"
                "app.add_middleware(\n"
                "    CORSMiddleware,\n"
                "    allow_origins=settings.ALLOWED_ORIGINS,\n"
                "    allow_credentials=True,\n"
                ")\n"
            ),
        }
        hits = [f for f in _scan(files) if f["cwe"] == "CWE-942"]
        self.assertTrue(hits)
        self.assertTrue(all(h.get("severity") == "MEDIUM" for h in hits))

    def test_cross_file_explicit_origin_default_clean(self):
        files = {
            "app/config.py": (
                "class Settings:\n"
                "    ALLOWED_ORIGINS: list[str] = ['https://app.example.com']\n"
                "settings = Settings()\n"
            ),
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from fastapi.middleware.cors import CORSMiddleware\n"
                "from app.config import settings\n"
                "app = FastAPI()\n"
                "app.add_middleware(\n"
                "    CORSMiddleware,\n"
                "    allow_origins=settings.ALLOWED_ORIGINS,\n"
                "    allow_credentials=True,\n"
                ")\n"
            ),
        }
        hits = [f for f in _scan(files) if f["cwe"] == "CWE-942"]
        self.assertEqual(hits, [])

    def test_cross_file_suffix_collision_and_dict_get_stay_clean(self):
        # `myconfig.py` must NOT match `from config import settings` (`"/" + mod_rel`).
        # `dict.get(...)` must NOT match env helper fallback detection.
        files = {
            "myconfig.py": (
                "class Settings:\n"
                "    ALLOWED_ORIGINS = ['*']\n"
                "settings = Settings()\n"
            ),
            "config.py": (
                "DATA = {}\n"
                "class Settings:\n"
                "    ALLOWED_ORIGINS = DATA.get('origins', ['*'])\n"
                "settings = Settings()\n"
            ),
            "main.py": (
                "from fastapi import FastAPI\n"
                "from fastapi.middleware.cors import CORSMiddleware\n"
                "from config import settings\n"
                "app = FastAPI()\n"
                "app.add_middleware(\n"
                "    CORSMiddleware,\n"
                "    allow_origins=settings.ALLOWED_ORIGINS,\n"
                "    allow_credentials=True,\n"
                ")\n"
            ),
        }
        hits = [f for f in _scan(files) if f["cwe"] == "CWE-942"]
        self.assertEqual(hits, [])


class TestItem6PlaceholderDbUriComment(unittest.TestCase):
    """Item 6: pure comment placeholder DB URI is skipped; real URIs remain flagged."""

    def test_placeholder_comment_skipped_and_real_uris_flagged(self):
        placeholder = "# e.g. postgresql://user:password@host:port/db\n"
        self.assertEqual(secret_scanner.scan_text(placeholder, filename="sanitize.py"), [])

        real_code = 'DB_URL = "postgresql://admin:Sup3rS3cr3t!@prod-db.internal:5432/app"\n'
        self.assertTrue(secret_scanner.scan_text(real_code, filename="config.py"))

        real_comment = "# old: postgresql://admin:Sup3rS3cr3t!@prod-db.internal:5432/app\n"
        self.assertTrue(secret_scanner.scan_text(real_comment, filename="config.py"))


if __name__ == "__main__":
    unittest.main()
