from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import ast_scanner
import cli

REPO_ROOT = Path(__file__).resolve().parent.parent


def _scan_source(source: str, file_path: str = "app.py", parser_mode: str = "hybrid"):
    code = textwrap.dedent(source).lstrip("\n")
    tracker = ast_scanner.TaintTracker(source=code, file_path=file_path, parser_mode=parser_mode)
    _, _, edges = tracker.analyze()
    return tracker, cli._findings_for(tracker, edges)


def _run_cli(*args: str):
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "cli.py"), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    return proc


# ─── BUG 1: PEP 695 Generic Syntax on Python 3.11 ──────────────────────────────


@pytest.mark.parametrize("parser_mode", ["hybrid", "treesitter"])
def test_bug1_pep695_parses_and_detects_sqli_with_exact_lineno(parser_mode):
    source = textwrap.dedent(
        """
        from flask import request
        import sqlite3

        type Alias[T] = list[T]

        class ModelHelper[T: object]:
            item: T | None = None

            def placeholder(self) -> ...:
                pass

            def classify(self, val: int) -> str:
                match val:
                    case 1:
                        return "one"
                    case _:
                        return "other"

            def fix_hour_only_tz[T: BaseModel](cls, data: T) -> T:
                self.item = data
                return data

            def find_match[T: BaseModel](cls, match_value: str, *, store_map: dict[str, T]) -> T | None:
                user_id = request.args.get("id")
                conn = sqlite3.connect("app.db")
                conn.cursor().execute(f"SELECT * FROM users WHERE id = '{user_id}'")
                return store_map.get(match_value)
        """
    ).lstrip("\n")

    vuln_line = next(i for i, line in enumerate(source.splitlines(), 1) if "conn.cursor().execute" in line)
    tracker, findings = _scan_source(source, "pep695_vuln.py", parser_mode=parser_mode)
    assert tracker.skipped_files == {}, f"Unexpected skipped files: {tracker.skipped_files}"
    sqli = [f for f in findings if f["cwe"] == "CWE-89"]
    assert sqli, f"Expected CWE-89 inside PEP 695 function under parser_mode={parser_mode}"
    assert any(f["line"] == vuln_line for f in sqli), f"Expected line {vuln_line}, got {[f['line'] for f in sqli]}"


# ─── BUG 2A: CWE-79 mark_safe after HTML escaping ──────────────────────────────


def test_bug2a_mark_safe_after_escape_safe_and_vuln_pair():
    safe_loop = """
    from django.utils.html import escape
    from django.utils.safestring import mark_safe

    def mangle_link(s: str):
        escaped = str(escape(s))
        for fragment in (".", "://"):
            escaped = escaped.replace(fragment, f"<span>{fragment}</span>")
        return mark_safe(escaped)
    """
    _, safe_findings = _scan_source(safe_loop, "hc_safe.py")
    assert [f for f in safe_findings if f["cwe"] == "CWE-79"] == []

    safe_chain = """
    from django.utils.html import escape
    from django.utils.safestring import mark_safe

    def nl2br(s: str):
        return mark_safe(str(escape(s)).replace("\\n", "<br>"))
    """
    _, chain_findings = _scan_source(safe_chain, "hc_chain.py")
    assert [f for f in chain_findings if f["cwe"] == "CWE-79"] == []

    vuln_concat = """
    from django.utils.html import escape
    from django.utils.safestring import mark_safe

    def bad_concat(a: str, user_b: str):
        return mark_safe(str(escape(a)) + user_b)
    """
    _, vuln_findings = _scan_source(vuln_concat, "hc_vuln.py")
    assert any(f["cwe"] == "CWE-79" for f in vuln_findings)

    vuln_replace = """
    from django.utils.html import escape
    from django.utils.safestring import mark_safe

    def bad_replace(a: str, user_b: str):
        escaped = str(escape(a))
        escaped = escaped.replace(".", user_b)
        return mark_safe(escaped)
    """
    _, vuln_rep_findings = _scan_source(vuln_replace, "hc_vuln_rep.py")
    assert any(f["cwe"] == "CWE-79" for f in vuln_rep_findings)


# ─── BUG 2B: CWE-89 SQLAlchemy text() safe & vuln pairs ────────────────────────


def test_bug2b_sqlalchemy_text_db_internal_state_and_const_tuples():
    safe_fk = """
    from sqlalchemy import text

    class FKGuard:
        def __init__(self, connection):
            self.connection = connection
            self._initial_fk_state = None

        def __enter__(self):
            self._initial_fk_state = self.connection.execute(text("SHOW session_replication_role;")).scalar()
            self.connection.execute(text("SET session_replication_role = 'replica';"))

        def __exit__(self, exc_type, exc_val, exc_tb):
            initial_state = self._initial_fk_state or "origin"
            self.connection.execute(text(f"SET session_replication_role = '{initial_state}';"))
    """
    _, safe_fk_findings = _scan_source(safe_fk, "fk_safe.py")
    assert [f for f in safe_fk_findings if f["cwe"] == "CWE-89"] == []

    safe_seq = """
    from textwrap import dedent
    from sqlalchemy import text

    def restore(connection):
        sequences = [
            ("api_extras_id_seq", "api_extras"),
            ("notes_id_seq", "notes"),
        ]
        sql = "\\n".join([f"SELECT SETVAL('{seq}', (SELECT MAX(id) FROM {table}));" for seq, table in sequences])
        connection.execute(text(dedent(sql)))
    """
    _, safe_seq_findings = _scan_source(safe_seq, "seq_safe.py")
    assert [f for f in safe_seq_findings if f["cwe"] == "CWE-89"] == []

    vuln_fk = """
    from flask import request
    from sqlalchemy import text

    def bad_role(connection):
        role = request.args.get("role")
        connection.execute(text(f"SET session_replication_role = '{role}';"))
    """
    _, vuln_fk_findings = _scan_source(vuln_fk, "fk_vuln.py")
    assert any(f["cwe"] == "CWE-89" for f in vuln_fk_findings)

    vuln_seq = """
    from textwrap import dedent
    from flask import request
    from sqlalchemy import text

    def bad_seq(connection):
        sequences = [(request.args.get("seq"), "notes")]
        sql = "\\n".join([f"SELECT SETVAL('{seq}', (SELECT MAX(id) FROM {table}));" for seq, table in sequences])
        connection.execute(text(dedent(sql)))
    """
    _, vuln_seq_findings = _scan_source(vuln_seq, "seq_vuln.py")
    assert any(f["cwe"] == "CWE-89" for f in vuln_seq_findings)


# ─── BUG 2C: CWE-79 render_template(.xml) + hardcoded |safe ────────────────────


def test_bug2c_render_template_xml_safe_and_vuln_pair(tmp_path: Path):
    tpl_dir = tmp_path / "templates"
    tpl_dir.mkdir()
    safe_tpl = tpl_dir / "opensearch_safe.xml"
    safe_tpl.write_text(
        '<OpenSearchDescription><Url {{ request_type|safe }}><Param name="tbm" value="{{ search_type }}"/></Url></OpenSearchDescription>',
        encoding="utf-8",
    )
    vuln_tpl = tpl_dir / "opensearch_vuln.xml"
    vuln_tpl.write_text(
        '<OpenSearchDescription><Url><Param name="tbm" value="{{ search_type|safe }}"/></Url></OpenSearchDescription>',
        encoding="utf-8",
    )

    py_safe = tmp_path / "routes_safe.py"
    safe_code = textwrap.dedent(
        """
        from flask import render_template, request

        def opensearch(get_only):
            return render_template(
                "opensearch_safe.xml",
                request_type="" if get_only else 'method="post"',
                search_type=request.args.get("tbm"),
            )
        """
    ).lstrip("\n")
    _, safe_findings = _scan_source(safe_code, str(py_safe))
    assert [f for f in safe_findings if f["cwe"] == "CWE-79"] == []

    py_vuln = tmp_path / "routes_vuln.py"
    vuln_code = textwrap.dedent(
        """
        from flask import render_template, request

        def opensearch(get_only):
            return render_template(
                "opensearch_vuln.xml",
                request_type="" if get_only else 'method="post"',
                search_type=request.args.get("tbm"),
            )
        """
    ).lstrip("\n")
    _, vuln_findings = _scan_source(vuln_code, str(py_vuln))
    assert any(f["cwe"] == "CWE-79" for f in vuln_findings)


# ─── BUG 2D: CWE-668 hygiene tier in clean-default ─────────────────────────────


def test_bug2d_cwe668_held_in_clean_default_shown_with_include_hygiene(tmp_path: Path):
    app_py = tmp_path / "server.py"
    app_py.write_text(
        'import uvicorn\nuvicorn.run("app:app", host="0.0.0.0", reload=True)\n',
        encoding="utf-8",
    )
    default_proc = _run_cli("scan", "--no-cache", "--format", "json", str(app_py))
    assert default_proc.returncode in (0, 1), default_proc.stderr
    default_data = json.loads(default_proc.stdout)
    assert [f for f in default_data["findings"] if f["cwe"] == "CWE-668"] == []

    hygiene_proc = _run_cli("scan", "--no-cache", "--include-hygiene", "--format", "json", str(app_py))
    assert hygiene_proc.returncode in (0, 1), hygiene_proc.stderr
    hygiene_data = json.loads(hygiene_proc.stdout)
    assert any(f["cwe"] == "CWE-668" for f in hygiene_data["findings"])


# ─── CWE-22 Strict Regex Sanitizer Guardrail ───────────────────────────────────


def test_cwe22_regex_guardrail_blocks_dotdot_patterns():
    assert cli is not None
    assert ast_scanner._c22_regex_blocks_traversal(r"^[A-Za-z0-9_-]+$", True) is True
    assert ast_scanner._c22_regex_blocks_traversal(r"^[A-Za-z0-9_-]+$", False) is True
    assert ast_scanner._c22_regex_blocks_traversal(r"^[A-Za-z0-9_.+-]+$", True) is False
    assert ast_scanner._c22_regex_blocks_traversal(r"^[A-Za-z0-9_.+-]+$", False) is False
    assert ast_scanner._c22_regex_blocks_traversal(r"[A-Za-z0-9_-]+", False) is False

    safe_code = """
    import os, re
    from flask import request

    def read_safe():
        name = request.args.get("name")
        if not re.fullmatch(r"^[A-Za-z0-9_-]+$", name):
            return "bad"
        return open(os.path.join("/data", name)).read()
    """
    _, safe_findings = _scan_source(safe_code, "c22_safe.py")
    assert [f for f in safe_findings if f["cwe"] == "CWE-22"] == []

    vuln_code = """
    import os, re
    from flask import request

    def read_vuln():
        name = request.args.get("name")
        if not re.fullmatch(r"^[A-Za-z0-9_.+-]+$", name):
            return "bad"
        return open(os.path.join("/data", name)).read()
    """
    _, vuln_findings = _scan_source(vuln_code, "c22_vuln.py")
    assert any(f["cwe"] == "CWE-22" for f in vuln_findings)


# ─── BUG 3: Exclude .semgrep / .codeql / .bandit by default ────────────────────


def test_bug3_rule_test_dirs_excluded_by_default_but_opt_in_works(tmp_path: Path):
    for d in (".semgrep", ".codeql", ".bandit"):
        sub = tmp_path / d
        sub.mkdir()
        (sub / "fixture.py").write_text(
            "from flask import request\nimport os\nos.system(request.args.get('cmd'))\n",
            encoding="utf-8",
        )
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    default_proc = _run_cli("scan", "--no-cache", "--format", "json", str(tmp_path))
    assert default_proc.returncode in (0, 1), default_proc.stderr
    default_data = json.loads(default_proc.stdout)
    assert default_data["findings"] == []

    opt_in_proc = _run_cli("scan", "--no-cache", "--include-tests", "--format", "json", str(tmp_path))
    assert opt_in_proc.returncode in (0, 1), opt_in_proc.stderr
    opt_in_data = json.loads(opt_in_proc.stdout)
    assert len(opt_in_data["findings"]) >= 3

    direct_proc = _run_cli("scan", "--no-cache", "--format", "json", str(tmp_path / ".semgrep" / "fixture.py"))
    assert direct_proc.returncode in (0, 1), direct_proc.stderr
    direct_data = json.loads(direct_proc.stdout)
    assert any(f["cwe"] == "CWE-78" for f in direct_data["findings"])


# ─── BUG 4: --scope sca under clean-default ────────────────────────────────────


def test_bug4_scope_sca_shows_findings_with_import_only_reachability(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.19.0\n", encoding="utf-8")

    # Manifest-only (no Python imports): still shown under --scope sca
    proc_only = _run_cli("scan", "--no-cache", "--scope", "sca", "--format", "json", str(tmp_path))
    assert proc_only.returncode in (0, 1), proc_only.stderr
    data_only = json.loads(proc_only.stdout)
    assert data_only["sca_reachability_mode"] == "import_only_sca_scope"
    assert len(data_only["findings"]) >= 1
    assert data_only["findings"][0]["reachability"] == "UNREACHABLE_MANIFEST_ONLY"

    # With Python import: upgraded to REACHABLE/HIGH via import-only check
    (tmp_path / "app.py").write_text("import requests\n", encoding="utf-8")
    proc_imp = _run_cli("scan", "--no-cache", "--scope", "sca", "--format", "json", str(tmp_path))
    assert proc_imp.returncode in (0, 1), proc_imp.stderr
    data_imp = json.loads(proc_imp.stdout)
    assert data_imp["sca_reachability_mode"] == "import_only_sca_scope"
    assert any(f["reachability"] == "REACHABLE" and f["confidence"] == "HIGH" for f in data_imp["findings"])
