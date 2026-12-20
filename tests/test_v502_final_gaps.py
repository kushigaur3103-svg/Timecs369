"""Unit tests for v5.0.2 final isolated upgrades (#25, #31, #36, #40, #42, cache salt)."""

from __future__ import annotations

import os
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ast_scanner import TaintTracker
import build_closed_wheel
import scan_cache
from scanners import audit_iac_security_files, audit_security_files
from tcs import parallel_analyzer, parallel_scanner


def _scan_python(source: str, filename: str = "app.py"):
    tracker = TaintTracker(files={filename: source})
    _, sinks, edges = tracker.analyze()
    sinks_by_id = {s.id: s for s in sinks}
    findings = []
    for edge in edges:
        sink = sinks_by_id.get(edge.target_id)
        if sink is not None:
            findings.append({"cwe": sink.metadata.get("cwe", ""), "line": sink.lineno})
        elif edge.proof_graph is not None:
            findings.append({"cwe": edge.proof_graph.cwe, "line": edge.proof_graph.nodes[-1].start_line})
    for sf in getattr(tracker, "structural_findings", []):
        findings.append({"cwe": sf.get("cwe", ""), "line": sf.get("line", 0)})
    return findings


def test_upgrade25_dockerfile_root_and_django_settings():
    findings = audit_iac_security_files({
        "Dockerfile": "FROM python:3.11-slim\nUSER root\nCMD [\"python\", \"app.py\"]\n",
        "Dockerfile.safe": "FROM python:3.11-slim\nUSER appuser\nCMD [\"python\", \"app.py\"]\n",
        "myproj/settings.py": "DEBUG = True\nALLOWED_HOSTS = ['*']\n",
        "myproj/settings_safe.py": "DEBUG = False\nALLOWED_HOSTS = ['example.com']\n",
    })
    cwes_by_file = {(f["file"], f["cwe"]) for f in findings}
    assert ("Dockerfile", "CWE-250") in cwes_by_file
    assert ("Dockerfile.safe", "CWE-250") not in cwes_by_file
    assert ("myproj/settings.py", "CWE-489") in cwes_by_file
    assert ("myproj/settings.py", "CWE-16") in cwes_by_file
    assert all(f["file"] != "myproj/settings_safe.py" for f in findings)

    # audit_security_files must not double-report Dockerfile CWE-250
    combined = audit_security_files({
        "Dockerfile": "FROM python:3.11-slim\nUSER root\nCMD [\"python\", \"app.py\"]\n",
    })
    assert sum(1 for f in combined if f["file"] == "Dockerfile" and f["cwe"] == "CWE-250") == 1


def test_upgrade31_gha_unpinned_uses_and_dependabot_cooldown():
    bad_workflow = (
        "on: push\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: owner/repo@v1\n"
        "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
        "      - uses: ./.github/actions/local\n"
    )
    bad_dependabot = (
        "version: 2\n"
        "updates:\n"
        "  - package-ecosystem: pip\n"
        "    directory: /\n"
        "    schedule:\n"
        "      interval: weekly\n"
    )
    good_dependabot = (
        "version: 2\n"
        "updates:\n"
        "  - package-ecosystem: pip\n"
        "    directory: /\n"
        "    cooldown:\n"
        "      default-days: 7\n"
    )
    findings = audit_iac_security_files({
        ".github/workflows/ci.yml": bad_workflow,
        ".github/dependabot.yml": bad_dependabot,
        "other/.github/dependabot.yml": good_dependabot,
    })
    gha_cwe353 = [f for f in findings if f["file"] == ".github/workflows/ci.yml" and f["cwe"] == "CWE-353"]
    assert len(gha_cwe353) == 1
    assert gha_cwe353[0]["line"] == 6

    dep_bad = [f for f in findings if f["file"] == ".github/dependabot.yml" and f["cwe"] == "CWE-829"]
    dep_good = [f for f in findings if f["file"] == "other/.github/dependabot.yml" and f["cwe"] == "CWE-829"]
    assert len(dep_bad) == 1
    assert len(dep_good) == 0


def test_upgrade36_tcs_ignore_alias_respects_cwe_and_blanket():
    specific_match = (
        "import sqlite3\n"
        "def f(request):\n"
        "    uid = request.args.get('id')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute('SELECT * FROM u WHERE id=' + uid)  # tcs-ignore: CWE-89 -- validated int\n"
    )
    assert not any(f["cwe"] == "CWE-89" for f in _scan_python(specific_match))

    wrong_cwe = (
        "import os\n"
        "def f(request):\n"
        "    cmd = request.args.get('cmd')\n"
        "    os.system(cmd)  # tcs-ignore: CWE-89 -- wrong cwe\n"
    )
    assert any(f["cwe"] == "CWE-78" for f in _scan_python(wrong_cwe))

    blanket = (
        "import os\n"
        "def f(request):\n"
        "    cmd = request.args.get('cmd')\n"
        "    os.system(cmd)  # tcs-ignore\n"
    )
    assert not any(f["cwe"] == "CWE-78" for f in _scan_python(blanket))


def test_scan_cache_includes_tcs_config_digest(tmp_path, monkeypatch):
    cfg = tmp_path / "tcs_config.py"
    cfg.write_text("SAFE_RULE = 1\n", encoding="utf-8")
    monkeypatch.setattr(scan_cache, "_TCS_CONFIG_PATH", cfg)
    monkeypatch.setattr(scan_cache, "_TCS_CONFIG_DIGEST_CACHE", None)

    key1 = scan_cache.compute_function_cache_key("Module(body=[])", [("os", "os")], "a.py", "fn", "5.0.2")

    cfg.write_text("SAFE_RULE = 2\n", encoding="utf-8")
    monkeypatch.setattr(scan_cache, "_TCS_CONFIG_DIGEST_CACHE", None)
    key2 = scan_cache.compute_function_cache_key("Module(body=[])", [("os", "os")], "a.py", "fn", "5.0.2")
    assert key1 != key2

    monkeypatch.setattr(scan_cache, "_TCS_CONFIG_PATH", tmp_path / "missing_tcs_config.py")
    monkeypatch.setattr(scan_cache, "_TCS_CONFIG_DIGEST_CACHE", None)
    key3 = scan_cache.compute_function_cache_key("Module(body=[])", [("os", "os")], "a.py", "fn", "5.0.2")
    assert key3 != key2


def test_upgrade42_low_ram_watchdog_worker_caps(monkeypatch):
    monkeypatch.setattr(os, "cpu_count", lambda: 16)
    expected_tiers = [
        (419.0, 1),
        (420.0, 2),
        (799.0, 2),
        (800.0, 3),
        (1099.0, 3),
        (1100.0, 4),
        (1350.0, 5),
    ]
    for free_mb, expected in expected_tiers:
        monkeypatch.setattr(parallel_analyzer, "available_ram_mb", lambda v=free_mb: v)
        assert parallel_analyzer.cap_workers_for_ram(8) == expected
        assert parallel_analyzer.compute_analysis_workers() == min(
            expected, parallel_analyzer.MAX_PHASE2_WORKERS
        )
        assert parallel_scanner.compute_safe_workers() == min(
            expected, parallel_scanner.MAX_WORKERS_CEILING
        )

    # CPU cap enforcement
    monkeypatch.setattr(os, "cpu_count", lambda: 4)
    monkeypatch.setattr(parallel_analyzer, "available_ram_mb", lambda: 1350.0)
    assert parallel_analyzer.compute_analysis_workers() == 4
    expected_scanner_4core = max(1, 4 - parallel_scanner.MIN_FREE_CORES)
    assert parallel_scanner.compute_safe_workers() == min(5, expected_scanner_4core)

    monkeypatch.setattr(parallel_analyzer, "psutil", None)
    reading = parallel_analyzer.available_ram_mb()
    assert reading is None or reading > 0


def test_upgrade40_build_closed_wheel_spec():
    repo_root = Path(__file__).resolve().parents[1]
    assert (repo_root / "build_closed_wheel.py").is_file()
    assert build_closed_wheel.COMPILER_DIRECTIVES["language_level"] == "3"
    assert build_closed_wheel.COMPILER_DIRECTIVES["docstrings"] is False
    targets = build_closed_wheel.collect_cython_targets(repo_root)
    assert any(t.endswith("ast_scanner.py") for t in targets)
