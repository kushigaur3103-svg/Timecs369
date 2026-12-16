"""CLI tests for `--format sarif`, `-o/--output`, `--sarif` backward compatibility, and policy note wording."""

import json
import subprocess
import sys
from pathlib import Path

import cli


def _write_vuln_sample(tmp_path: Path) -> Path:
    target = tmp_path / "app.py"
    target.write_text(
        "import os\n\ndef run(cmd):\n    os.system(cmd)\n",
        encoding="utf-8",
    )
    return target


def _write_hygiene_sample(tmp_path: Path) -> Path:
    target = tmp_path / "hygiene.py"
    target.write_text(
        "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
        encoding="utf-8",
    )
    return target


def _assert_valid_sarif_210(doc: dict) -> None:
    assert doc.get("version") == "2.1.0"
    assert "sarif-schema-2.1.0.json" in doc.get("$schema", "")
    assert isinstance(doc.get("runs"), list) and len(doc["runs"]) == 1
    assert isinstance(doc["runs"][0].get("results"), list)


def test_format_sarif_with_output_file(tmp_path: Path):
    target = _write_vuln_sample(tmp_path)
    out_file = tmp_path / "report.sarif"
    proc = subprocess.run(
        [sys.executable, "-m", "cli", "scan", str(target), "--no-cache", "--format", "sarif", "-o", str(out_file)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode in (0, 1)
    assert proc.stdout == ""
    assert out_file.is_file()
    _assert_valid_sarif_210(json.loads(out_file.read_text(encoding="utf-8")))


def test_format_sarif_stdout(tmp_path: Path, monkeypatch):
    target = _write_vuln_sample(tmp_path)
    monkeypatch.setenv("TIMECS_FORCE_BANNER", "1")
    proc = subprocess.run(
        [sys.executable, "-m", "cli", "scan", str(target), "--no-cache", "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode in (0, 1)
    _assert_valid_sarif_210(json.loads(proc.stdout))


def test_legacy_sarif_flag_still_works(tmp_path: Path):
    target = _write_vuln_sample(tmp_path)
    out_file = tmp_path / "legacy.sarif"
    proc = subprocess.run(
        [sys.executable, "-m", "cli", "scan", str(target), "--no-cache", "--sarif", str(out_file)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode in (0, 1)
    assert out_file.is_file()
    _assert_valid_sarif_210(json.loads(out_file.read_text(encoding="utf-8")))
    assert "TimeCodeSecurity" in proc.stdout or "CWE-78" in proc.stdout or "Clean scan" in proc.stdout


def test_format_json_with_output_file(tmp_path: Path):
    target = _write_vuln_sample(tmp_path)
    out_file = tmp_path / "report.json"
    proc = subprocess.run(
        [sys.executable, "-m", "cli", "scan", str(target), "--no-cache", "--format", "json", "--output", str(out_file)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode in (0, 1)
    assert proc.stdout == ""
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert "findings" in data


def test_clean_default_policy_note_wording(tmp_path: Path):
    target = _write_hygiene_sample(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-m", "cli", "scan", str(target), "--no-cache"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert "listed in the note below" not in proc.stdout
    assert proc.stdout.count("pass --all") <= 1
    assert "clean-default policy" in proc.stdout or "Clean scan!" in proc.stdout
    assert "listed in the note below" not in cli.clean_default_note([{"cwe": "CWE-327"}])
