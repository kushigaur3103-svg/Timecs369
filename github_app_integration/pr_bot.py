import hashlib
import hmac
import json
import logging
import os
import posixpath
import shutil
import sys
import tempfile
import textwrap
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, jsonify, request

# ==========================================
# TimeCodeSecurity - Self-Healing PR Bot
# Hardened GitHub App Webhook Receiver
# ==========================================

logger = logging.getLogger(__name__)

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

app = Flask(__name__)

RELEVANT_PR_ACTIONS = frozenset({"opened", "synchronize"})

EXPOSURE_PRIORITY: Dict[str, int] = {
    "EXPOSED_PUBLIC_ROUTE": 0,
    "AUTH_PROTECTED_ROUTE": 1,
    "INTERNAL_NON_WEB": 2,
}

SEVERITY_PRIORITY: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def _load_tcs_helpers():
    """Lazily import core scanner and remediation helpers from the workspace."""
    from app import execute_tcs_ast_scan
    from cli import _generate_autofix
    from remediation import RemediationEngine

    return execute_tcs_ast_scan, _generate_autofix, RemediationEngine


def _resolve_webhook_secret() -> str:
    """Resolve configured webhook secret without falling back to leaked defaults."""
    if "GITHUB_WEBHOOK_SECRET" in app.config:
        return str(app.config.get("GITHUB_WEBHOOK_SECRET") or "")
    return str(os.getenv("GITHUB_WEBHOOK_SECRET", "") or "")


def verify_webhook_signature(
    raw_body: bytes,
    signature_header: Optional[str],
    secret: Optional[str],
) -> bool:
    """Verify GitHub X-Hub-Signature-256 header using constant-time HMAC-SHA256."""
    if not secret:
        return True
    if not isinstance(raw_body, (bytes, bytearray)):
        return False
    if not isinstance(signature_header, str):
        return False

    provided = signature_header.strip()
    if not provided.startswith("sha256="):
        return False

    digest = hmac.new(
        secret.encode("utf-8"),
        bytes(raw_body),
        hashlib.sha256,
    ).hexdigest()
    expected = f"sha256={digest}"
    return hmac.compare_digest(expected, provided)


def sanitize_pr_file_path(raw_path: Any) -> Optional[str]:
    """
    Validate and normalize a PR relative file path.
    Blocks absolute paths, Windows drive prefixes, NUL bytes, and '..' traversal.
    """
    if not isinstance(raw_path, str):
        return None
    candidate = raw_path.strip()
    if not candidate or "\x00" in candidate:
        return None
    if candidate.startswith(("/", "\\")):
        return None

    normalized = candidate.replace("\\", "/")
    # Reject Windows drive letters (e.g. C:/...) or UNC-like prefixes
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return None
    if normalized.startswith("//"):
        return None

    raw_parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not raw_parts or any(part == ".." for part in raw_parts):
        return None

    posix_norm = posixpath.normpath("/".join(raw_parts))
    if posix_norm in ("", ".", "..") or posix_norm.startswith(("/", "../")):
        return None

    pure = PurePosixPath(posix_norm)
    if pure.is_absolute() or ".." in pure.parts:
        return None

    return posix_norm


def extract_code_from_patch(patch_text: str) -> str:
    """
    Extract added and context Python lines from a unified diff hunk, stripping
    diff markers while ignoring deleted lines.
    """
    if not isinstance(patch_text, str) or not patch_text.strip():
        return ""

    extracted: List[str] = []
    saw_hunk = False
    for line in patch_text.splitlines():
        if line.startswith(("diff --git ", "index ", "--- ", "+++ ", "@@ ", "\\ No newline")):
            if line.startswith("@@ "):
                saw_hunk = True
            continue
        if line.startswith("+"):
            extracted.append(line[1:])
        elif line.startswith("-"):
            continue
        elif line.startswith(" "):
            extracted.append(line[1:])
        elif not saw_hunk:
            extracted.append(line)

    joined = "\n".join(extracted).strip("\n")
    if not joined:
        return ""
    return textwrap.dedent(joined) + "\n"


def _parse_unified_diff(diff_text: str) -> List[Tuple[str, str]]:
    """Split a multi-file unified diff string into (raw_path, extracted_code) pairs."""
    file_chunks: List[Tuple[str, List[str]]] = []
    current_path: Optional[str] = None
    current_lines: List[str] = []

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            if current_path is not None:
                file_chunks.append((current_path, current_lines))
                current_lines = []
            parts = line.split()
            raw_b = parts[-1] if len(parts) >= 4 else ""
            current_path = raw_b[2:] if raw_b.startswith("b/") else raw_b
            continue

        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current_path = None
                current_lines = []
                continue
            candidate = target[2:] if target.startswith("b/") else target
            if current_path is None:
                current_path = candidate
            elif current_lines and candidate != current_path:
                file_chunks.append((current_path, current_lines))
                current_lines = []
                current_path = candidate
            else:
                current_path = candidate
            continue

        if line.startswith("--- "):
            continue

        current_lines.append(line)

    if current_path is not None:
        file_chunks.append((current_path, current_lines))
    elif current_lines:
        file_chunks.append(("pr_diff.py", current_lines))

    results: List[Tuple[str, str]] = []
    for raw_path, lines in file_chunks:
        code = extract_code_from_patch("\n".join(lines))
        results.append((raw_path, code))
    return results


def extract_pr_files(
    payload: Dict[str, Any],
) -> Tuple[Dict[str, str], List[str], List[str]]:
    """
    Extract sanitized relative .py file contents from webhook payload fields.
    Returns (files_map, skipped_non_python, blocked_paths).
    """
    files_map: Dict[str, str] = {}
    skipped_non_python: List[str] = []
    blocked_paths: List[str] = []

    raw_entries: List[Tuple[Any, str]] = []

    files_field = payload.get("files")
    if isinstance(files_field, list):
        for item in files_field:
            if not isinstance(item, dict):
                continue
            raw_path = item.get("filename") if "filename" in item else item.get("path")
            if isinstance(item.get("content"), str):
                code_text = item["content"]
            elif isinstance(item.get("patch"), str):
                code_text = extract_code_from_patch(item["patch"])
            else:
                code_text = ""
            raw_entries.append((raw_path, code_text))

    pull_request = payload.get("pull_request")
    raw_diff = payload.get("diff")
    if raw_diff is None and isinstance(pull_request, dict):
        raw_diff = pull_request.get("diff")

    if isinstance(raw_diff, dict):
        for raw_path, code_text in raw_diff.items():
            raw_entries.append((raw_path, code_text if isinstance(code_text, str) else ""))
    elif isinstance(raw_diff, str) and raw_diff.strip():
        raw_entries.extend(_parse_unified_diff(raw_diff))

    for raw_path, code_text in raw_entries:
        sanitized = sanitize_pr_file_path(raw_path)
        if sanitized is None:
            blocked_paths.append(str(raw_path))
            continue
        if not sanitized.endswith(".py"):
            skipped_non_python.append(sanitized)
            continue
        files_map[sanitized] = code_text

    return files_map, skipped_non_python, blocked_paths


def prioritize_and_dedup_findings(
    raw_findings: List[Dict[str, Any]],
    files_map: Dict[str, str],
) -> List[Dict[str, Any]]:
    """
    Deterministically deduplicate findings by (file, line, cwe), sort with
    EXPOSED_PUBLIC_ROUTE first, and attach syntax-verified autofix patches.
    """
    if not raw_findings:
        return []

    _, _generate_autofix, RemediationEngine = _load_tcs_helpers()
    engine = RemediationEngine()

    deduped: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
    for finding in raw_findings:
        if not isinstance(finding, dict):
            continue
        fpath = str(finding.get("file", "") or "")
        line_val = finding.get("line") if finding.get("line") is not None else finding.get("line_number", 0)
        try:
            line_no = int(line_val or 0)
        except (TypeError, ValueError):
            line_no = 0
        cwe = str(finding.get("cwe", "UNKNOWN_CWE") or "UNKNOWN_CWE").upper()
        exposure = str(finding.get("exposure", "INTERNAL_NON_WEB") or "INTERNAL_NON_WEB").upper()
        severity = str(finding.get("severity", "LOW") or "LOW").upper()

        key = (fpath, line_no, cwe)
        rank = (
            EXPOSURE_PRIORITY.get(exposure, 2),
            SEVERITY_PRIORITY.get(severity, 4),
        )
        normalized = dict(finding)
        normalized["file"] = fpath
        normalized["line"] = line_no
        normalized["line_number"] = line_no
        normalized["cwe"] = cwe
        normalized["exposure"] = exposure
        normalized["severity"] = severity

        existing = deduped.get(key)
        if existing is None:
            deduped[key] = normalized
        else:
            existing_rank = (
                EXPOSURE_PRIORITY.get(existing["exposure"], 2),
                SEVERITY_PRIORITY.get(existing["severity"], 4),
            )
            if rank < existing_rank:
                deduped[key] = normalized

    sorted_findings = sorted(
        deduped.values(),
        key=lambda f: (
            EXPOSURE_PRIORITY.get(f["exposure"], 2),
            SEVERITY_PRIORITY.get(f["severity"], 4),
            f["file"],
            f["line"],
            f["cwe"],
        ),
    )

    enriched: List[Dict[str, Any]] = []
    for item in sorted_findings:
        source_code = files_map.get(item["file"], "")
        autofix = None
        if source_code and item["line"] > 0:
            autofix = _generate_autofix(
                {
                    "file": item["file"],
                    "cwe": item["cwe"],
                    "line": item["line"],
                },
                source_code,
                item["file"],
                engine,
            )
        if autofix:
            item["autofix"] = autofix
        enriched.append(item)

    return enriched


def scan_pr_workspace(files_map: Dict[str, str]) -> Dict[str, Any]:
    """
    Materialize sanitized PR files inside an isolated temporary directory,
    run the core TimeCodeSecurity AST scanner, and always clean up via try/finally.
    """
    if not files_map:
        return {
            "findings": [],
            "scanned_files": [],
            "syntax_errors": [],
        }

    execute_tcs_ast_scan, _, _ = _load_tcs_helpers()
    tmp_dir = tempfile.mkdtemp(prefix="tcs_pr_bot_")
    try:
        root_resolved = Path(tmp_dir).resolve()
        for rel_path, code_text in sorted(files_map.items()):
            safe_rel = sanitize_pr_file_path(rel_path)
            if safe_rel is None:
                raise ValueError(f"Blocked unsafe PR path: {rel_path}")
            target_path = (root_resolved / safe_rel).resolve()
            if not target_path.is_relative_to(root_resolved):
                raise ValueError(f"Escaped temporary workspace: {rel_path}")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(code_text, encoding="utf-8")

        scan_result = execute_tcs_ast_scan(files_map, audit_all=True)
        raw_findings = scan_result.get("findings", []) if isinstance(scan_result, dict) else []
        active_raw = [f for f in raw_findings if isinstance(f, dict) and not f.get("suppressed", False)]
        prioritized = prioritize_and_dedup_findings(active_raw, files_map)
        return {
            "findings": prioritized,
            "scanned_files": sorted(files_map.keys()),
            "syntax_errors": scan_result.get("syntax_errors", []) if isinstance(scan_result, dict) else [],
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def format_pr_review_comment(
    findings: List[Dict[str, Any]],
    repo_full_name: str = "",
    pr_number: Optional[int] = None,
) -> str:
    """
    Render a deterministic, exposure-prioritized PR security review comment.
    Safely handles zero findings without crashing.
    """
    header_target = f"PR #{pr_number}" if pr_number is not None else "Pull Request"
    if repo_full_name:
        header_target = f"{repo_full_name} ({header_target})"

    if not findings:
        return (
            f"### TimeCodeSecurity Automated Review — {header_target}\n\n"
            "No active vulnerabilities detected. All scanned Python changes passed deterministic AST checks."
        )

    exposed_count = sum(1 for f in findings if f.get("exposure") == "EXPOSED_PUBLIC_ROUTE")
    auth_count = sum(1 for f in findings if f.get("exposure") == "AUTH_PROTECTED_ROUTE")
    internal_count = sum(1 for f in findings if f.get("exposure") == "INTERNAL_NON_WEB")

    lines: List[str] = [
        f"### TimeCodeSecurity Automated Review — {header_target}",
        "",
        f"Detected **{len(findings)}** unique security finding(s) "
        f"(Exposure: `{exposed_count}` EXPOSED_PUBLIC_ROUTE, "
        f"`{auth_count}` AUTH_PROTECTED_ROUTE, "
        f"`{internal_count}` INTERNAL_NON_WEB).",
        "",
    ]

    for idx, finding in enumerate(findings, start=1):
        exposure = finding.get("exposure", "INTERNAL_NON_WEB")
        severity = finding.get("severity", "LOW")
        cwe = finding.get("cwe", "UNKNOWN_CWE")
        fpath = finding.get("file", "unknown")
        line_no = finding.get("line", 0)
        lines.append(
            f"{idx}. **[{exposure}] {severity} — {cwe}** at `{fpath}:{line_no}`"
        )
        remediation_advice = finding.get("remediation")
        if remediation_advice:
            lines.append(f"   - Guidance: {remediation_advice}")
        autofix = finding.get("autofix")
        if isinstance(autofix, dict) and autofix.get("diff"):
            verified_tag = "verified" if autofix.get("verification_passed") else "syntax-checked"
            lines.append(f"   - Autofix ({verified_tag}):")
            lines.append("```diff")
            lines.append(str(autofix["diff"]).rstrip("\n"))
            lines.append("```")

    return "\n".join(lines)


@app.route("/webhook/github", methods=["POST"])
def github_webhook():
    """
    Receive GitHub webhook payloads with HMAC-SHA256 verification,
    strict input validation, isolated diff scanning, and deterministic triage output.
    """
    raw_body = request.get_data(cache=True) or b""
    secret = _resolve_webhook_secret()
    if secret:
        sig_header = request.headers.get("X-Hub-Signature-256")
        if not verify_webhook_signature(raw_body, sig_header, secret):
            logger.warning("Rejected GitHub webhook: invalid or missing X-Hub-Signature-256.")
            return jsonify({"status": "unauthorized", "reason": "invalid_signature"}), 401

    event_type = (request.headers.get("X-GitHub-Event") or "").strip().lower()
    if event_type == "ping":
        return jsonify({"status": "ignored", "event": "ping", "reason": "Ping acknowledged."}), 200
    if event_type and event_type != "pull_request":
        return jsonify({
            "status": "ignored",
            "event": event_type,
            "reason": f"Event '{event_type}' is not relevant.",
        }), 200

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return jsonify({"status": "error", "reason": "malformed_json"}), 400

    if not isinstance(payload, dict):
        return jsonify({"status": "error", "reason": "malformed_json"}), 400

    action = payload.get("action")
    if action not in RELEVANT_PR_ACTIONS:
        return jsonify({
            "status": "ignored",
            "reason": f"Action '{action}' is not relevant.",
        }), 200

    pull_request = payload.get("pull_request")
    repository = payload.get("repository")
    if not isinstance(pull_request, dict) or not isinstance(repository, dict):
        return jsonify({"status": "error", "reason": "missing_pull_request_metadata"}), 400

    pr_number = pull_request.get("number")
    repo_full_name = repository.get("full_name")
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or not isinstance(repo_full_name, str) or not repo_full_name.strip():
        return jsonify({"status": "error", "reason": "missing_pull_request_metadata"}), 400

    if "files" in payload and payload["files"] is not None and not isinstance(payload["files"], list):
        return jsonify({"status": "error", "reason": "invalid_files_field"}), 400

    raw_diff = payload.get("diff") if "diff" in payload else pull_request.get("diff")
    if raw_diff is not None and not isinstance(raw_diff, (str, dict)):
        return jsonify({"status": "error", "reason": "invalid_diff_field"}), 400

    files_map, skipped_files, blocked_paths = extract_pr_files(payload)
    if blocked_paths:
        return jsonify({
            "status": "error",
            "reason": "blocked_path_traversal",
            "blocked_paths": sorted(set(blocked_paths)),
        }), 400

    scan_summary = scan_pr_workspace(files_map)
    findings = scan_summary["findings"]
    comment_body = format_pr_review_comment(
        findings=findings,
        repo_full_name=repo_full_name.strip(),
        pr_number=pr_number,
    )

    fix_generated = any(bool(f.get("autofix")) for f in findings)
    return jsonify({
        "status": "success",
        "pr_number": pr_number,
        "repository": repo_full_name.strip(),
        "scanned_files": scan_summary["scanned_files"],
        "skipped_files": sorted(set(skipped_files)),
        "findings_count": len(findings),
        "fix_generated": fix_generated,
        "action_taken": "commented_on_pr" if findings else "approved_pr",
        "comment_body": comment_body,
        "findings": findings,
    }), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5001"))
    logger.info("Starting TimeCodeSecurity PR Bot on port %s", port)
    app.run(port=port)
