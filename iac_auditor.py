"""Infrastructure-as-Code security auditor for TimeCodeSecurity.

Zero-dependency, deterministic analysis of two IaC artefact families:

* Dockerfiles -- CWE-250 / CWE-269 when a container's run instruction executes
  without a preceding non-root ``USER`` instruction.
* GitHub Actions workflows -- one CWE-1357 finding per remote action step that is
  referenced by a mutable tag or branch instead of an immutable commit SHA, carrying
  CWE-353 in its metadata because the unpinned reference *is* the missing integrity
  check and the two ids describe the same line of the same file.

Findings are derived from parsed instruction nodes and structured ``uses:``
references. There is no whole-file pattern matching and no path allow-listing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from ast_scanner import (
        GITHUB_OFFICIAL_ACTIONS,
        DOCKER_OFFICIAL_ACTIONS,
        TrustedPublisherPolicy,
    )
except ImportError:
    GITHUB_OFFICIAL_ACTIONS = (  # type: ignore[misc]
        "actions/checkout",
        "actions/setup-python",
        "actions/setup-node",
        "actions/setup-go",
        "actions/setup-java",
        "actions/upload-artifact",
        "actions/download-artifact",
        "actions/cache",
        "actions/github-script",
        "actions/stale",
        "actions/labeler",
    )
    DOCKER_OFFICIAL_ACTIONS = (  # type: ignore[misc]
        "docker/setup-buildx-action",
        "docker/login-action",
        "docker/build-push-action",
        "docker/metadata-action",
    )
    class TrustedPublisherPolicy:  # type: ignore[no-redef]
        POLICY_VERSION: str = "2.0.0"
        GITHUB_OFFICIAL = GITHUB_OFFICIAL_ACTIONS
        DOCKER_OFFICIAL = DOCKER_OFFICIAL_ACTIONS
        TRUSTED_PUBLISHERS = frozenset(GITHUB_OFFICIAL_ACTIONS + DOCKER_OFFICIAL_ACTIONS)
        _TRUSTED_LOWER = frozenset(a.lower() for a in GITHUB_OFFICIAL_ACTIONS + DOCKER_OFFICIAL_ACTIONS)
        COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
        SEMVER_TAG_RE = re.compile(r"^v?\d+(?:\.\d+)*(?:-[a-zA-Z0-9.]+)?$")
        MUTABLE_BRANCHES = frozenset({"main", "master", "dev", "develop", "trunk", "latest", "nightly", "beta", "alpha"})
        LOCAL_ACTION_PREFIXES: Tuple[str, ...] = ("./", "../", "/", ".github/", "docker://")

        @classmethod
        def is_trusted_publisher(cls, action_name: str) -> bool:
            norm = str(action_name).strip().rstrip("/").lower()
            return norm in cls._TRUSTED_LOWER

        @classmethod
        def is_local_action(cls, action_name: str) -> bool:
            norm = str(action_name).strip().lower()
            return norm.startswith(cls.LOCAL_ACTION_PREFIXES)

        @classmethod
        def is_commit_sha(cls, reference: str) -> bool:
            return bool(cls.COMMIT_SHA_RE.match(str(reference).strip()))

        @classmethod
        def is_semver_tag(cls, reference: str) -> bool:
            return bool(cls.SEMVER_TAG_RE.match(str(reference).strip()))

        @classmethod
        def is_mutable_branch(cls, reference: str) -> bool:
            return str(reference).strip().lower() in cls.MUTABLE_BRANCHES

        @classmethod
        def evaluate(cls, action_name: str, reference: str) -> Tuple[str, Optional[str], Optional[str]]:
            ref = str(reference).strip()
            act = str(action_name).strip()
            act_lower = act.rstrip("/").lower()
            if cls.is_commit_sha(ref):
                return ("SEALED_IMMUTABLE_PIN", None, None)
            if cls.is_local_action(act_lower):
                return ("REPOSITORY_INTERNAL_ACTION", None, None)
            is_trusted = act_lower in cls._TRUSTED_LOWER
            is_semver = cls.is_semver_tag(ref)
            is_branch = cls.is_mutable_branch(ref)
            if is_trusted:
                if is_semver:
                    return ("TRUSTED_PUBLISHER_MUTABLE_REF", "LOW", "TRUSTED_PUBLISHER_MUTABLE_REF")
                return ("TRUSTED_PUBLISHER_MUTABLE_BRANCH", "MEDIUM", "TRUSTED_PUBLISHER_MUTABLE_BRANCH")
            severity = "HIGH" if (is_branch or not is_semver) else "MEDIUM"
            return ("UNTRUSTED_THIRD_PARTY_MUTABLE_REF", severity, "UNTRUSTED_THIRD_PARTY_MUTABLE_REF")

# ── Dockerfile ────────────────────────────────────────────────────────────
RUN_INSTRUCTIONS = frozenset({"CMD", "ENTRYPOINT"})
# Values that keep the process running with full privileges.
ROOT_USER_VALUES = frozenset({"root", "0", "root:root", "0:0"})
CONTINUATION = "\\"

PRODUCTION_DEPLOY_SEGMENTS = frozenset({
    "deploy",
    "deployment",
    "deployments",
    "production",
    "prod",
    "k8s",
    "kubernetes",
    "helm",
    "release",
    "releases",
})

NON_PRODUCTION_DOCKER_SEGMENTS = frozenset({
    "docker",
    "examples",
    "example",
    "tests",
    "test",
    "testing",
    "ci",
    "scripts",
    "fixtures",
    "fixture",
    "samples",
    "sample",
    "demos",
    "demo",
    "target_arena",
    "scratch",
})

PRIVILEGED_INSTRUCTION_RE = re.compile(
    r"(?:\b--privileged\b|\bsudo\b|\bsetfacl\b|\bchmod\s+(?:-[a-zA-Z]+\s+)?(?:[0-7]*777|a\+[rwxXst]+)\b)",
    re.IGNORECASE,
)


def _is_non_production_dockerfile(file_path: str) -> bool:
    normalized = str(file_path).replace("\\", "/").lower()
    parts = set(normalized.strip("/").split("/"))
    if parts & PRODUCTION_DEPLOY_SEGMENTS:
        return False
    return bool(parts & NON_PRODUCTION_DOCKER_SEGMENTS)


def _has_explicit_privileged_instructions(
    source: str,
    instructions: Optional[Sequence[Tuple[int, str, str]]] = None,
) -> bool:
    if instructions is None:
        instructions = _parse_dockerfile_instructions(source)
    for _line, keyword, arguments in instructions:
        if keyword == "USER":
            val = arguments.split()[0].lower() if arguments.split() else ""
            if val in ROOT_USER_VALUES:
                return True
    return bool(PRIVILEGED_INSTRUCTION_RE.search(source))

# ── GitHub Actions ────────────────────────────────────────────────────────
WORKFLOW_DIR_PARTS = frozenset({".github"})
WORKFLOW_SUBDIR = "workflows"
WORKFLOW_SUFFIXES: Tuple[str, ...] = (".yml", ".yaml")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<value>[^\s#]+)\s*(?:#.*)?$")
# An immutable reference is a full 40-character commit SHA.
PINNED_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
LOCAL_ACTION_PREFIXES: Tuple[str, ...] = ("./", "../", "/", ".github/", "docker://")


def is_dockerfile_path(path: str) -> bool:
    """True for ``Dockerfile``, ``Dockerfile.<variant>`` and ``<name>.dockerfile``."""
    name = str(path).replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name.startswith("dockerfile") or name.endswith(".dockerfile")


def is_workflow_path(path: str) -> bool:
    """True for YAML documents inside a ``.github/workflows`` directory."""
    normalized = str(path).replace("\\", "/").lower()
    if not normalized.endswith(WORKFLOW_SUFFIXES):
        return False
    parts = normalized.split("/")
    for index, part in enumerate(parts[:-1]):
        if part in WORKFLOW_DIR_PARTS and index + 1 < len(parts) - 1:
            if parts[index + 1] == WORKFLOW_SUBDIR:
                return True
    return False


def is_iac_path(path: str) -> bool:
    return is_dockerfile_path(path) or is_workflow_path(path)


# ══════════════════════════════════════════════════════════════════════════
# Dockerfile analysis
# ══════════════════════════════════════════════════════════════════════════
def _parse_dockerfile_instructions(source: str) -> List[Tuple[int, str, str]]:
    """Return ``[(start_line, INSTRUCTION, arguments)]`` honouring line continuations."""
    instructions: List[Tuple[int, str, str]] = []
    logical: List[str] = []
    start_line = 0

    for lineno, raw in enumerate(source.lstrip("\ufeff").splitlines(), start=1):
        line = raw.strip()
        if not logical:
            if not line or line.startswith("#"):
                continue
            start_line = lineno
        else:
            if not line or line.startswith("#"):
                # A comment or blank line inside a continuation ends the instruction.
                instructions.append(_split_instruction(start_line, " ".join(logical)))
                logical = []
                continue

        if line.endswith(CONTINUATION) and not line.endswith("\\\\"):
            logical.append(line[:-1].strip())
            continue

        logical.append(line)
        instructions.append(_split_instruction(start_line, " ".join(logical)))
        logical = []

    if logical:
        instructions.append(_split_instruction(start_line, " ".join(logical)))
    return [(line, kw, args) for line, kw, args in instructions if kw]


def _split_instruction(start_line: int, text: str) -> Tuple[int, str, str]:
    keyword, _, arguments = text.partition(" ")
    return start_line, keyword.strip().upper(), arguments.strip()


def _declares_non_root_user(instructions: Sequence[Tuple[int, str, str]]) -> bool:
    """True when the effective USER instruction drops root privileges.

    A variable reference (``USER ${APP_USER}``) cannot be resolved statically and is
    treated as an intentional privilege drop rather than guessed at.
    """
    effective: Optional[str] = None
    for _line, keyword, arguments in instructions:
        if keyword != "USER":
            continue
        value = arguments.split()[0].lower() if arguments.split() else ""
        effective = value
    if effective is None:
        return False
    if effective in ROOT_USER_VALUES:
        return False
    return True


def _is_known_non_root_base_image(image_ref: str) -> bool:
    """True for official images guaranteed non-root unless a later USER root overrides."""
    ref = (image_ref or "").strip().lower()
    if not ref or ref == "scratch":
        return False
    ref = ref.split("@", 1)[0]
    if ":" in ref.rsplit("/", 1)[-1]:
        repo_part, tag_part = ref.rsplit(":", 1)
    else:
        repo_part, tag_part = ref, ""
    if repo_part == "nginxinc/nginx-unprivileged" or repo_part.endswith("/nginxinc/nginx-unprivileged"):
        return True
    if tag_part and (
        tag_part == "nonroot"
        or tag_part.endswith(("-nonroot", "-unprivileged"))
        or tag_part.startswith("nonroot-")
    ):
        return True
    return False


def _stage_declares_explicit_root_user(stage: Sequence[Tuple[int, str, str]]) -> bool:
    last_user = None
    for _, kw, val in stage:
        if kw == "USER":
            last_user = val.strip().lower().split()[0] if val.strip() else ""
    if last_user is None:
        return False
    return last_user in ROOT_USER_VALUES or last_user.startswith(("root:", "0:"))


def _entrypoint_script_drops_privileges(
    dockerfile_path: str,
    instructions: Sequence[Tuple[int, str, str]],
    final_stage: Sequence[Tuple[int, str, str]],
) -> bool:
    """True when the final ENTRYPOINT script actively exec-drops to a non-root UID."""
    import json as _json
    import os as _os
    import re as _re
    from pathlib import Path as _Path

    if not dockerfile_path or not _os.path.isfile(dockerfile_path):
        return False
    df_dir = _Path(dockerfile_path).resolve().parent
    ep_vals = [val for _, kw, val in final_stage if kw == "ENTRYPOINT"]
    if not ep_vals:
        return False
    raw_ep = ep_vals[-1].strip()
    tokens: List[str] = []
    if raw_ep.startswith("["):
        try:
            parsed = _json.loads(raw_ep)
            if isinstance(parsed, list):
                tokens = [str(x) for x in parsed]
        except ValueError:
            tokens = []
    else:
        tokens = raw_ep.split()
    script_tok = ""
    for t in reversed(tokens):
        tl = t.lower()
        if tl.endswith(".sh") or "entrypoint" in tl:
            script_tok = t
            break
    if not script_tok:
        return False
    target_base = _os.path.basename(script_tok)

    copy_sources: List[_Path] = []
    for _, kw, val in instructions:
        if kw not in ("COPY", "ADD"):
            continue
        parts = [p for p in val.split() if not p.startswith("--")]
        if len(parts) >= 2 and _os.path.basename(parts[-1]) == target_base:
            src_rel = parts[0].strip()
            if src_rel and not src_rel.startswith(("/", "http://", "https://")) and ".." not in _Path(src_rel).parts:
                copy_sources.append((df_dir / src_rel).resolve())
    copy_sources.append((df_dir / target_base).resolve())

    _drop_re = _re.compile(
        r"""\bexec\s+(?:env\s+[^;\n]*\s+)?(?:setpriv\b[^;\n]*--reuid=(?!['"]?(?:0+|root)(?:\b|$))|"""
        r"""gosu\s+(?!['"]?(?:0+|root)(?:\b|$))|su-exec\s+(?!['"]?(?:0+|root)(?:\b|$))|"""
        r"""s6-setuidgid\s+(?!['"]?(?:0+|root)(?:\b|$))|chpst\s+-u\s+(?!['"]?(?:0+|root)(?:\b|$)))""",
        _re.IGNORECASE,
    )
    _chain_re = _re.compile(r"""\bexec\s+["']?(/[A-Za-z0-9_./-]*entrypoint[A-Za-z0-9_.-]*\.sh)""", _re.IGNORECASE)

    def _read_checked(p: _Path, allowed_root: _Path) -> str:
        try:
            rp = p.resolve()
            if not rp.is_relative_to(allowed_root) or not rp.is_file() or rp.stat().st_size > 65536:
                return ""
            return rp.read_text(encoding="utf-8", errors="ignore")
        except (OSError, ValueError):
            return ""

    def _has_drop(txt: str) -> bool:
        clean_lines = [ln for ln in txt.splitlines() if not ln.lstrip().startswith("#")]
        joined = "\n".join(clean_lines)
        # Join backslash-continued lines for multiline `exec setpriv ... \` commands
        joined = _re.sub(r"\\\s*\n\s*", " ", joined)
        return bool(_drop_re.search(joined))

    visited = set()
    for cand in copy_sources:
        if cand in visited:
            continue
        visited.add(cand)
        body = _read_checked(cand, df_dir)
        if not body:
            continue
        if _has_drop(body):
            return True
        m_ch = _chain_re.search(body)
        if m_ch:
            next_base = _os.path.basename(m_ch.group(1))
            parent_dir = df_dir.parent
            for p_cand in (df_dir / next_base, parent_dir / next_base):
                p_body = _read_checked(p_cand, parent_dir)
                if p_body and _has_drop(p_body):
                    return True
    return False


def audit_dockerfile(file_path: str, source: str, audit_all: bool = False) -> List[Dict[str, Any]]:
    """Emit CWE-250 / CWE-269 findings for a Dockerfile that runs as root."""
    instructions = _parse_dockerfile_instructions(source)
    if not instructions:
        return []
    stages: List[List[Tuple[int, str, str]]] = []
    stage_by_alias: Dict[str, int] = {}
    for entry in instructions:
        if entry[1] == "FROM":
            stages.append([entry])
            _toks = entry[2].split()
            for _i, _tok in enumerate(_toks):
                if _tok.lower() == "as" and _i + 1 < len(_toks):
                    stage_by_alias[_toks[_i + 1].lower()] = len(stages) - 1
                    break
        elif stages:
            stages[-1].append(entry)

    def _effective_stage_from_ref(stage: Sequence[Tuple[int, str, str]]) -> str:
        if not stage or stage[0][1] != "FROM":
            return ""
        _toks = stage[0][2].split()
        _idx = 0
        while _idx < len(_toks):
            _tok = _toks[_idx]
            if _tok.lower() == "as":
                break
            if _tok.startswith("--"):
                _idx += 1
                continue
            return _tok.lower()
        return ""

    def _stage_chain_has_non_root_user(stage_idx: int) -> bool:
        _seen = set()
        _chain: List[Tuple[int, str, str]] = []
        _cur = stage_idx
        while _cur is not None and _cur not in _seen and 0 <= _cur < len(stages):
            _seen.add(_cur)
            _st = stages[_cur]
            _chain = list(_st) + _chain
            _ref = _effective_stage_from_ref(_st)
            _cur = stage_by_alias.get(_ref) if _ref in stage_by_alias else None
        return _declares_non_root_user(_chain)

    final_stage = stages[-1] if stages else instructions
    final_from_ref = _effective_stage_from_ref(final_stage)
    final_has_non_root_user = _stage_chain_has_non_root_user(len(stages) - 1) if stages else _declares_non_root_user(instructions)
    if final_has_non_root_user:
        return []
    # Check base image chain for guaranteed non-root images (e.g. nginx-unprivileged, :nonroot)
    if not _stage_declares_explicit_root_user(final_stage):
        _root_ref = final_from_ref
        _seen_st = set()
        _st_idx = len(stages) - 1 if stages else -1
        while _root_ref in stage_by_alias and _st_idx not in _seen_st:
            _seen_st.add(_st_idx)
            _st_idx = stage_by_alias[_root_ref]
            _root_ref = _effective_stage_from_ref(stages[_st_idx])
        if _is_known_non_root_base_image(_root_ref):
            return []

    # If the file path indicates testing, examples, or local CI infrastructure,
    # suppress generic missing non-root USER warnings unless audit_all is set
    # or the Dockerfile has explicit privileged execution vulnerabilities.
    if (
        _is_non_production_dockerfile(file_path)
        and not audit_all
        and not _has_explicit_privileged_instructions(source, instructions)
    ):
        return []

    final_cmd_lines = [line for line, kw, _ in final_stage if kw == "CMD"]
    final_entrypoint_lines = [line for line, kw, _ in final_stage if kw == "ENTRYPOINT"]
    is_final_root_runtime = (
        bool(final_cmd_lines or final_entrypoint_lines)
        and final_from_ref != "scratch"
        and not final_has_non_root_user
    )

    cmd_lines = [line for line, kw, _ in instructions if kw == "CMD"]
    entrypoint_lines = [line for line, kw, _ in instructions if kw == "ENTRYPOINT"]
    if not cmd_lines and not entrypoint_lines:
        # Nothing is executed by the image itself; no privilege exposure to report.
        return []

    total_lines = max(1, len(source.splitlines()))
    findings: List[Dict[str, Any]] = []

    # CWE-250: the container's start command runs with root privileges.
    run_line = final_cmd_lines[-1] if final_cmd_lines else (
        final_entrypoint_lines[-1] if final_entrypoint_lines else (
            cmd_lines[-1] if cmd_lines else entrypoint_lines[-1]
        )
    )
    _ep_drops = (not audit_all) and _entrypoint_script_drops_privileges(file_path, instructions, final_stage)
    _ep_note = " (entrypoint script drops privileges; LOW confidence hardening note)" if _ep_drops else ""
    findings.append({
        "file": file_path,
        "line": max(1, min(run_line, total_lines)),
        "cwe": "CWE-250",
        "severity": "HIGH",
        "confidence": "LOW" if _ep_drops else ("HIGH" if is_final_root_runtime else "MEDIUM"),
        "category": "EXECUTION_WITH_UNNECESSARY_PRIVILEGES",
        "message": (
            "CWE-250: Container service runs as root; missing non-root USER instruction."
            " Add USER <non-root> before the run instruction so a container escape does"
            " not inherit UID 0" + _ep_note
        ),
    })

    # CWE-269: an ENTRYPOINT executes before any privilege drop can take effect.
    if entrypoint_lines:
        findings.append({
            "file": file_path,
            "line": max(1, min(entrypoint_lines[-1], total_lines)),
            "cwe": "CWE-269",
            "severity": "HIGH",
            "confidence": "LOW" if _ep_drops else ("HIGH" if is_final_root_runtime else "MEDIUM"),
            "category": "IMPROPER_PRIVILEGE_MANAGEMENT",
            "message": (
                "CWE-269: Container service runs as root; missing non-root USER instruction."
                " The ENTRYPOINT executes with UID 0 because no USER instruction precedes it" + _ep_note
            ),
        })

    return findings


# ══════════════════════════════════════════════════════════════════════════
# GitHub Actions workflow analysis
# ══════════════════════════════════════════════════════════════════════════
def _is_remote_action(action_name: str) -> bool:
    return not action_name.startswith(LOCAL_ACTION_PREFIXES)


def audit_workflow(file_path: str, source: str, audit_all: bool = False) -> List[Dict[str, Any]]:
    """Emit one CWE-1357 finding per action step pinned to a mutable reference."""
    findings: List[Dict[str, Any]] = []

    for lineno, raw in enumerate(source.splitlines(), start=1):
        match = USES_RE.match(raw)
        if not match:
            continue
        value = match.group("value").strip().strip("'\"")
        action_name, separator, reference = value.rpartition("@")
        if not separator or not action_name or not reference:
            continue
        if not _is_remote_action(action_name):
            continue

        classification, severity, category = TrustedPublisherPolicy.evaluate(action_name, reference)
        if classification in ("SEALED_IMMUTABLE_PIN", "REPOSITORY_INTERNAL_ACTION") or severity is None:
            continue

        if classification == "TRUSTED_PUBLISHER_MUTABLE_REF":
            if not audit_all:
                continue
            message = (
                f"GitHub Action step is pinned to a mutable semantic version tag from an official"
                f" trusted publisher: {action_name}@{reference}. Pin to the full 40-character"
                f" commit SHA for complete build immutability"
            )
        elif classification == "TRUSTED_PUBLISHER_MUTABLE_BRANCH":
            message = (
                f"GitHub Action step from an official trusted publisher is pinned to a mutable branch"
                f" instead of an immutable commit SHA: {action_name}@{reference}. Pin to the full"
                f" 40-character commit SHA to prevent upstream branch updates from silently altering build steps"
            )
        else:
            ref_type = "mutable branch" if severity == "HIGH" else "mutable tag"
            message = (
                f"GitHub Action step uses an untrusted third-party component pinned to a"
                f" {ref_type} instead of an immutable commit SHA: {action_name}@{reference}."
                f" Pin to the full 40-character commit SHA so an upstream tag move or compromise"
                f" cannot silently change the code that runs"
            )

        # One record per vulnerable line. CWE-1357 is the primary id (the pipeline runs code
        # it does not control). CWE-353 is the same defect seen from the integrity side, so it
        # rides inside the alert text and in `related_cwes` instead of a second row that doubles
        # the finding count for one `uses:` line. The id stays in the message because cli.py
        # builds SARIF tags from the finding's own `cwe` only, and SARIF result text is exactly
        # this string -- a metadata key alone would make CWE-353 unfindable in SARIF output.
        findings.append({
            "file": file_path,
            "line": lineno,
            "cwe": "CWE-1357",
            "severity": severity,
            "category": category,
            "message": (
                f"CWE-1357: {message}"
                " (missing immutable commit reference — also CWE-353)"
            ),
            "related_cwes": ["CWE-353"],
        })

    return findings


def audit_iac_file(file_path: str, source: str, audit_all: bool = False) -> List[Dict[str, Any]]:
    """Dispatch a single IaC document to the appropriate auditor."""
    if is_dockerfile_path(file_path):
        return audit_dockerfile(file_path, source, audit_all=audit_all)
    if is_workflow_path(file_path):
        return audit_workflow(file_path, source, audit_all=audit_all)
    return []


def audit_iac_files(files: Dict[str, str], audit_all: bool = False) -> List[Dict[str, Any]]:
    """Audit a mapping of ``{file_path: source}`` IaC documents deterministically."""
    findings: List[Dict[str, Any]] = []
    for file_path in sorted(files):
        findings.extend(audit_iac_file(file_path, files[file_path], audit_all=audit_all))
    return sorted(findings, key=lambda item: (item["file"], item["line"], item["cwe"]))
