"""Standalone command-line interface for the TimeCodeSecurity AST scanner."""

import argparse
import ast
import fnmatch
import gc
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import sys
import subprocess
import time
import traceback
from typing import Optional
import banner
from cross_file_engine import CrossFileTaintEngine
from ast_scanner import TaintTracker, PARSER_MODES, DEFAULT_PARSER_MODE
from ci_reporter import sanitize_symbol_display
from diff_scan import changed_line_intervals, resolve_repo_root
from html_auditor import audit_templates, is_template_path
from iac_auditor import audit_iac_files
from scanners import (
    audit_sca_files,
    audit_secret_files,
    audit_security_files,
    build_sbom,
    collect_components,
    is_container_path,
    is_iac_security_path,
    is_kubernetes_manifest,
    is_manifest_path,
    is_secret_path,
    is_terraform_path,
    is_workflow_yaml_path,
    tag_reachability,
)
from sca_reachability.engine import refine_sca_findings_with_reachability
from rule_engine import get_rule
from suppression_resolver import (
    apply_exact_line_directives,
    extract_exact_line_directives,
    resolve_line_suppressions,
)
import tcs_config
from tcs_config import load_config
from remediation.patch_engine import RemediationEngine, validate_autofix_splice
from sarif_adapter import _build_code_flows, bound_sarif_document
from sarif_exporter import atomic_write_text
from scan_cache import ScanCache, canonical_options_hash, compute_cache_key, is_cacheable_bytes

try:
    from js_scanner import (
        has_js_ts_files,
        js_ts_available,
        run_js_ts_scan_isolated,
        warn_js_ts_unavailable,
    )
    _JS_TS_SCANNER_AVAILABLE = True
except ImportError:
    _JS_TS_SCANNER_AVAILABLE = False

    def js_ts_available() -> bool:
        return False

    def run_js_ts_scan_isolated(target, base_dir=None, skipped_files=None):
        return []

    def has_js_ts_files(target_path) -> bool:
        return False

    def warn_js_ts_unavailable() -> None:
        print("[TimeCodeSecurity-JS] WARNING: js_scanner is not importable; JS/TS scanning is disabled.",
              file=sys.stderr)


SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "build", "dist"}

# Directories that hold sample, fixture and harness code rather than shipped product code. A
# directory scan prunes these before descending; `--include-tests` turns that off, and a path named
# on the command line is always walked in full. This is a discovery-scope choice, not a suppression:
# nothing is filtered out of the emission set, so every finding in a scanned file is still reported.
# The cost is stated plainly because it is real -- `benchmark/gates/workflow_controls_probe.py` names
# `examples/app.py` and `tests/fixture.py` among the trees a hardcoded secret is classically committed
# in, and `fixtures/` is where this repository keeps 27 of its own blessed detection cases, so a default
# directory scan no longer sees a CWE-798 sitting in any of them and needs `--include-tests` to find it.
# That is why the skip is always announced in the report, why the confidence-floor note and this one are
# printed even when nothing else is, and why the gates that prove per-rule or per-directory behaviour
# pass `--include-tests` (or name the directory on the command line) instead of losing their assertions.
# `debug/` joins the list for the same reason `examples/` and `samples/` are on it: a tree of preview
# and demo views -- Sentry's `src/sentry/web/frontend/debug/` renders sample mail and component
# payloads for local development -- whose findings describe developer tooling, not shipped surface.
# Name the directory or pass `--include-tests` and every row inside it is still reported, which is the
# pair `benchmark/gates/sentry_tier3_precision_probe.py` locks.
NON_PRODUCTION_DIRS = frozenset({"tests", "test", "__tests__", "testutils",
                                 "fixtures", "examples", "example", "samples", "debug"})
# What the current scan pruned, so the report can say so instead of looking like a clean tree.
_SCOPE_STATS = {"skipped_dirs": 0, "skipped_files": 0, "skipped_filenames": 0,
                "vendor_dirs": 0, "vendor_files": 0}

# Jinja interpolation tokens in a *path*, as opposed to its content: Salt formulae ship files like
# `templates/{{module_name}}.py`, and that name alone guarantees `ast.parse` raises SyntaxError.
TEMPLATE_INTERPOLATION_TOKENS = ("{{", "}}")

# One flush per file is blocking pipe/disk I/O: a 2,819-file run paid 2,819 of those to say "I am
# still here". Progress now logs every Nth file, and the in-flight name is kept in
# `_PARTIAL["current_file"]` so a kill still reports where the scan was stuck.
PROGRESS_FILE_EVERY = 250

# Every finding belongs to exactly one analysis scope: template, container and CI/IaC paths are
# routed to their auditors, everything else is Python. --scope selects which collectors run.
SCOPE_ORDER = ("python", "docker", "iac", "sca", "secrets", "html")
SCOPE_LABELS = {"python": "Python Code", "docker": "Container/Config",
                "iac": "CI/CD & IaC", "sca": "Dependencies (SCA)",
                "secrets": "Config & Env Secrets", "html": "HTML Templates"}

# Confidence is a display label, never a detection decision: `--min-confidence` hides rows
# from the report, the engine still emits every finding it emitted before.
CONFIDENCE_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
# Sinks whose finding is a heuristic over an in-process comparison rather than data arriving
# at a dangerous operation: CWE-208 reports `token == expected`, where both operands are
# already local values, so the shape alone cannot prove an attacker reaches it.
LOW_CONFIDENCE_SINK_TYPES = frozenset({"TIMING_ATTACK"})

# ── Clean default output policy ────────────────────────────────────────────────────────────────
# A discovery-and-report layer, never a detection decision: the engine still emits every finding it
# emitted before, and `--all` (or any single opt-in flag) restores the complete set across the terminal
# table, JSON and SARIF alike. In clean-default mode the report holds back four kinds of row -- hygiene
# /audit-tier CWEs, LOW severity, LOW/MEDIUM confidence, and dormant manifest-only SCA advisories --
# while keeping HIGH-confidence CRITICAL/HIGH findings and the exploitable-MEDIUM allowlist below.
SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
# Hygiene (CSRF / subresource integrity / cookie configuration) and the noisy MEDIUM audit tier: real
# but low-signal in a default report, held back until --include-hygiene / --all asks for them.
HYGIENE_AUDIT_CWES = frozenset({
    "CWE-352", "CWE-353", "CWE-829",
    "CWE-614", "CWE-1004", "CWE-1275",
    "CWE-770", "CWE-200", "CWE-328", "CWE-276", "CWE-330", "CWE-1188",
    "CWE-668",
})
# Exploitable findings that survive every default floor: open redirect, XML entity expansion, disabled
# template autoescape, insecure cipher mode, and any REACHABLE dependency advisory.
EXPLOITABLE_MEDIUM_CWES = frozenset({"CWE-601", "CWE-776", "CWE-116", "CWE-327"})
SCA_CATEGORY = "SCA_VULNERABLE_DEPENDENCY"
UNREACHABLE_SCA = "UNREACHABLE_MANIFEST_ONLY"
CLEAN_DEFAULT_MIN_SEVERITY = "MEDIUM"
CLEAN_DEFAULT_MIN_CONFIDENCE = "HIGH"
# Extra non-production directories a default walk prunes. Kept separate from NON_PRODUCTION_DIRS so the
# engine's cross-file vocabulary mirror stays exact (zulip gate c1 pins cli == symbol_indexer); this is
# a CLI discovery choice only. `scripts` is pruned by default and re-included via `--include-tests`.
EXTRA_NON_PRODUCTION_DIRS = frozenset({"cookbook", "docs", "doc", "demos", "demo",
                                       "example_dags", "examples", "example", "fixtures",
                                       "benchmarks", "benchmark", "tutorials", "migrations", "scripts",
                                       "api-docs", "api_docs", "swagger", "openapi",
                                       "docs_src", "docs_site", "hacking", "dev", "devscripts",
                                       "contributing-docs", ".github", "conformance",
                                       "ci", "release", "releases",
                                       ".semgrep", ".codeql", ".bandit"})
_NON_PROD_ENV_FILENAMES = frozenset({".env.test", ".env.example", ".env.sample", ".env.template", ".env.dist"})
_NON_PROD_ENV_SUFFIXES = (".test", ".example", ".sample", ".template", ".dist")
# Third-party vendored / auto-generated trees, opt back in with --include-vendor.
VENDOR_DIRS = frozenset({"vendor", "_vendor", "third_party", "thirdparty", "_thirdparty", "llama-dev"})
# Non-production filenames skipped inside an otherwise-production tree, and the auto-generated protobuf
# suffix. A file named on the command line is never skipped -- only a directory walk applies these.
NON_PRODUCTION_FILENAMES = ("test_*.py", "*_test.py", "*_tests.py", "*_testing.py", "conftest.py",
                            "demo_*.py", "*_demo.py", "*_mock.py", "mock_*.py", "*.fixture.py", "*_fixture.py")
# Multi-segment relative directory paths skipped during directory walks so e.g. `alembic/versions/`
# is pruned without dropping `alembic/env.py`.
_NON_PRODUCTION_REL_PATHS = (
    ("alembic", "versions"),
    (".agents", "evals"),
    ("deploy", "manual-testing"),
)
# Directory-name markers for non-production trees whose full name varies by project: LiteLLM's
# `tests/proxy_load_test/` and `example_config_yaml/` are load drivers and sample configs, not
# shipped surface. Substring match, applied only while the non-production prune is active.
NON_PRODUCTION_DIR_MARKERS = ("load_test", "example_config")
# Suffix-matched non-production directory names (e.g. `*_testkit/`).
_NON_PRODUCTION_DIR_SUFFIXES = ("_testkit",)
VENDOR_FILENAMES = ("*_pb2.py",)

# ── Persistent policy in the existing root `.tcs.yaml` ───────────────────────────────────────────
# Snyk-style: the same optional `.tcs.yaml` that carries `exclude_paths`/`rules` may also carry a
# `policy:` block naming the report options below. cli.py owns that block; tcs_config owns the
# exclusions. The strict loader is taught to accept (and ignore) `policy` so one file carries both
# without editing tcs_config -- every other unknown top-level key is still rejected loudly. Explicit
# CLI flags always win; with no `.tcs.yaml` (or no policy block) behaviour is byte-identical to before.
YAML_POLICY_BOOL_KEYS = ("all", "include_hygiene", "include_tests", "include_vendor",
                         "include_unreachable")
YAML_POLICY_SEVERITY_VALUES = ("low", "medium", "high", "critical")
YAML_POLICY_CONFIDENCE_VALUES = ("low", "medium", "high", "all")
YAML_POLICY_KEYS = frozenset(YAML_POLICY_BOOL_KEYS) | {"min_severity", "min_confidence", "fail_on"}
# argparse defaults: an attribute sitting at its default was NOT named on the command line, so a
# `.tcs.yaml` value may fill it. A non-default value is an explicit CLI flag and always overrides.
_POLICY_ARG_DEFAULTS = {"all": False, "include_hygiene": False, "include_tests": False,
                        "include_vendor": False, "include_unreachable": False, "audit_all": False,
                        "min_severity": None, "min_confidence": None, "fail_on": None}
# tcs_config._ALLOWED_TOP_LEVEL natively allows "policy" in tcs_config.py.


def _read_yaml_policy(directory=None):
    """The validated `policy:` block from the working directory's `.tcs.yaml`, or {} when absent.

    Reads the same file `load_config` reads. A malformed block raises ValueError -- a policy the user
    wrote but the scanner silently ignored would misreport coverage, the same harm as a missed finding.
    """
    base = Path(directory) if directory is not None else Path.cwd()
    path = base / tcs_config.CONFIG_FILENAME
    if not path.is_file():
        return {}
    try:
        import yaml
    except ImportError as exc:
        raise ValueError(f"{tcs_config.CONFIG_FILENAME} present but PyYAML is not installed") from exc
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: top level must be a mapping")
    block = data.get("policy")
    if block is None:
        return {}
    if not isinstance(block, dict):
        raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: policy must be a mapping")
    unknown = sorted(set(block) - YAML_POLICY_KEYS)
    if unknown:
        raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: unknown policy key(s) {unknown}")
    out = {}
    for key in YAML_POLICY_BOOL_KEYS:
        if key in block:
            if not isinstance(block[key], bool):
                raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: policy.{key} must be true/false")
            out[key] = block[key]
    if "min_severity" in block:
        value = str(block["min_severity"]).lower()
        if value not in YAML_POLICY_SEVERITY_VALUES:
            raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: policy.min_severity must be one of "
                             f"{list(YAML_POLICY_SEVERITY_VALUES)}")
        out["min_severity"] = value
    if "min_confidence" in block:
        value = str(block["min_confidence"]).lower()
        if value not in YAML_POLICY_CONFIDENCE_VALUES:
            raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: policy.min_confidence must be one of "
                             f"{list(YAML_POLICY_CONFIDENCE_VALUES)}")
        out["min_confidence"] = value
    if "fail_on" in block:
        value = block["fail_on"]
        if not isinstance(value, str):
            raise ValueError(f"Invalid {tcs_config.CONFIG_FILENAME}: policy.fail_on must be a spec "
                             f"string like 'high' or 'critical:0,high:5'")
        _parse_fail_on(value)
        out["fail_on"] = value.strip().lower()
    return out


def _apply_yaml_policy(args):
    """Fill policy attributes the CLI did NOT name from `.tcs.yaml`, recording the active source keys.

    Precedence: an explicit CLI flag (a non-default value) always wins. `all: true` from the file
    expands like `--all` but still yields to any sub-flag the CLI named explicitly.
    """
    args._yaml_policy_keys = ()
    policy = _read_yaml_policy()
    if not policy:
        return
    explicit = {key for key, default in _POLICY_ARG_DEFAULTS.items()
                if getattr(args, key, default) != default}
    applied = []
    if policy.get("all") is True and "all" not in explicit:
        args.all = True
        applied.append("all")
        for attr, value in (("include_hygiene", True), ("include_tests", True),
                            ("include_vendor", True), ("include_unreachable", True),
                            ("min_severity", "low"), ("min_confidence", "low")):
            if attr not in explicit:
                setattr(args, attr, value)
        args._yaml_policy_keys = tuple(applied)
        return
    for key in YAML_POLICY_BOOL_KEYS + ("min_severity", "min_confidence", "fail_on"):
        if key in policy and key not in explicit and policy[key]:
            setattr(args, key, policy[key])
            applied.append(key)
    args._yaml_policy_keys = tuple(applied)


# ── SonarQube-style quality gate spec (v3.3.3) ──────────────────────────────────────────────────
_SEVERITY_RANK_GATE = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _parse_fail_on(spec):
    """Validate and decode a --fail-on SPEC deterministically.

    Two shapes and nothing else: a bare severity name ('high' -- exit 1 when any reported finding
    is at or above it) or a comma-separated budget list ('critical:0,high:5' -- exit 1 when the
    count for any named severity strictly exceeds its budget). Anything else raises ValueError
    with a CLI-printable message; the same parser validates `policy.fail_on` in `.tcs.yaml`.
    """
    text = str(spec or "").strip().lower()
    if not text:
        raise ValueError("Invalid --fail-on spec: empty; expected a severity "
                         "(critical|high|medium|low) or budgets like critical:0,high:5")
    if ":" not in text:
        if text not in _SEVERITY_RANK_GATE:
            raise ValueError(f"Invalid --fail-on spec {str(spec)!r}: expected one of "
                             f"critical, high, medium, low, or budgets like critical:0,high:5")
        return ("min", text)
    budget = {}
    for part in text.split(","):
        piece = part.strip()
        name, sep, count = piece.partition(":")
        name = name.strip().lower()
        if not sep or name not in _SEVERITY_RANK_GATE:
            raise ValueError(f"Invalid --fail-on spec {str(spec)!r}: {part!r} is not "
                             f"SEVERITY:COUNT (severities: critical, high, medium, low)")
        digits = count.strip()
        if not digits.isdigit():
            raise ValueError(f"Invalid --fail-on spec {str(spec)!r}: budget for {name!r} is "
                             f"{count.strip()!r}, expected a non-negative integer")
        if name in budget:
            raise ValueError(f"Invalid --fail-on spec {str(spec)!r}: duplicate severity {name!r}")
        budget[name] = int(digits)
    return ("budget", budget)


# ── SonarQube-style debt baseline (v3.3.3) ──────────────────────────────────────────────────────
def _baseline_scan_root(args):
    target = Path(args.path).resolve()
    return str(target if target.is_dir() else target.parent)


def _baseline_portable_path(file_value, scan_root):
    """Portable spelling of a finding's file: never an absolute machine path.

    Findings already carry cwd-relative posix keys; the rare absolute value is rebased onto the
    scan root, and a value outside every root keeps only its name so nothing machine-specific
    can reach the baseline file.
    """
    path = Path(str(file_value or ""))
    if not path.is_absolute():
        return path.as_posix()
    try:
        return os.path.relpath(str(path), scan_root).replace(os.sep, "/")
    except ValueError:
        return path.name


def _baseline_fingerprints(findings, scan_root):
    """One SHA-256 per finding over (portable path, CWE, normalized source line).

    The trimmed, whitespace-collapsed source text is the identity, so a fingerprint survives
    line-number shifts and Windows/Linux path spelling. An unreadable file or an out-of-range
    line falls back to the line number itself -- the fingerprint stays total and deterministic.
    """
    texts = {}
    out = []
    for finding in findings:
        source_path = str(finding.get("file", ""))
        if source_path not in texts:
            try:
                with open(source_path, encoding="utf-8", errors="replace") as handle:
                    texts[source_path] = handle.read().splitlines()
            except OSError:
                texts[source_path] = None
        line_no = int(finding.get("line") or 0)
        lines = texts[source_path]
        material = ""
        if lines is not None and 1 <= line_no <= len(lines):
            material = " ".join(lines[line_no - 1].split())
        if not material:
            material = str(line_no)
        rule = str(finding.get("cwe") or finding.get("rule") or "")
        rel = _baseline_portable_path(source_path, scan_root)
        out.append(hashlib.sha256("\x00".join((rel, rule, material)).encode("utf-8")).hexdigest())
    return out


def _write_baseline_file(path_text, findings, scan_root):
    fingerprints = sorted(set(_baseline_fingerprints(findings, scan_root)))
    atomic_write_text(Path(path_text),
                      json.dumps({"version": 1, "fingerprints": fingerprints}, indent=2) + "\n")
    return len(fingerprints)


def _load_baseline_fingerprints(path_text):
    path = Path(path_text)
    if not path.is_file():
        raise ValueError(f"Baseline file not found: {path_text}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Invalid baseline file {path_text}: {exc}") from exc
    if (not isinstance(data, dict) or data.get("version") != 1
            or not isinstance(data.get("fingerprints"), list)):
        raise ValueError(f'Invalid baseline file {path_text}: expected '
                         f'{{"version": 1, "fingerprints": [...]}} as written by --write-baseline')
    return {str(item) for item in data["fingerprints"]}


def _apply_baseline(findings, fingerprints, scan_root):
    """Drop findings whose fingerprint is known; returns (kept, suppressed_count)."""
    kept = []
    suppressed = 0
    for fingerprint, finding in zip(_baseline_fingerprints(findings, scan_root), findings):
        if fingerprint in fingerprints:
            suppressed += 1
        else:
            kept.append(finding)
    return kept, suppressed


# ── Snyk-style grouped SCA upgrade plan (v3.3.3) ────────────────────────────────────────────────
def _sca_fix_plan(findings):
    """Deterministic grouped upgrade plan: package + minimum safe version, CVE union, manifests."""
    groups = {}
    for finding in findings:
        if finding.get("category") != SCA_CATEGORY:
            continue
        package = str(finding.get("package") or "")
        fixed = str(finding.get("fixed_version") or "")
        if not package or not fixed:
            continue
        key = (package, str(finding.get("ecosystem") or ""), fixed)
        entry = groups.get(key)
        if entry is None:
            entry = groups[key] = {"cves": set(), "manifests": set()}
        cves = finding.get("cves") or ([finding["cve"]] if finding.get("cve") else [])
        entry["cves"].update(str(item) for item in cves)
        entry["manifests"].add(str(finding.get("file")))
    return [{"package": package, "ecosystem": ecosystem, "fixed_version": fixed,
             "cves": sorted(entry["cves"]), "manifest_count": len(entry["manifests"])}
            for (package, ecosystem, fixed), entry in sorted(groups.items())]


def _format_sca_fix_plan(plan):
    lines = ["SCA UPGRADE PLAN"]
    for entry in plan:
        cves = ", ".join(entry["cves"]) or "the pinned advisories"
        lines.append(f"  {entry['package']} >= {entry['fixed_version']}  "
                     f"(fixes {cves} across {entry['manifest_count']} manifest(s))")
    return "\n".join(lines)


def _scope_of(path, aux_scopes=None):
    """Scope of one finding's file.

    ``aux_scopes`` is the discovery map for auxiliary documents. It is the authority for a
    Kubernetes workload manifest, which can sit at any path and is only recognisable from its
    content; every other family is decidable from the path alone.
    """
    key = str(path)
    if aux_scopes and key in aux_scopes:
        return aux_scopes[key]
    lowered = key.lower()
    if is_template_path(lowered):
        return "html"
    if is_container_path(lowered):
        return "docker"
    if is_iac_security_path(lowered):
        return "iac"
    if is_manifest_path(lowered):
        return "sca"
    if is_secret_path(lowered):
        return "secrets"
    return "python"


_FILE_KEY_CACHE: dict[tuple[str, str], str] = {}


def _file_key(path, cwd):
    cache_key = (str(path), str(cwd))
    cached = _FILE_KEY_CACHE.get(cache_key)
    if cached is not None:
        return cached
    try:
        resolved = path.resolve().relative_to(cwd).as_posix()
    except ValueError:
        resolved = path.resolve().as_posix()
    if len(_FILE_KEY_CACHE) >= 20000:
        _FILE_KEY_CACHE.clear()
    _FILE_KEY_CACHE[cache_key] = resolved
    return resolved


def _parse_exclude_patterns(raw):
    if not raw:
        return None
    return [p.strip() for p in raw.split(",") if p.strip()] or None


def _is_excluded(path, root, exclude_patterns):
    """True when `path` matches any exclude pattern.

    Patterns are matched three ways because users write all three: a bare directory
    name (`tests`), a filename glob (`test_*.py`) and a rooted relative glob
    (`contrib/*/tests/*`). Matching only the basename or only the full relative path
    silently keeps nested hits, which is how `--exclude tests` used to survive
    `django/contrib/auth/tests/models.py`.

    Relative paths are normalised to POSIX before fnmatch, whose separator handling
    is not portable: on Windows `str(Path.relative_to())` yields backslashes, so a
    pattern containing `/` could never match.
    """
    if not exclude_patterns:
        return False
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = path
    rel_posix = rel.as_posix()
    name = path.name
    parts = rel.parts
    for pattern in exclude_patterns:
        if fnmatch.fnmatchcase(rel_posix, pattern):
            return True
        if fnmatch.fnmatchcase(name, pattern):
            return True
        if any(fnmatch.fnmatchcase(part, pattern) for part in parts):
            return True
    return False


def _is_template_interpolated(path, root):
    """True when a path *component* carries a Jinja interpolation token.

    Salt formulae ship files named `templates/{{module_name}}.py`: the name is a render-time
    placeholder, so the bytes on disk are pre-render scaffolding and `ast.parse` on them usually
    raises SyntaxError. Only components of the path are inspected, never file content, so a normal
    module that merely uses `{{` inside a string is never mistaken for one.
    """
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        parts = path.parts
    return any(token in part for part in parts for token in TEMPLATE_INTERPOLATION_TOKENS)


def _parses_as_python(source):
    """True when `ast.parse` accepts the text -- the gate that keeps a template file scannable.

    A Jinja-named path alone is not proof of junk: measured on this repo, `templates/{{x}}.py`
    holding `import os; os.system(p)` parses fine and reports CWE-78. Dropping on the path alone
    would have turned that real finding into a false negative, so the skip requires the content to
    be unparseable as well. One extra parse per interpolated-path file, nothing else pays for it.
    """
    try:
        ast.parse(source)
        return True
    except (SyntaxError, ValueError):
        return False


def _progress(message):
    """Emit one progress line on stderr so a stalled scan names the file it stuck on.

    stderr keeps stdout parsable (`--format json` consumers read stdout only) and
    flush=True means the line lands even if the process is killed mid-file.
    Callers throttle *how often* this runs (PROGRESS_FILE_EVERY); the in-flight file name
    lives in `_PARTIAL["current_file"]` so the throttled gap stays diagnosable.
    """
    print(f"[progress] {message}", file=sys.stderr, flush=True)


def _ux_enabled(args):
    """True only for a human watching a terminal, never for a data pipe or a log.

    `--format json` / `--format sarif` is an absolute veto: that stdout is parsed by every benchmark and CI job, so
    the styled UX stays off even when TIMECS_FORCE_BANNER asks for it. Otherwise a real TTY turns
    it on, and the env var exists so a test can drive the same code path over a pipe.
    """
    if getattr(args, "format", "table") in ("json", "sarif"):
        return False
    if os.environ.get("TIMECS_FORCE_BANNER") == "1":
        return True
    try:
        return bool(sys.stderr.isatty())
    except (AttributeError, ValueError):
        return False


class _StageClock:
    """Phase-1 outer instrumentation: disjoint end-to-end stage clocks, stderr only.

    Each `mark()` closes the stage that was open since the previous mark, so the stage
    seconds are disjoint by construction and sum to TOTAL (modulo the final report call).
    Engine-internal lines (`[PROFILE] Phase n ...`, `[PROFILE] CrossEngine ...`, collector
    profiles) are NESTED inside these stages and must never be added to them. Worker-pool
    time is included in the stage that owns the pool (Parse), not per core.

    Nothing here feeds a finding, a suppression, the JSON schema, or the exit code;
    `duration_ms` keeps its original semantics (started after file collection). RSS sampling
    uses the already-optional psutil: without it the report says RSS=unavailable.
    """

    def __init__(self, label):
        try:
            import psutil
            self._rss_fn = psutil.Process().memory_info
        except Exception:
            self._rss_fn = None
        self.label = label
        self.t_start = time.perf_counter()
        self.t_mark = self.t_start
        self.rows = []
        self.peak_rss_mb = 0.0

    def mark(self, stage):
        now = time.perf_counter()
        rss_mb = 0.0
        if self._rss_fn is not None:
            try:
                rss_mb = self._rss_fn().rss / (1024 ** 2)
            except Exception:
                rss_mb = 0.0
        self.peak_rss_mb = max(self.peak_rss_mb, rss_mb)
        self.rows.append((stage, now - self.t_mark, rss_mb))
        self.t_mark = now

    def report(self):
        total = time.perf_counter() - self.t_start
        parts = " ".join(f"{name}={secs:.2f}s" for name, secs, _ in self.rows)
        rss_note = (f" peakRSS_parent={self.peak_rss_mb:.0f}MB"
                    if self._rss_fn is not None else " RSS=unavailable(psutil missing)")
        print(f"TimeCodeSecurity [PROFILE] Outer({self.label}): {parts} TOTAL={total:.2f}s{rss_note}",
              file=sys.stderr, flush=True)


def _is_test_root_t_dir(full_path):
    """True when a directory named `t` structurally resembles a test root (e.g. Celery's `t/unit`)."""
    try:
        entries = os.listdir(full_path)
    except OSError:
        return False
    for entry in entries:
        child = os.path.join(full_path, entry)
        if entry in ("unit", "integration", "smoke", "functional") and os.path.isdir(child):
            return True
        if entry == "conftest.py" and os.path.isfile(child):
            return True
        if entry.startswith("test_") and entry.endswith(".py") and os.path.isfile(child):
            return True
    return False


def _iter_tree_files(root, prune_dirs=None, count_pruned=False, nonprod_markers=False):
    """Yield the real files under `root`, never following a symlink.

    Traversal guard (CWE-59): `Path.rglob` semantics are version dependent — Python
    3.13+ follows symlinked directories by default, so one link back into an ancestor
    makes the crawl loop. os.walk with followlinks=False plus explicit symlink pruning
    keeps discovery inside the real tree. Ignored directories are pruned before
    descending, so `node_modules` is never walked just to be filtered out again.

    `prune_dirs` replaces the prune set for one walk; `count_pruned` only ever comes from a requested
    scope narrowing, and records how many directories and Python files it held back so the report can
    name them. Three things keep a file in scope whatever the set says: a file named directly (no
    directory walk happens at all), a directory named as the scan root -- which is why
    `cli.py scan tests/` still walks it -- and `--include-tests`, which passes no set at all.
    """
    skip = IGNORED_DIRS if prune_dirs is None else prune_dirs
    root_path = Path(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        try:
            rel_parts = Path(dirpath).relative_to(root_path).parts
        except ValueError:
            rel_parts = ()
        kept = []
        for name in sorted(dirnames):
            full_sub = os.path.join(dirpath, name)
            sub_rel_parts = rel_parts + (name,)
            _is_t_test_root = (
                nonprod_markers
                and name == "t"
                and not os.path.islink(full_sub)
                and _is_test_root_t_dir(full_sub)
            )
            _is_rel_nonprod = (
                nonprod_markers
                and any(sub_rel_parts[-len(seq):] == seq for seq in _NON_PRODUCTION_REL_PATHS)
            )
            _is_suffix_nonprod = (
                nonprod_markers
                and any(name.endswith(sfx) for sfx in _NON_PRODUCTION_DIR_SUFFIXES)
            )
            if name in skip or _is_t_test_root or _is_rel_nonprod or _is_suffix_nonprod or (nonprod_markers
                                and any(marker in name for marker in NON_PRODUCTION_DIR_MARKERS)):
                if count_pruned and name not in IGNORED_DIRS:
                    held = sum(
                        1 for _root, _dirs, _files in os.walk(os.path.join(dirpath, name))
                        for _name in _files if _name.lower().endswith(".py"))
                    if name in VENDOR_DIRS:
                        _SCOPE_STATS["vendor_dirs"] += 1
                        _SCOPE_STATS["vendor_files"] += held
                    else:
                        _SCOPE_STATS["skipped_dirs"] += 1
                        _SCOPE_STATS["skipped_files"] += held
                continue
            if os.path.islink(os.path.join(dirpath, name)):
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if os.path.islink(path):
                continue
            yield path


def _collect_files(scan_path, exclude_patterns=None, config_excludes=None,
                   skip_non_production=False, skip_vendor=False):
    """Collect Python files from scan path, optionally excluding by glob patterns.

    Args:
        scan_path: Path object (file or directory)
        exclude_patterns: List of glob patterns to exclude (e.g., ['tests', 'test_*'])
        config_excludes: Optional callable taking a CWD-relative POSIX path and returning
            True when `.tcs.yaml` excludes it. A file named on the command line is never
            dropped, matching how a tree walk treats `--exclude`.
        skip_non_production: Prune `NON_PRODUCTION_DIRS` from the tree walk only. A path named
            on the command line is scanned in full either way, same contract as `--exclude`.

    Phase-1 instrumentation only: the enumerate/read split names the cold-tree serial
    read cost that the pre-existing `duration_ms` anchor cannot see (it starts later).
    """
    _t_enum0 = time.perf_counter()
    cwd = Path.cwd().resolve()
    if not scan_path.exists():
        raise FileNotFoundError(f"Path does not exist: {scan_path}")
    is_tree = scan_path.is_dir()
    prune = _discovery_prune_set(skip_non_production, skip_vendor)
    if scan_path.is_file():
        if scan_path.suffix.lower() != ".py":
            raise ValueError(f"Expected a Python file: {scan_path}")
        paths = [scan_path]
    elif is_tree:
        paths = sorted(
            path for path in _iter_tree_files(scan_path, prune,
                                              skip_non_production or skip_vendor,
                                              nonprod_markers=skip_non_production)
            if path.suffix.lower() == ".py"
            and not any(part in IGNORED_DIRS for part in path.parts)
            and not _is_excluded(path, scan_path, exclude_patterns)
            and not (config_excludes and config_excludes(_file_key(path, cwd)))
        )
        paths = _skip_nonprod_filenames(paths, skip_non_production, skip_vendor)
    else:
        raise ValueError(f"Path is not a regular file or directory: {scan_path}")

    if not paths:
        scope_note = non_production_scope_note()
        if scope_note:
            # The tree holds nothing but pruned non-production code: say so rather than letting the
            # caller read "No Python files found" as an empty directory.
            print(scope_note, file=sys.stderr)
        raise ValueError(f"No Python files found: {scan_path}")

    _t_enum = time.perf_counter()
    files = {}
    skipped = 0
    templated = 0
    total_chars = 0
    total = len(paths)
    _progress(f"discovered {total} python file(s) under {scan_path}")
    for index, path in enumerate(paths, 1):
        _PARTIAL["current_file"] = str(path)
        if index == 1 or index == total or index % PROGRESS_FILE_EVERY == 0:
            _progress(f"reading python ({index}/{total}) {path}")
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            # A single unreadable file must not abort the scan of the whole tree.
            skipped += 1
            print(f"Warning: skipping unreadable file {path}: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            continue
        # Only a tree walk drops files; a file named on the command line is always analysed.
        if is_tree and _is_template_interpolated(path, scan_path) and not _parses_as_python(source):
            templated += 1
            continue
        total_chars += len(source)
        files[_file_key(path, cwd)] = source
    _t_reads = time.perf_counter()
    if templated:
        _progress(f"skipped {templated} unparseable Jinja-interpolated file(s) under {scan_path}")
    if skipped:
        print(f"Warning: skipped {skipped} of {len(paths)} Python files; "
              f"{len(files)} scanned.", file=sys.stderr)
    print(f"TimeCodeSecurity [PROFILE] CollectFiles: enumerate={_t_enum - _t_enum0:.2f}s "
          f"(paths={total}), serial_read={_t_reads - _t_enum:.2f}s "
          f"(kept={len(files)}, chars={total_chars}, unreadable={skipped}, jinja_skipped={templated})",
          file=sys.stderr)
    _PARTIAL["current_file"] = None
    return files


AUX_YAML_SUFFIXES = (".yml", ".yaml")


def _collect_auxiliary_files(scan_path, exclude_patterns=None, config_excludes=None,
                             skip_non_production=False, skip_vendor=False):
    """Collect non-Python artefacts in one walk.

    Returns ``(templates, security documents, manifests, secret documents, scope map)``.
    Keys match _collect_files so findings share a single path namespace, and
    `--exclude` applies here too: a template under an excluded directory is just as
    out of scope as a .py file under it. `config_excludes` carries the same contract
    as in _collect_files, as does `skip_non_production` -- a template inside a skipped
    `examples/` tree is out of scope for exactly the same reason.

    The scope map carries each auxiliary document's key to its scope ("docker" for images and
    compose, "iac" for workflows, Kubernetes and Terraform, "sca" for dependency manifests and
    lockfiles, "secrets" for config and env documents). It exists because a Kubernetes manifest
    is recognised from content, not from its path, so the bucketing decision has to survive the
    walk for `_scope_of` to report it honestly.
    """
    cwd = Path.cwd().resolve()
    if not scan_path.exists():
        raise FileNotFoundError(f"Path does not exist: {scan_path}")

    prune = _discovery_prune_set(skip_non_production, skip_vendor)
    if scan_path.is_file():
        paths = [scan_path]
    elif scan_path.is_dir():
        # count_pruned stays off here: the note reports python files held back, and the Python
        # collection below walks the same tree -- counting twice would double the figure.
        paths = sorted(
            path for path in _iter_tree_files(scan_path, prune, False, nonprod_markers=skip_non_production)
            if not any(part in IGNORED_DIRS for part in path.parts)
            and not _is_excluded(path, scan_path, exclude_patterns)
            and not (config_excludes and config_excludes(_file_key(path, cwd)))
        )
    else:
        return {}, {}, {}, {}, {}

    templates = {}
    iac = {}
    manifests = {}
    secrets = {}
    aux_scopes = {}
    buckets = {}
    skipped = 0
    for path in paths:
        if skip_non_production:
            bname = path.name.lower()
            if bname in _NON_PROD_ENV_FILENAMES or (bname.startswith(".env.") and bname.endswith(_NON_PROD_ENV_SUFFIXES)):
                continue
        relative = str(path).replace("\\", "/")
        if is_template_path(relative):
            buckets[path] = (templates, "html")
        elif is_container_path(relative):
            buckets[path] = (iac, "docker")
        elif is_iac_security_path(relative):
            buckets[path] = (iac, "iac")
        elif is_manifest_path(relative):
            buckets[path] = (manifests, "sca")
        elif relative.lower().endswith(AUX_YAML_SUFFIXES):
            # Scope undecided until the content is read: a Kubernetes workload manifest belongs
            # to IaC, and only a YAML document that is not one falls through to the secret reader.
            buckets[path] = (iac, None)
        elif is_secret_path(relative):
            buckets[path] = (secrets, "secrets")

    total = len(buckets)
    _progress(f"discovered {total} auxiliary candidate(s) under {scan_path}")
    unclassified_yaml = 0
    for index, (path, (bucket, scope)) in enumerate(buckets.items(), 1):
        _PARTIAL["current_file"] = str(path)
        if index == 1 or index == total or index % PROGRESS_FILE_EVERY == 0:
            _progress(f"reading auxiliary ({index}/{total}) {path}")
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            # Same contract as _collect_files above: one unreadable template or IaC file is a
            # local fault, so it is reported and skipped. Re-raising here used to abort the whole
            # tree scan and exit 2, losing every Python finding in the repository.
            skipped += 1
            print(f"Warning: skipping unreadable auxiliary file {path}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        if scope is None:
            if is_kubernetes_manifest(source):
                scope = "iac"
            elif is_secret_path(str(path).replace("\\", "/")):
                bucket, scope = secrets, "secrets"
            else:
                unclassified_yaml += 1
                continue
        key = _file_key(path, cwd)
        bucket[key] = source
        if bucket is not templates:
            aux_scopes[key] = scope
    classified_total = len(templates) + len(iac) + len(manifests) + len(secrets)
    if unclassified_yaml:
        _progress(
            f"classified {classified_total} auxiliary file(s) "
            f"({unclassified_yaml} non-K8s/non-secret YAML skipped)"
        )
    if skipped:
        print(f"Warning: skipped {skipped} of {total} auxiliary files; "
              f"{classified_total} scanned.",
              file=sys.stderr)
    _PARTIAL["current_file"] = None
    return templates, iac, manifests, secrets, aux_scopes


def _iter_ast_imports(tree):
    """Yield (lineno, level, module, names_list) for Import / ImportFrom nodes in `tree`."""
    from collections import deque
    _imp_t = ast.Import
    _imp_from_t = ast.ImportFrom
    _try_types = (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)
    _match_type = getattr(ast, "Match", None)
    _container_types = (
        ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
        ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
    )
    q = deque(getattr(tree, "body", ()))
    while q:
        node = q.popleft()
        nt = type(node)
        if nt is _imp_t:
            yield node.lineno, 0, None, [alias.name for alias in node.names if alias.name]
        elif nt is _imp_from_t:
            yield (
                node.lineno,
                int(getattr(node, "level", 0) or 0),
                node.module,
                [alias.name for alias in node.names if alias.name],
            )
        elif nt in _container_types:
            q.extend(node.body)
            orelse = getattr(node, "orelse", None)
            if orelse:
                q.extend(orelse)
        elif nt in _try_types:
            q.extend(node.body)
            for h in node.handlers:
                q.extend(h.body)
            if node.orelse:
                q.extend(node.orelse)
            if node.finalbody:
                q.extend(node.finalbody)
        elif _match_type is not None and nt is _match_type:
            for c in node.cases:
                q.extend(c.body)


def _local_import_dep_hashes(files, scan_root, preparsed_trees=None):
    """Return {fpath: sorted [(dep_rel_path, sha256_hex), ...]} for local imports in `files`."""
    if not files:
        return {}
    root_dir = scan_root.resolve() if scan_root.is_dir() else scan_root.resolve().parent
    rel_by_path = {}
    sha256_by_path = {}
    mod_to_paths = {}
    for fpath, source in files.items():
        raw = source.encode("utf-8", errors="replace")
        sha256_by_path[fpath] = hashlib.sha256(raw).hexdigest()
        try:
            rel = Path(fpath).resolve().relative_to(root_dir).as_posix()
        except ValueError:
            rel = str(fpath).replace("\\", "/")
        rel_by_path[fpath] = rel
        stem = rel[:-3] if rel.endswith(".py") else rel
        parts = [p for p in stem.split("/") if p]
        if parts and parts[-1] == "__init__":
            mod_name = ".".join(parts[:-1])
        else:
            mod_name = ".".join(parts)
        if mod_name:
            mod_to_paths.setdefault(mod_name, []).append(fpath)

    def _prefixes(dotted):
        parts = [p for p in dotted.split(".") if p]
        return [".".join(parts[:i]) for i in range(len(parts), 0, -1)]

    direct_deps = {fpath: set() for fpath in files}
    for fpath, source in files.items():
        tree = (preparsed_trees or {}).get(fpath)
        if not isinstance(tree, ast.AST):
            try:
                tree = ast.parse(source)
            except (SyntaxError, ValueError):
                continue
        pkg_parts = list(PurePosixPath(rel_by_path[fpath]).parent.parts)
        if pkg_parts == ["."]:
            pkg_parts = []
        candidates = set()
        for _lineno, level, module, names in _iter_ast_imports(tree):
            if level == 0 and module is None:
                for nm in names:
                    candidates.update(_prefixes(nm))
                    if pkg_parts:
                        candidates.update(_prefixes(".".join([*pkg_parts, nm])))
            else:
                if level > 0:
                    if level - 1 > len(pkg_parts):
                        continue
                    base_parts = pkg_parts[:len(pkg_parts) - (level - 1)]
                    base_mod = ".".join(base_parts)
                else:
                    base_mod = ""
                full_mod = (
                    f"{base_mod}.{module}"
                    if (base_mod and module)
                    else (module or base_mod)
                )
                if full_mod:
                    candidates.update(_prefixes(full_mod))
                    for nm in names:
                        if nm != "*":
                            candidates.add(f"{full_mod}.{nm}")
                else:
                    for nm in names:
                        if nm != "*":
                            candidates.add(nm)
                if level == 0 and pkg_parts and module:
                    sib_mod = ".".join([*pkg_parts, module])
                    candidates.update(_prefixes(sib_mod))
                    for nm in names:
                        if nm != "*":
                            candidates.add(f"{sib_mod}.{nm}")
        for cand in candidates:
            for dep_fp in mod_to_paths.get(cand, ()):
                if dep_fp != fpath:
                    direct_deps[fpath].add(dep_fp)

    dep_hashes = {}
    for fpath in files:
        seen = set()
        stack = list(direct_deps.get(fpath, ()))
        while stack:
            dep = stack.pop()
            if dep in seen or dep == fpath:
                continue
            seen.add(dep)
            stack.extend(direct_deps.get(dep, ()))
        dep_hashes[fpath] = sorted(
            (rel_by_path[dep], sha256_by_path[dep])
            for dep in seen
        )
    return dep_hashes


def _imported_root_index(tracker, files=None):
    """One import walk -> (first-wins roots map, every importer per root sorted by file, line).

    Reuses the ``tracker.modules`` trees instead of re-reading or re-parsing anything, so the
    reachability proof never adds a second AST pass to a scan. A tree that is not a stdlib AST
    (the opt-in tree-sitter reader) is parsed from the engine's own source snapshot. The first
    importer wins in the roots map, which makes the evidence deterministic regardless of module
    iteration order; the hit lists let a monorepo manifest prefer proof from inside its own
    sub-package subtree before falling back to the repo-wide first importer.
    """
    roots = {}
    hits = {}
    if tracker is None:
        if not files:
            return roots, hits
        paths = {fpath: fpath for fpath in files}
        trees = files.items()
    else:
        paths = getattr(tracker, "file_paths", {}) or {}
        sources = getattr(tracker, "files", {}) or {}
        modules = getattr(tracker, "modules", {}) or {}
        if modules:
            trees = modules.items()
        else:
            trees = (
                (module, sources.get(path))
                for module, path in paths.items()
                if sources.get(path)
            )
    for module, tree_or_source in trees:
        tree = tree_or_source
        if not isinstance(tree, ast.AST):
            source = tree
            if not source:
                continue
            try:
                tree = ast.parse(source)
            except (SyntaxError, ValueError):
                continue
        path = str(paths.get(module, module))
        for lineno, level, mod_name, names in _iter_ast_imports(tree):
            # A relative import names this project's own module, not a distribution.
            if level:
                continue
            if mod_name is not None:
                names = [mod_name]
            for name in names:
                root = name.split(".", 1)[0]
                if root:
                    if root not in roots:
                        roots[root] = (path, lineno)
                    hits.setdefault(root, []).append((path, lineno))
    for root in hits:
        hits[root].sort()
    return roots, hits


def _imported_roots(tracker):
    """Top-level import roots across the Python files the engine already parsed (first wins)."""
    return _imported_root_index(tracker)[0]


def _merge_findings(*finding_groups):
    sr = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    best, order = {}, []
    for group in finding_groups:
        for item in group:
            k = (item["file"], item["line"], item["cwe"])
            sc = (1 if str(item.get("confidence", "HIGH")).upper().startswith(("CONF", "HIGH")) else 0, sr.get(str(item.get("severity", "LOW")).upper(), 0), len(str(item.get("message", ""))))
            if k not in best:
                best[k] = (sc, item)
                order.append(k)
            elif sc > best[k][0]:
                best[k] = (sc, item)
    return sorted([best[k][1] for k in order], key=lambda entry: (entry["file"], entry["line"], entry["cwe"]))


# Several CWEs describe one *attribute* of the same defect: a single weak-digest call can
# be simultaneously a broken algorithm (327/328) and a storage-strength failure (759/916),
# and one set_cookie() can lack Secure (614), HttpOnly (1004) and SameSite (1275). Reporting
# every attribute as its own alert multiplies the count without adding an actionable site.
# An unbounded `f.read()` is the same case from the other direction: the rule engine calls it
# CWE-400 and the structural batch calls the identical call node CWE-770, so one sink is
# counted as two findings.
# The families below collapse to one finding per (file, line); the surviving CWEs are kept
# in `consolidated_from` so nothing is lost. This is presentation-only: the engine still emits
# every CWE, which is what the benchmark scores per rule.
FAMILY_PRIORITY = {
    "CRYPTO_HASH": ("CWE-327", "CWE-916", "CWE-759", "CWE-328"),
    "INSECURE_COOKIE": ("CWE-614", "CWE-1004", "CWE-1275"),
    "RESOURCE_EXHAUSTION": ("CWE-770", "CWE-400"),
    "CLEARTEXT_PROTOCOL": ("CWE-319", "CWE-937"),
    "XML_UNSAFE_PARSE": ("CWE-611", "CWE-776"),
}
FAMILY_OF_CWE = {
    cwe: family for family, members in FAMILY_PRIORITY.items() for cwe in members
}
COOKIE_FLAG_BY_CWE = {"CWE-614": "Secure", "CWE-1004": "HttpOnly", "CWE-1275": "SameSite"}
SEVERITY_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _family_message(family, primary, members_by_cwe):
    """Alert text naming what the collapsed CWEs actually proved."""
    if family == "INSECURE_COOKIE":
        flags = [COOKIE_FLAG_BY_CWE[cwe] for cwe in FAMILY_PRIORITY[family] if cwe in members_by_cwe]
        return f"{primary}: Insecure Cookie Configuration (Missing {', '.join(flags)})"
    source = members_by_cwe[primary][0]["message"]
    operation = source.split(":", 1)[1].strip() if ":" in source else source
    secondaries = [cwe for cwe in FAMILY_PRIORITY[family] if cwe in members_by_cwe and cwe != primary]
    suffix = f" (consolidated: {', '.join(secondaries)})" if secondaries else ""
    return f"{primary}: {operation}{suffix}"


def _consolidate_family(family, group):
    members_by_cwe = {}
    for finding in group:
        members_by_cwe.setdefault(finding["cwe"], []).append(finding)
    priority = FAMILY_PRIORITY[family]
    primary = next(cwe for cwe in priority if cwe in members_by_cwe)
    representative = members_by_cwe[primary][0]
    consolidated = []
    for cwe in priority:
        consolidated.extend(member for member in members_by_cwe.get(cwe, []) if member is not representative)
    return {
        **representative,
        "cwe": primary,
        "line": min(member["line"] for member in group),
        "severity": max(
            (member["severity"] for member in group),
            key=lambda value: SEVERITY_RANK.get(value, 0),
        ),
        "confidence": max(
            (member.get("confidence", "MEDIUM") for member in group),
            key=lambda value: CONFIDENCE_ORDER.get(value, 0),
        ),
        "message": _family_message(family, primary, members_by_cwe),
        "consolidated_from": [f"{member['cwe']}@{member['line']}" for member in consolidated],
    }


def _norm_dedup_path(path_text):
    norm = str(path_text or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


_EXPOSURE_RANK = {
    "INTERNAL_NON_WEB": 0,
    "AUTH_PROTECTED_ROUTE": 1,
    "EXPOSED_PUBLIC_ROUTE": 2,
}


def _merge_exact_site(group):
    best = max(
        group,
        key=lambda m: (
            SEVERITY_RANK.get(m.get("severity", "LOW"), 0),
            CONFIDENCE_ORDER.get(m.get("confidence", "MEDIUM"), 0),
            1 if (m.get("proof_graph") or m.get("flow_trace")) else 0,
        ),
    )
    merged = dict(best)
    merged["file"] = _norm_dedup_path(merged.get("file", ""))
    merged["severity"] = max((m.get("severity", "LOW") for m in group), key=lambda v: SEVERITY_RANK.get(v, 0))
    merged["confidence"] = max((m.get("confidence", "MEDIUM") for m in group), key=lambda v: CONFIDENCE_ORDER.get(v, 0))
    for member in group:
        if not merged.get("proof_graph") and member.get("proof_graph"):
            merged["proof_graph"] = member["proof_graph"]
        if not merged.get("flow_trace") and member.get("flow_trace"):
            merged["flow_trace"] = member["flow_trace"]
        if not merged.get("source_line") and member.get("source_line"):
            for k in ("source_file", "source_line", "source_symbol", "sink_symbol"):
                if k in member:
                    merged[k] = member[k]
        if not merged.get("xml_input") and member.get("xml_input"):
            merged["xml_input"] = member["xml_input"]
        if member.get("exposure"):
            cur_exp = merged.get("exposure")
            if not cur_exp or _EXPOSURE_RANK.get(member["exposure"], -1) > _EXPOSURE_RANK.get(cur_exp, -1):
                merged["exposure"] = member["exposure"]
        rel = member.get("related_cwes")
        if rel:
            cur = list(merged.get("related_cwes") or [])
            for r in rel:
                if r not in cur:
                    cur.append(r)
            merged["related_cwes"] = cur
    return merged


def consolidate_findings(findings):
    """Collapse same-site CWE families and exact same-site duplicates across all engines."""
    if not findings:
        return []
    buckets = {}
    ordered_keys = []
    for finding in findings:
        norm_file = _norm_dedup_path(finding.get("file", ""))
        cwe = finding["cwe"]
        family = FAMILY_OF_CWE.get(cwe)
        if family and (finding.get("category") == "SCA" or "allows only versions below" in str(finding.get("message", ""))):
            family = None
        key = (("FAMILY", family, norm_file, finding["line"]) if family else ("EXACT", cwe, norm_file, finding["line"]))
        bucket = buckets.get(key)
        if bucket is None:
            buckets[key] = [finding]
            ordered_keys.append((key, family, norm_file))
        else:
            bucket.append(finding)

    consolidated = []
    for key, family, norm_file in ordered_keys:
        group = buckets[key]
        if family:
            item = _consolidate_family(family, group)
            item["file"] = norm_file
            for member in group:
                if not item.get("proof_graph") and member.get("proof_graph"):
                    item["proof_graph"] = member["proof_graph"]
                if not item.get("flow_trace") and member.get("flow_trace"):
                    item["flow_trace"] = member["flow_trace"]
                if not item.get("source_line") and member.get("source_line"):
                    for k in ("source_file", "source_line", "source_symbol", "sink_symbol"):
                        if k in member:
                            item[k] = member[k]
                if not item.get("xml_input") and member.get("xml_input"):
                    item["xml_input"] = member["xml_input"]
                if member.get("exposure"):
                    cur_exp = item.get("exposure")
                    if not cur_exp or _EXPOSURE_RANK.get(member["exposure"], -1) > _EXPOSURE_RANK.get(cur_exp, -1):
                        item["exposure"] = member["exposure"]
            consolidated.append(item)
        elif len(group) == 1:
            single = dict(group[0])
            single["file"] = norm_file
            consolidated.append(single)
        else:
            consolidated.append(_merge_exact_site(group))

    # Collapse cross-file findings whose SINK (file, line, cwe/family) is already reported
    # by single-file AST, enriching the sink row with the cross-file flow_trace.
    def _cf_canon_path(path_text):
        import os as _os
        raw = _norm_dedup_path(path_text)
        if not raw:
            return ""
        try:
            return _os.path.normcase(_os.path.realpath(raw)).replace("\\", "/")
        except OSError:
            return raw

    def _dedup_cross_file_sinks(rows):
        _sink_index = {}
        for _item in rows:
            _cat = _item.get("category")
            if _cat not in ("cross_file", "SCA") and _item.get("file") and _item.get("line"):
                try:
                    _ln = int(_item["line"])
                except (TypeError, ValueError):
                    continue
                _fam = FAMILY_OF_CWE.get(_item.get("cwe")) or _item.get("cwe")
                _sink_index[(_cf_canon_path(_item["file"]), _ln, _fam)] = _item
        _deduped = []
        _cf_sink_index = {}
        for _item in rows:
            if _item.get("category") == "cross_file":
                _trace = _item.get("flow_trace") or []
                _sink_hop = next((h for h in reversed(_trace) if isinstance(h, dict) and h.get("role") == "SINK"), None)
                if _sink_hop and _sink_hop.get("file") and _sink_hop.get("line"):
                    try:
                        _sln = int(_sink_hop["line"])
                    except (TypeError, ValueError):
                        _sln = None
                    if _sln is not None:
                        _fam = FAMILY_OF_CWE.get(_item.get("cwe")) or _item.get("cwe")
                        _cf_key = (_cf_canon_path(_sink_hop["file"]), _sln, _fam)
                        _target = _sink_index.get(_cf_key)
                        if _target is None:
                            _cf_existing = _cf_sink_index.get(_cf_key)
                            if _cf_existing is not None:
                                if SEVERITY_RANK.get(_item.get("severity", "LOW"), 0) > SEVERITY_RANK.get(_cf_existing.get("severity", "LOW"), 0):
                                    _cf_existing["severity"] = _item["severity"]
                                if CONFIDENCE_ORDER.get(_item.get("confidence", "MEDIUM"), 0) > CONFIDENCE_ORDER.get(_cf_existing.get("confidence", "MEDIUM"), 0):
                                    _cf_existing["confidence"] = _item["confidence"]
                                _callers = _cf_existing.setdefault("additional_callers", [])
                                _caller_ref = {"file": _item.get("file"), "line": _item.get("line")}
                                if _caller_ref not in _callers and len(_callers) < 50:
                                    _callers.append(_caller_ref)
                                _cf_existing["caller_count"] = 1 + len(_callers)
                                continue
                            _cf_sink_index[_cf_key] = _item
                        if _target is not None:
                            if not _target.get("flow_trace") and _trace:
                                _target["flow_trace"] = _trace
                            if SEVERITY_RANK.get(_item.get("severity", "LOW"), 0) > SEVERITY_RANK.get(_target.get("severity", "LOW"), 0):
                                _target["severity"] = _item["severity"]
                            if CONFIDENCE_ORDER.get(_item.get("confidence", "MEDIUM"), 0) > CONFIDENCE_ORDER.get(_target.get("confidence", "MEDIUM"), 0):
                                _target["confidence"] = _item["confidence"]
                            continue
            _deduped.append(_item)
        return _deduped
    return _dedup_cross_file_sinks(sorted(consolidated, key=lambda item: (item["file"], item["line"], item["cwe"])))


_GENERIC_SOURCE_SYMBOLS = {
    "User Input", "USER_INPUT", "Untrusted Input Origin", "STATIC_PATTERN",
}
_STRUCTURAL_RULE_TRANSFORM_RE = re.compile(
    r"^(?:cwe-\d+(?:_[a-z0-9]+)*|.*_phase\d+)_(?:structural_)?violation$"
)
_KNOWN_DATAFLOW_SOURCE_RE = re.compile(
    r"SQL|OS_COMMAND|COMMAND_INJECTION|CODE_INJECTION|INJECTION|"
    r"SSRF|SERVER_SIDE_REQUEST|DYNAMIC_URL|URL_FETCH|PATH_TRAVERSAL|"
    r"SEND_FILE|DESERIALIZ|PICKLE|YAML_LOAD|XML_ENTITY|TEMPLATE|XSS"
)


def _nearest_source_for_finding(sources_by_id, edge, sink_location, sources_by_file=None):
    """Resolve concrete source node for an edge without a proof_graph when it represents dataflow."""
    source_node = sources_by_id.get(edge.source_id)
    if (
        source_node is not None
        and getattr(source_node, "location", None) is not None
        and getattr(source_node, "symbol", "") not in _GENERIC_SOURCE_SYMBOLS
    ):
        return source_node
    transform = str(getattr(edge, "transform", "") or "")
    if _STRUCTURAL_RULE_TRANSFORM_RE.match(transform.lower()):
        return None
    source_id = str(getattr(edge, "source_id", "") or "")
    if not (source_id.startswith("SRC-") or _KNOWN_DATAFLOW_SOURCE_RE.search(f"{source_id} {transform}")):
        return None
    pool = sources_by_file.get(sink_location.file, ()) if sources_by_file is not None else sources_by_id.values()
    candidates = [
        src for src in pool
        if getattr(src, "location", None) is not None
        and src.location.file == sink_location.file
        and getattr(src, "symbol", "") not in _GENERIC_SOURCE_SYMBOLS
        and src.location.line_start <= sink_location.line_start
    ]
    return max(candidates, key=lambda src: src.location.line_start) if candidates else None


_CONTEXT_FREE_HIGH_SOURCE_IDS = frozenset({
    "INSECURE_CONFIGURATION",
    "HARDCODED_CREDENTIAL",
    "HARDCODED_CREDENTIAL_LEAK",
    "HARDCODED_AWS_TOKEN",
    "HARDCODED_PASSWORD_DEFAULT",
    "HARDCODED_JWT_SECRET",
    "HARDCODED_CREDENTIAL_IN_PAYLOAD",
    "SENSITIVE_DATA_LOGGING",
    "LOGGER_CREDENTIAL_LEAK",
    "WEAK_PASSWORD_HASH",
    "UNSALTED_PASSWORD_HASH",
    "WEAK_HASH_NEW",
    "WEAK_HASH_CONSTRUCTOR",
    "WEAK_HASH_PASSWORD_USAGE",
    "WEAK_CRYPTO_KEY_SIZE",
    "INSUFFICIENT_KEY_SIZE",
    "WEAK_SSL_PROTOCOL",
    "PYOPENSSL_INSECURE_METHOD",
    "CRYPTOGRAPHY_LEGACY_ALGO",
    "INSECURE_CIPHER_MODE_ECB",
    "WEAK_CIPHER_LEGACY",
    "EMPTY_CIPHER_KEY",
    "INSECURE_TEMP_FILE",
    "INSECURE_FILE_PERMISSIONS",
    "INSECURE_FILE_MODE_RESIDUAL",
    "INSECURE_SOCKET_BINDING",
    "INSECURE_INTERFACE_BINDING",
    "ACTIVE_DEBUG_CODE",
    "XML_ENTITY_EXPANSION",
    "CLEARTEXT_SENSITIVE_STORAGE",
    "CLEARTEXT_HTTP_TRANSMISSION",
    "CLEARTEXT_AUTH_TRANSPORT",
    "DEPRECATED_INSECURE_PROTOCOL",
    "DEPRECATED_TLS_WRAPPER_API",
    "UNVERIFIED_HTTPS_CONNECTION",
    "SSL_CONTEXT_GLOBAL_OVERRIDE",
    "DISABLED_SSL_VERIFICATION",
    "DISABLED_TLS_VERIFICATION",
    "SESSION_FIXATION",
    "INSECURE_DESERIALIZATION",
    "UNSAFE_DESERIALIZATION",
    "UNSAFE_YAML_LOADER",
    "UNSAFE_RUAMEL_YAML",
    "UNSAFE_PICKLE_USAGE",
    "MARSHAL_USAGE",
    "UNRESTRICTED_FILE_UPLOAD",
    "IMPROPER_PRIVILEGE_MANAGEMENT",
    "IMPROPER_AUTHENTICATION",
    "INSECURE_COOKIE_FLAGS",
    "INSECURE_COOKIE_SECURE_FLAG",
    "INSECURE_COOKIE_SAMESITE",
    "CSRF_MISSING_PROTECTION",
    "CSRF_EXEMPT_VIEW",
    "FLASK_CSRF_DISABLED",
    "UNVERIFIED_JWT_DECODE",
    "PERMISSIVE_CORS_POLICY",
    "TEMPLATE_AUTOESCAPE_DISABLED",
    "INSECURE_JINJA_CONFIG",
    "EMPTY_PASSWORD_POLICY",
    "UNBOUNDED_RESOURCE_ALLOCATION",
    "DIAGNOSTIC_INFO_EXPOSURE",
})


def _classify_finding_confidence(edge, sink, sources_by_id):
    """Return ``(confidence, proof_kind)`` honestly separating proven flows from patterns."""
    sink_type = sink.metadata.get("sink_type") or sink.metadata.get("category")
    if sink_type in LOW_CONFIDENCE_SINK_TYPES:
        return "LOW", "HEURISTIC_LOW"
    if edge.kind != "CONFIRMED_DATA_FLOW":
        return "MEDIUM", "POTENTIAL"
    if edge.proof_graph is not None and getattr(edge.proof_graph, "nodes", None):
        return "HIGH", "TAINT_PROOF"
    source_id = str(getattr(edge, "source_id", "") or "")
    src_node = sources_by_id.get(source_id)
    if src_node is not None and getattr(src_node, "symbol", "") not in _GENERIC_SOURCE_SYMBOLS:
        return "HIGH", "TAINT_PROOF"
    if source_id in _CONTEXT_FREE_HIGH_SOURCE_IDS:
        return "HIGH", "CONTEXT_FREE"
    return "MEDIUM", "SYNTHETIC_PATTERN"


def _findings_for(tracker, edges):
    sinks = {sink.id: sink for sink in tracker.sinks}
    sources = {src.id: src for src in tracker.sources}
    sources_by_file = {}
    for src in tracker.sources:
        loc = getattr(src, "location", None)
        if loc is not None and getattr(src, "symbol", "") not in _GENERIC_SOURCE_SYMBOLS:
            sources_by_file.setdefault(loc.file, []).append(src)
    by_identity = {}
    for edge in edges:
        sink = sinks.get(edge.target_id)
        if sink is None:
            continue
        cwe = sink.metadata.get("cwe")
        if not cwe and edge.proof_graph is not None:
            cwe = edge.proof_graph.cwe
        cwe = cwe or "UNKNOWN_CWE"
        rule = get_rule(cwe)
        confidence_label = "CONFIRMED" if edge.kind == "CONFIRMED_DATA_FLOW" else "POTENTIAL"
        severity = str(
            sink.metadata.get("severity")
            or (rule.get_severity(confidence_label) if rule else "HIGH")
        ).upper()
        # HIGH follows the engine's own CONFIRMED label. Phase collectors record a sink with a
        # synthetic source id (`OS_COMMAND_EXECUTION`, `WEAK_HASH_ALGORITHM`) and still say
        # CONFIRMED, so this over-claims rather than under-claims: a `--min-confidence high`
        # run may show a pattern row, but it can never hide a traced flow behind a filter.
        confidence, proof_kind = _classify_finding_confidence(edge, sink, sources)
        location = sink.location
        file_path = location.file.replace("\\", "/")
        finding = {
            "file": file_path,
            "line": location.line_start,
            "cwe": cwe,
            "severity": severity,
            "confidence": confidence,
            "proof_kind": proof_kind,
            "category": sink.metadata.get("category") or (rule.category if rule else "Security"),
            "message": sink.metadata.get("message") or \
                f"{cwe}: {sink.metadata.get('operation') or sanitize_symbol_display(sink.symbol)}",
            "exposure": sink.metadata.get("exposure", "INTERNAL_NON_WEB"),
        }
        if edge.proof_graph is not None and getattr(edge.proof_graph, "nodes", None):
            finding["proof_graph"] = edge.proof_graph.to_dict()
        else:
            source_node = _nearest_source_for_finding(sources, edge, location, sources_by_file=sources_by_file)
            if source_node is not None:
                finding["source_file"] = source_node.location.file.replace("\\", "/")
                finding["source_line"] = source_node.location.line_start
                finding["source_symbol"] = source_node.symbol
                finding["sink_symbol"] = sink.symbol
        # Triage-only shape label (CWE-611 today). It rides beside the message, never inside it,
        # so the canonical keys the baselines compare cannot move because of it.
        xml_input = sink.metadata.get("xml_input")
        if xml_input:
            finding["xml_input"] = xml_input
        identity = (finding["file"], finding["line"], finding["cwe"])
        existing = by_identity.get(identity)
        if existing is None:
            by_identity[identity] = finding
        else:
            if CONFIDENCE_ORDER[confidence] > CONFIDENCE_ORDER[existing["confidence"]]:
                # One site can be reached by several edges; the loudest label wins so a
                # confidence filter can never hide a confirmed flow behind a weaker edge.
                existing["confidence"] = confidence
            if finding.get("proof_graph") and not existing.get("proof_graph"):
                existing["proof_graph"] = finding["proof_graph"]
            if finding.get("source_line") and not existing.get("source_line"):
                existing["source_file"] = finding["source_file"]
                existing["source_line"] = finding["source_line"]
                existing["source_symbol"] = finding["source_symbol"]
                existing["sink_symbol"] = finding["sink_symbol"]
    return sorted(by_identity.values(),
                  key=lambda item: (item["file"], item["line"], item["cwe"]))


def _parse_line_ranges(spec):
    """Parse a --lines value like '4-5' or '4-5,10' into inclusive (start, end) ranges.

    Returns None when the spec is empty/absent, meaning a full-file scan.
    Raises ValueError on malformed input so the CLI can report it cleanly.
    """
    if not spec:
        return None
    ranges = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        bounds = part.split("-", 1)
        try:
            start = int(bounds[0].strip())
            end = int(bounds[1].strip()) if len(bounds) > 1 else start
        except ValueError as exc:
            raise ValueError(f"Invalid --lines range {part!r}; expected START[-END]") from exc
        if start < 1 or end < start:
            raise ValueError(f"Invalid --lines range {part!r}; lines must be positive and ordered")
        ranges.append((start, end))
    return ranges or None


def _in_line_ranges(line, ranges):
    return ranges is None or any(start <= line <= end for start, end in ranges)


def _scope_findings_to_lines(findings, ranges):
    """Keep findings whose sink line intersects the requested ranges.

    Findings without a usable line number are kept: dropping them would turn an
    incremental scan into a false-negative source.
    """
    if ranges is None:
        return findings
    scoped = []
    for finding in findings:
        line = finding.get("line")
        if not isinstance(line, int):
            scoped.append(finding)
            continue
        if _in_line_ranges(line, ranges):
            scoped.append(finding)
    return scoped


def _extract_inline_suppressions(*source_maps):
    """Parse exact-line directives once, before raw sources can be released."""
    combined = {}
    for mapping in source_maps:
        combined.update(mapping)
    return extract_exact_line_directives(combined)



def _apply_semantic_safelist_filters(findings, audit_all=False):
    """Layer 4 Universal Exit Gate: delegates to Single Source of Truth in tcs_config."""
    if audit_all or not findings:
        return findings
    import ast as _ast
    import pathlib as _pathlib
    import tcs_config as _tc

    _tree_cache: dict = {}

    def _get_tree_and_lines(fp: str):
        if fp in _tree_cache:
            return _tree_cache[fp]
        try:
            p = _pathlib.Path(fp)
            if not p.is_file():
                _tree_cache[fp] = (None, [])
                return _tree_cache[fp]
            raw = p.read_text(encoding="utf-8", errors="replace")
            lines_ = raw.splitlines()
            try:
                tree = _ast.parse(raw)
                for parent in _ast.walk(tree):
                    for child in _ast.iter_child_nodes(parent):
                        setattr(child, "parent", parent)
            except SyntaxError:
                tree = None
            _tree_cache[fp] = (tree, lines_)
        except Exception:
            _tree_cache[fp] = (None, [])
        return _tree_cache[fp]

    def _nodes_and_fn_at_line(tree, lineno: int):
        if tree is None or lineno <= 0:
            return [], None
        matched = []
        enclosing_fn = None
        for node in _ast.walk(tree):
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start)
            if start <= lineno <= end:
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    enclosing_fn = node
                if start == lineno:
                    matched.append(node)
        return matched, enclosing_fn

    def _extract_sink_targets(finding):
        targets = []
        fp = str(finding.get("file") or "")
        ln = int(finding.get("line") or 0)
        if fp and ln:
            targets.append((fp, ln))
        for fk, lk in (("sink_file", "sink_line"), ("callee_file", "callee_sink_lineno")):
            s_fp = finding.get(fk)
            s_ln = finding.get(lk)
            if s_fp and s_ln:
                targets.append((str(s_fp), int(s_ln)))
        for tk in ("trace", "flow_trace"):
            trace = finding.get(tk)
            if isinstance(trace, list) and trace:
                last = trace[-1]
                if isinstance(last, dict) and last.get("file") and last.get("line"):
                    targets.append((str(last["file"]), int(last["line"])))
        return targets

    target_cwes = {"CWE-78", "CWE-89", "CWE-94", "CWE-96", "CWE-287", "CWE-384", "CWE-798", "CWE-916"}

    def _is_provably_safe_finding(finding: dict) -> bool:
        cwe = str(finding.get("cwe") or "")
        if cwe not in target_cwes:
            return False
        targets = _extract_sink_targets(finding)
        if not targets:
            return False

        for tfp, tln in targets:
            if _tc.is_corpus_shielded(tfp):
                continue
            tree, lines_ = _get_tree_and_lines(tfp)
            nodes, enclosing_fn = _nodes_and_fn_at_line(tree, tln)
            line_txt = lines_[tln - 1] if 1 <= tln <= len(lines_) else ""

            if cwe == "CWE-78":
                if any(_tc.is_safe_subprocess_call(n) for n in nodes):
                    return True
            elif cwe == "CWE-89":
                for n in nodes:
                    if isinstance(n, _ast.Call):
                        if _tc.is_safe_non_db_execute(n, tfp) or _tc.is_safe_ddl_execute(n, enclosing_fn):
                            return True
            elif cwe == "CWE-94":
                if any(_tc.is_safe_cwe94_deploy_write(n, tfp) for n in nodes):
                    return True
            elif cwe == "CWE-96":
                if any(_tc.is_safe_cwe96_static_assign(n) for n in nodes):
                    return True
            elif cwe == "CWE-287":
                if any(_tc.is_safe_cwe287_guarded_assign(n) for n in nodes):
                    return True
            elif cwe == "CWE-384":
                if any(_tc.is_safe_cwe384_flask_cookie(n, tree, tfp) for n in nodes):
                    return True
            elif cwe == "CWE-798":
                cand_strs = [
                    n.value.value.strip()
                    for n in nodes
                    if isinstance(n, (_ast.Assign, _ast.AnnAssign))
                    and isinstance(getattr(n, "value", None), _ast.Constant)
                    and isinstance(n.value.value, str)
                ]
                if not cand_strs and "=" in line_txt:
                    rhs = line_txt.split("=", 1)[1].strip().strip('"').strip("'").strip()
                    if rhs:
                        cand_strs.append(rhs)
                if any(_tc.is_safe_cwe798_literal(sv) for sv in cand_strs):
                    return True
            elif cwe == "CWE-916":
                if "password" not in line_txt.lower() and "passwd" not in line_txt.lower():
                    if any(
                        isinstance(n, _ast.Call)
                        and _tc._ssot_dotted(n.func) in (
                            "hashlib.sha256", "hashlib.sha384", "hashlib.sha512",
                            "hashlib.sha3_256", "hashlib.sha3_512", "hashlib.blake2b", "hashlib.blake2s",
                        )
                        for n in nodes
                    ):
                        return True
        return False

    return [f for f in findings if not _is_provably_safe_finding(f)]

def _apply_inline_suppressions(findings, suppressions):
    """Drop findings named by a `# tcs: ignore[CWE-XXX]` comment on the finding's own line.

    `suppressions` is either the pre-extracted directive map or a source map, so callers can
    release the raw texts before this reporting-stage pass runs. A finding whose file is absent
    from that map is kept: an unreadable source can never suppress anything.
    """
    if not findings or not suppressions:
        return findings
    sample = next(iter(suppressions.values()), None)
    if isinstance(sample, dict):
        apply_exact_line_directives(findings, suppressions)
    else:
        resolve_line_suppressions(findings, suppressions)
    return [finding for finding in findings if not finding.get("suppressed")]


def _low_ram_wave_size(file_count, available_ram_mb):
    """Select bounded AST waves only below the scanner's hardware safety floor."""
    from tcs.parallel_scanner import HARD_SAFETY_THRESHOLD_MB
    if file_count > 350 and available_ram_mb < HARD_SAFETY_THRESHOLD_MB:
        return 350
    return None


def _should_collect_gc_for_low_ram(wave_size=None, avail_ram_gb=None):
    """True when low-RAM wave mode is active or available RAM is below 1500 MB."""
    if wave_size is not None:
        return True
    if avail_ram_gb is not None and avail_ram_gb > 0:
        return (avail_ram_gb * 1024.0) < 1500.0
    try:
        import psutil
        return (psutil.virtual_memory().available / (1024 ** 2)) < 1500.0
    except Exception:
        return False


def _release_python_scan_state(tracker, files, low_ram=False):
    """Drop the scanner's duplicate source references before the cross-file pass runs.

    The caller's `files` alias and the tracker's parsed trees stay alive through AST analysis
    so the cross-file reuse map can carry byte-exact source text. Once that map is built, no
    reporting stage needs the raw texts: clearing both containers leaves only the trees already
    offered to the engine and drops the scanner's separate references to them.
    """
    _PARTIAL["file_count"] = len(files)
    is_wave = getattr(tracker, "low_ram_wave_size", None) is not None if tracker is not None else False
    if tracker is not None:
        tracker.release_raw_sources()
    files.clear()
    _PARTIAL["files"] = None
    _PARTIAL["tracker"] = None
    if low_ram or is_wave:
        gc.collect()


def _scope_findings_to_diff(findings, intervals, repo_root):
    """Keep findings reported on added/modified lines of the working tree versus a ref.

    `intervals` is keyed by repo-relative paths; findings carry CWD-relative keys, so both
    sides are mapped through `_file_key`. A finding without a usable line number in a
    changed file is kept, mirroring `_scope_findings_to_lines`.
    """
    cwd = Path.cwd().resolve()
    changed = {}
    for rel_path, spans in intervals.items():
        try:
            changed[_file_key((repo_root / rel_path).resolve(), cwd)] = spans
        except OSError:
            continue
    kept = []
    for finding in findings:
        spans = changed.get(finding.get("file"))
        if spans is None:
            continue
        line = finding.get("line")
        if not isinstance(line, int) or any(start <= line <= end for start, end in spans):
            kept.append(finding)
    return kept


def _filter_by_confidence(findings, minimum):
    """Hide findings below `minimum` from the report; detection itself is untouched."""
    if not minimum:
        return findings
    floor = CONFIDENCE_ORDER[minimum.upper()]
    return [
        finding for finding in findings
        if CONFIDENCE_ORDER.get(str(finding.get("confidence") or "MEDIUM").upper(), 2) >= floor
    ]


# The floor a plain `cli.py scan` table starts at when nobody asked for one. It is a reading order for
# a person, not a detection decision, so it is applied to the table only and always announced.
TABLE_DEFAULT_CONFIDENCE = "high"


def _split_by_table_default(findings):
    """Return (rows a default table shows, rows it hides) at `TABLE_DEFAULT_CONFIDENCE`."""
    floor = CONFIDENCE_ORDER[TABLE_DEFAULT_CONFIDENCE.upper()]
    visible, hidden = [], []
    for finding in findings:
        label = str(finding.get("confidence") or "MEDIUM").upper()
        (visible if CONFIDENCE_ORDER.get(label, 2) >= floor else hidden).append(finding)
    return visible, hidden


def _is_nonprod_filename(name):
    return any(fnmatch.fnmatch(name, pattern) for pattern in NON_PRODUCTION_FILENAMES)


def _is_vendor_filename(name):
    return any(fnmatch.fnmatch(name, pattern) for pattern in VENDOR_FILENAMES)


def _discovery_prune_set(skip_non_production, skip_vendor):
    """The directory prune set for one walk: ignored trees, plus the opt-out scopes asked for."""
    if not (skip_non_production or skip_vendor):
        return None
    prune = set(IGNORED_DIRS)
    if skip_non_production:
        prune |= NON_PRODUCTION_DIRS | EXTRA_NON_PRODUCTION_DIRS
    if skip_vendor:
        prune |= VENDOR_DIRS
    return prune


def _skip_nonprod_filenames(paths, skip_non_production, skip_vendor):
    """Drop test/demo and generated-protobuf filenames from a walk, counting what was held back."""
    kept = []
    for path in paths:
        if skip_non_production and _is_nonprod_filename(path.name):
            _SCOPE_STATS["skipped_filenames"] += 1
        elif skip_vendor and _is_vendor_filename(path.name):
            _SCOPE_STATS["vendor_files"] += 1
        else:
            kept.append(path)
    return kept


def _filter_by_severity(findings, minimum):
    """Hide findings below `minimum` severity from the report; detection itself is untouched."""
    if not minimum:
        return findings
    floor = SEVERITY_ORDER[minimum.upper()]
    return [finding for finding in findings
            if SEVERITY_ORDER.get(str(finding.get("severity", "")).upper(), 0) >= floor]


def _is_sca_finding(finding):
    return finding.get("category") == SCA_CATEGORY or "reachability" in finding


def _is_unreachable_sca(finding):
    return _is_sca_finding(finding) and finding.get("reachability") == UNREACHABLE_SCA


def _is_reachable_sca(finding):
    return _is_sca_finding(finding) and finding.get("reachability") == "REACHABLE"


def _clean_default_keep(finding, hold_hygiene=True, hold_unreachable=True,
                        min_severity=CLEAN_DEFAULT_MIN_SEVERITY,
                        min_confidence=CLEAN_DEFAULT_MIN_CONFIDENCE,
                        lift_sca_reachability_floor=False):
    """True when a finding survives the clean-default report floor. Detection is never consulted.

    The four dimensions are parameterised so one composable opt-in flag lifts only its own block
    while the rest stay held. The exploitable-MEDIUM allowlist and reachable SCA must still clear the
    confidence floor: a structural (LOW/MEDIUM confidence) open redirect, cipher-mode row or reachable
    advisory is not a confirmed exploit, so it is held back exactly like any other unconfirmed row.
    """
    cwe = str(finding.get("cwe", ""))
    severity = str(finding.get("severity", "")).upper()
    confidence = str(finding.get("confidence") or "MEDIUM").upper()
    sev_floor = SEVERITY_ORDER[str(min_severity).upper()]
    conf_floor = CONFIDENCE_ORDER[str(min_confidence).upper()]
    conf_ok = CONFIDENCE_ORDER.get(confidence, 2) >= conf_floor
    if lift_sca_reachability_floor and _is_sca_finding(finding):
        return SEVERITY_ORDER.get(severity, 0) >= sev_floor
    if hold_unreachable and _is_unreachable_sca(finding):
        return False
    if SEVERITY_ORDER.get(severity, 0) < sev_floor:
        return False
    if conf_ok and sev_floor <= SEVERITY_ORDER["HIGH"] and (
            cwe in EXPLOITABLE_MEDIUM_CWES or _is_reachable_sca(finding)):
        return True
    exposure = str(finding.get("exposure") or "INTERNAL_NON_WEB").upper()
    if (cwe in ("CWE-770", "CWE-614")
            and exposure in ("EXPOSED_PUBLIC_ROUTE", "AUTH_PROTECTED_ROUTE")
            and conf_ok and sev_floor <= SEVERITY_ORDER["HIGH"]):
        return True
    if hold_hygiene and cwe == "CWE-117" and exposure == "INTERNAL_NON_WEB":
        return False
    if hold_hygiene and cwe in HYGIENE_AUDIT_CWES:
        return False
    if not conf_ok:
        return False
    return True


def _apply_clean_default(findings, args=None):
    """Split the emission set into (kept, held-back) under the clean-default report policy.

    Composable opt-in flags lift only their own dimension: --include-hygiene shows hygiene rows,
    --include-unreachable shows dormant SCA, --min-severity moves the severity floor. The HIGH
    confidence floor stays put unless a full-lift flag (--min-confidence/--all/...) switched mode.
    When `--scope sca` is explicitly requested (so full Python scanning is off), lift the
    unreachable/LOW-confidence SCA block so manifest advisories are not silently hidden.
    """
    hold_hygiene = not bool(getattr(args, "include_hygiene", False))
    sca_scope_only = getattr(args, "scope", "all") == "sca"
    hold_unreachable = not bool(getattr(args, "include_unreachable", False)) and not sca_scope_only
    min_severity = getattr(args, "min_severity", None) or CLEAN_DEFAULT_MIN_SEVERITY
    kept, held = [], []
    for finding in findings:
        (kept if _clean_default_keep(finding, hold_hygiene=hold_hygiene,
                                     hold_unreachable=hold_unreachable,
                                     min_severity=min_severity,
                                     min_confidence=CLEAN_DEFAULT_MIN_CONFIDENCE,
                                     lift_sca_reachability_floor=sca_scope_only) else held).append(finding)
    return kept, held


def _output_policy_mode(args):
    """clean-default, custom (a full-lift flag), or full-audit (--all).

    Only the full-lift flags -- --include-tests, --audit-all, --min-confidence -- bypass the
    clean-default floor entirely, which is what keeps scan_child / aa_parity / big8 /
    confidence_label / sca_reachability byte-identical. The composable flags -- --include-hygiene,
    --include-unreachable, --include-vendor, --min-severity -- keep clean-default ACTIVE and lift
    only their own dimension, so they remain in clean-default mode.
    """
    if getattr(args, "all", False):
        return "full-audit"
    if any((getattr(args, "include_tests", False),
            getattr(args, "audit_all", False),
            getattr(args, "min_confidence", None) is not None)):
        return "custom"
    return "clean-default"


def _policy_banner(args):
    """The one-line `[INF] policy -> ...` announcement printed at scan start (ASCII only).

    Names exactly which floors and blocks are holding rows back and which are showing them, so a
    composable flag or a `.tcs.yaml` policy never silently widens or narrows the report. When the
    active options came from `.tcs.yaml`, the source is named so the reader knows why.
    """
    mode = _output_policy_mode(args)
    source = getattr(args, "_yaml_policy_keys", ()) or ()
    suffix = (" (source=.tcs.yaml: %s)" % ", ".join(source)) if source else ""
    if mode == "full-audit":
        detail = ("full-audit (--all): every finding -- hygiene, dormant SCA, all severities "
                  "and confidences shown")
    elif mode == "custom":
        parts = []
        if getattr(args, "min_confidence", None):
            parts.append("min-confidence=%s" % args.min_confidence)
        if getattr(args, "min_severity", None):
            parts.append("min-severity=%s" % args.min_severity)
        for flag, label in (("include_tests", "include-tests"), ("audit_all", "audit-all")):
            if getattr(args, flag, False):
                parts.append(label)
        detail = ("custom (%s): clean-default floors lifted, only the named floors apply"
                  % ", ".join(parts))
    else:
        hold_hygiene = not bool(getattr(args, "include_hygiene", False))
        hold_unreachable = not bool(getattr(args, "include_unreachable", False))
        sev = (getattr(args, "min_severity", None) or CLEAN_DEFAULT_MIN_SEVERITY).lower()
        blocks, shown = [], []
        (blocks if hold_hygiene else shown).append("hygiene")
        (blocks if hold_unreachable else shown).append("dormant-SCA")
        detail = ("clean-default: floors min-severity=%s/min-confidence=high; holding back %s"
                  % (sev, "+".join(blocks) if blocks else "no extra blocks"))
        if shown:
            detail += "; showing %s" % "+".join(shown)
        detail += ("; keeping HIGH-confidence CRITICAL/HIGH + exploitable MEDIUM"
                   " (pass --all for the full audit)")
        if getattr(args, "include_vendor", False):
            detail += "; include-vendor"
    return "policy -> %s%s" % (detail, suffix)


def _held_back_by_cwe(held) -> dict:
    """Return a deterministic CWE -> count breakdown for held-back clean-default findings."""
    counts = {}
    for finding in held or ():
        cwe = str(finding.get("cwe") or "UNKNOWN")
        counts[cwe] = counts.get(cwe, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def clean_default_note(held) -> str:
    """One line naming what the clean-default report policy held back, so a short report is honest."""
    if not held:
        return ""
    noun = "finding" if len(held) == 1 else "findings"
    by_cwe = _held_back_by_cwe(held)
    breakdown = ", ".join(f"{cwe}: {cnt}" for cwe, cnt in list(by_cwe.items())[:8])
    suffix = f" [{breakdown}]" if breakdown else ""
    return (f"Note: {len(held)} hygiene/low-severity/low-confidence/dormant-SCA {noun} "
            f"held back by clean-default policy{suffix}.")


def vendor_scope_note() -> str:
    """Name the vendored/generated trees a directory walk held back, and the way back in."""
    dirs = _SCOPE_STATS["vendor_dirs"]
    files = _SCOPE_STATS["vendor_files"]
    if not dirs and not files:
        return ""
    return (f"Note: Held back {files} python file(s) in {dirs} vendored/generated "
            f"director{'y' if dirs == 1 else 'ies'} (vendor/, _vendor/, third_party/, *_pb2.py); "
            f"pass --include-vendor to scan them.")


def non_production_scope_note() -> str:
    """Name the scope a directory walk narrowed by default.

    Held-back files are invisible to the report, which is the one way a scope choice can be mistaken
    for a clean tree -- and a hardcoded secret in `tests/fixture.py` or `examples/app.py` is exactly
    the finding that lives there. So the count is always stated when the walk pruned anything, and the
    way back is named. A path given on the command line is always walked in full, which is why this
    note never appears for `scan tests/`.
    """
    dirs = _SCOPE_STATS["skipped_dirs"]
    names = _SCOPE_STATS["skipped_filenames"]
    if not dirs and not names:
        return ""
    files = _SCOPE_STATS["skipped_files"] + names
    return (f"Note: Held back {files} python file(s) in {dirs} non-production "
            f"director{'y' if dirs == 1 else 'ies'} (tests/, testutils/, fixtures/, "
            f"example_dags/, examples/, example/, samples/, debug/, docs/, docs_src/, api-docs/, swagger/, openapi/, "
            f"demos/, demo/, benchmarks/, benchmark/, migrations/, scripts/, cookbook/, tutorials/, hacking/, "
            f"dev/, devscripts/, contributing-docs/, .github/, conformance/) and "
            f"test_*/demo_*/conftest filenames; pass --include-tests to scan them.")


def table_default_note(hidden) -> str:
    """One line naming what the default table floor hid, so a short table is never read as a clean scan.

    A CRITICAL-severity row can sit under the floor when its flow was matched structurally rather than
    traced, so the count of hidden criticals is called out separately: that is the case where a reader
    would otherwise conclude the scan had nothing dangerous in it.
    """
    if not hidden:
        return ""
    counts = {}
    for finding in hidden:
        label = str(finding.get("confidence") or "MEDIUM").upper()
        counts[label] = counts.get(label, 0) + 1
    parts = [f"{counts[label]} {label}" for label in ("HIGH", "MEDIUM", "LOW") if counts.get(label)]
    critical = sum(1 for finding in hidden if finding.get("severity") == "CRITICAL")
    tail = ", all CRITICAL severity" if critical == len(hidden) else ""
    if 0 < critical < len(hidden):
        tail = f", {critical} of them CRITICAL severity"
    noun = "finding" if len(hidden) == 1 else "findings"
    return (f"Note: {' and '.join(parts)} {noun} hidden by the default table filter{tail} "
            "(pass --min-confidence all to view all findings).")


def _apply_config_filters(findings, config, path_excludes, scan_root=None, aux_scopes=None):
    """Apply root `.tcs.yaml` to findings: path exclusions and per-rule path overrides.

    `path_excludes` is False when the user named a single file on the command line --
    then only the rule-level overrides apply, because an explicitly named file is
    always analysed (same contract as `--exclude`).

    `scan_root` is the path the user named, as seen from the working directory: collected
    keys carry it as a prefix, and `TcsConfig` needs it to honour an anchored pattern such
    as `docs/**` when the scan is aimed at a subdirectory instead of the repository root.

    `aux_scopes` is the container/CI-IaC discovery map. Per-rule overrides are a *Python* noise
    policy -- the shipped CWE-78 globs name CI scripts and example trees, where shell-by-design
    is not injection -- and `**/.github/**` over a workflow YAML would delete the GHA injection
    rule at its only source. Those documents answer to their own structural falsifiers instead.
    A global `exclude_paths` entry still never-reads them, and templates are unaffected.
    """
    if config is None:
        return findings
    security_docs = aux_scopes or {}
    kept = []
    for finding in findings:
        path_key = str(finding.get("file", ""))
        if path_excludes and config.excludes_path(path_key, scan_root):
            continue
        if path_key not in security_docs and config.rule_excluded(
                str(finding.get("cwe", "")), path_key, scan_root):
            continue
        kept.append(finding)
    return kept


def _statement_span(source_code, line_number):
    """Return the (start, end) line span of the smallest statement covering line_number.

    Falls back to (line_number, line_number) when the source is unparseable or no
    statement covers the requested line.
    """
    try:
        tree = ast.parse(source_code.lstrip(chr(0xFEFF)))
    except (SyntaxError, ValueError, RecursionError):
        return line_number, line_number

    candidates = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.stmt)
        and getattr(node, "lineno", 0)
        and node.lineno <= line_number <= (node.end_lineno or node.lineno)
    ]
    if not candidates:
        return line_number, line_number

    stmt = min(candidates, key=lambda n: (n.end_lineno or n.lineno) - n.lineno)
    return stmt.lineno, (stmt.end_lineno or stmt.lineno)


def _generate_autofix(finding, source_code, file_path, engine=None):
    """
    Generate an autofix object for a finding by running the RemediationEngine.
    
    Returns a dict with autofix schema or None if no deterministic fix is available.
    
    Autofix schema:
    {
        "type": "ast_patch",
        "description": str,
        "replacement_text": str,
        "range": {
            "start_line": int,
            "start_col": int,
            "end_line": int,
            "end_col": int
        },
        "diff": str (optional),
        "verification_passed": bool
    }
    """
    if engine is None:
        engine = RemediationEngine()
    
    # Map CLI finding to remediation engine format
    src_lines = source_code.splitlines()
    line_idx = int(finding.get("line", 0) or 0)
    snippet = src_lines[line_idx - 1].strip() if 1 <= line_idx <= len(src_lines) else ""
    remediation_finding = {
        "id": f"TimeCodeSecurity-{finding['cwe'].replace('-', '')}-{finding['line']}",
        "cwe": finding["cwe"],
        "line_number": finding["line"],
        "file": finding["file"],
        "code_snippet": snippet,
    }
    
    try:
        record = engine.remediate(remediation_finding, source_code, file_path)
    except Exception:
        # If remediation fails entirely, return None
        return None
    
    # Only attach autofix for successful patches
    if record.patch_status.value != "SUCCESS":
        return None
    
    # The autofix replaces the whole original statement, so derive the range from
    # the statement span in the UNPATCHED source. The snippet's own line count is
    # not used: a multi-line replacement still overwrites a single-line statement.
    stmt_start, stmt_end = _statement_span(source_code, record.line_number)
    start_line = stmt_start
    end_line = stmt_end

    source_lines = source_code.split("\n")
    if 0 < end_line <= len(source_lines):
        end_col = len(source_lines[end_line - 1].rstrip("\r"))
    else:
        end_col = 0

    validated_replacement = validate_autofix_splice(
        source_code=source_code,
        start_line=start_line,
        end_line=end_line,
        replacement_text=record.patched_code_snippet,
    )
    if validated_replacement is None:
        return None

    additional_edits = []
    if record.patched_source:
        try:
            clean_src = source_code.lstrip(chr(0xFEFF))
            orig_tree = ast.parse(clean_src)
            patched_tree = ast.parse(record.patched_source)
            orig_imports = {ast.unparse(n) for n in orig_tree.body if isinstance(n, (ast.Import, ast.ImportFrom))}
            insert_line = 1
            if orig_tree.body and isinstance(orig_tree.body[0], ast.Expr) and isinstance(orig_tree.body[0].value, ast.Constant) and isinstance(orig_tree.body[0].value.value, str):
                insert_line = (orig_tree.body[0].end_lineno or orig_tree.body[0].lineno) + 1
            for stmt in orig_tree.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                    insert_line = max(insert_line, (stmt.end_lineno or stmt.lineno) + 1)
            for stmt in patched_tree.body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    imp_code = ast.unparse(stmt)
                    if imp_code not in orig_imports:
                        orig_imports.add(imp_code)
                        additional_edits.append({"range": {"start_line": insert_line, "start_col": 0, "end_line": insert_line, "end_col": 0}, "replacement_text": imp_code + "\n"})
        except Exception:
            pass

    autofix = {
        "type": "ast_patch",
        "description": f"Apply {record.remediation_rule.value} transformation for {record.cwe}",
        "replacement_text": validated_replacement,
        "range": {
            "start_line": start_line,
            "start_col": 0,
            "end_line": end_line,
            "end_col": end_col
        },
        "additional_edits": additional_edits,
        "diff": record.unified_diff,
        "verification_passed": record.verification_passed
    }
    
    return autofix


def _attach_autofixes(findings, source_cache, autofix_engine=None):
    """
    Attach autofix objects to findings where deterministic fixes are available.
    
    Args:
        findings: List of finding dicts
        source_cache: Dict mapping file paths to source code strings
        autofix_engine: Optional RemediationEngine instance
    
    Returns:
        List of findings with autofix objects attached where applicable
    """
    if autofix_engine is None:
        autofix_engine = RemediationEngine()
    
    enhanced_findings = []
    for finding in findings:
        file_path = finding["file"]
        source_code = source_cache.get(file_path) or source_cache.get(file_path.replace("\\", "/")) or source_cache.get(os.path.abspath(file_path).replace("\\", "/"))
        
        if source_code:
            autofix = _generate_autofix(finding, source_code, file_path, autofix_engine)
            if autofix:
                finding_copy = finding.copy()
                finding_copy["autofix"] = autofix
                enhanced_findings.append(finding_copy)
            else:
                enhanced_findings.append(finding)
        else:
            enhanced_findings.append(finding)
    
    return enhanced_findings


def _ascii_table(findings):
    headers = ("#", "File", "Line", "CWE", "Severity", "Category")
    max_widths = (3, 15, 4, 8, 8, 22)
    rows = [
        (str(index), item["file"], str(item["line"]), item["cwe"], item["severity"], item["category"].replace("_", " "))
        for index, item in enumerate(findings, 1)
    ]
    widths = [
        min(max_widths[index], max([len(headers[index])] + [len(row[index]) for row in rows]))
        for index in range(len(headers))
    ]

    def fit(value, width, keep_end=False):
        if len(value) <= width:
            return value.ljust(width)
        if keep_end:
            return "..." + value[-(width - 3):]
        return value[:width - 3] + "..."

    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"
    lines = [border, "| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |", border]
    for row in rows:
        cells = [fit(row[index], widths[index], keep_end=index == 1) for index in range(len(headers))]
        lines.append("| " + " | ".join(cells) + " |")
    lines.append(border)
    return "\n".join(lines)


def _sarif_tags(cwe, related):
    """Tag list for one rule/result: its own CWE plus any secondary CWEs it stands for.

    A deduplicated, order-preserving list, so the same set of secondary ids always renders the
    same bytes and a CWE that already appears as the primary id is never repeated.
    """
    tags = ["security", str(cwe).lower()]
    for related_cwe in related or ():
        tag = str(related_cwe).lower()
        if tag not in tags:
            tags.append(tag)
    return tags


def _sarif_rule(cwe, category, severity, related=()):
    """Build one driver rule carrying the same required members the SARIF adapter emits."""
    digits = re.search(r"\d+", str(cwe))
    rule_meta = get_rule(cwe)
    short = str(category).replace("_", " ")
    return {
        "id": cwe,
        "name": str(cwe).replace("-", "_"),
        "shortDescription": {"text": short},
        "fullDescription": {"text": rule_meta.name if rule_meta else short},
        "helpUri": (
            f"https://cwe.mitre.org/data/definitions/{digits.group()}.html"
            if digits else "https://cwe.mitre.org/data/definitions/index.html"
        ),
        "defaultConfiguration": {
            "level": "error" if severity in ("CRITICAL", "HIGH") else "warning"
        },
        "properties": {"tags": _sarif_tags(cwe, related)},
    }


def _sarif_uri(path, cwd):
    """Normalize a filesystem path into a valid SARIF artifactLocation URI."""
    resolved = Path(str(path).replace("\\", "/")).resolve()
    try:
        return resolved.relative_to(cwd).as_posix()
    except ValueError:
        return resolved.as_uri()


def _sarif_code_flows(flow_trace, cwd):
    """Wrap a trace in SARIF codeFlows/threadFlows via sarif_adapter._build_code_flows."""
    return _build_code_flows(
        {"flow_trace": flow_trace, "category": "cross_file"},
        "CWE-0",
        "",
        1,
        uri_normalizer=lambda p: _sarif_uri(p, cwd),
    )


def _sarif_document(findings, cwd, execution_successful=True):
    """Build the SARIF 2.1.0 run for `findings`.

    `execution_successful` mirrors reality: the crash and timeout-flush callers pass False, because
    their JSON siblings already report `status: incomplete` / `status: partial`, and both already
    exit non-zero -- claiming a successful run in the artefact would contradict them.
    """
    rules = []
    rule_indexes = {}
    # Rules are keyed by CWE alone, so the secondary ids of *every* finding carrying that CWE
    # are unioned up front. Reading only the first-seen finding would drop a later finding's
    # related CWEs and leave the rule under-indexed.
    related_by_cwe = {}
    for finding in findings:
        for related_cwe in finding.get("related_cwes") or ():
            collected = related_by_cwe.setdefault(finding["cwe"], [])
            if related_cwe not in collected:
                collected.append(related_cwe)
    for finding in findings:
        cwe = finding["cwe"]
        if cwe in rule_indexes:
            continue
        rule_indexes[cwe] = len(rules)
        rules.append(_sarif_rule(cwe, finding["category"], finding["severity"],
                                 related_by_cwe.get(cwe)))

    level_by_severity = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "UNKNOWN": "note"}
    results = []
    for finding in findings:
        file_uri = _sarif_uri(finding["file"], cwd)
        line_num = max(1, finding["line"])
        result = {
            "ruleId": finding["cwe"],
            "ruleIndex": rule_indexes[finding["cwe"]],
            "level": level_by_severity.get(finding["severity"], "warning"),
            "message": {"text": finding["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": file_uri},
                    "region": {"startLine": line_num, "startColumn": 1},
                }
            }],
        }
        # Mirrors the rule tag list so a reader that only walks results still sees the
        # secondary CWE. Emitted only when a finding actually carries one, which keeps the
        # bytes of every existing finding identical.
        properties = {}
        related = finding.get("related_cwes")
        if related:
            properties["tags"] = _sarif_tags(finding["cwe"], related)
        # CWE-611 triage hint: which syntactic shape the parser argument had. It exists only
        # here, never in the message, so SARIF text consumers keep reading the same sentence.
        xml_input = finding.get("xml_input")
        if xml_input:
            properties["xml_input"] = xml_input
        exposure = finding.get("exposure")
        if exposure:
            properties["exposure"] = exposure
        if properties:
            result["properties"] = properties
        code_flows = _build_code_flows(
            finding,
            finding["cwe"],
            file_uri,
            line_num,
            uri_normalizer=lambda p: _sarif_uri(p, cwd),
        )
        if code_flows:
            result["codeFlows"] = code_flows
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "TimeCodeSecurity", "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": bool(execution_successful)}],
        }],
    }


def _scope_breakdown(findings, aux_scopes=None):
    counts = {scope: 0 for scope in SCOPE_ORDER}
    for finding in findings:
        counts[_scope_of(finding["file"], aux_scopes)] += 1
    return counts


def _print_summary(file_count, duration_ms, findings, file_counts=None,
                   discovered_files=None, fast_path_skipped_files=0,
                   unparseable_files=0, parse_governor=None, aux_scopes=None):
    counts = {severity: 0 for severity in SEVERITIES}
    scope_counts = _scope_breakdown(findings, aux_scopes)
    for finding in findings:
        severity = finding["severity"]
        counts[severity if severity in counts else "UNKNOWN"] += 1
    if discovered_files is not None:
        print(f"\nTotal discovered files: {discovered_files}")
    print(f"Total scanned files: {file_count}")
    if file_counts:
        print("Files scanned by scope: " + ", ".join(
            f"{SCOPE_LABELS[scope]}: {file_counts[scope]}" for scope in SCOPE_ORDER
        ))
        skipped = discovered_files - file_count if discovered_files is not None else 0
        if skipped:
            print(f"Files not scanned: {skipped} "
                  f"({fast_path_skipped_files} fast-path skipped, "
                  f"{unparseable_files} unparseable)")
    if parse_governor:
        parse_mode = parse_governor.get("parse_mode")
        workers = parse_governor.get("workers_final", parse_governor.get("workers_used"))
        if not parse_mode or workers is None:
            if parse_governor.get("execution_mode") == "cached":
                print("Parser: cached (0 python files re-parsed)")
            else:
                print("Parser: skipped (0 python files)")
        else:
            print(f"Parser: {parse_mode} mode, "
                  f"{workers} worker(s), "
                  f"{parse_governor.get('governor_events', 0)} governor reduction(s)")
        if parse_governor.get("execution_mode") == "serial_fallback":
            # A degraded run must announce itself on stdout: the reason, and the fact that
            # coverage did not shrink. Silent serial re-parsing would look like a normal scan.
            print(f"[!] EXECUTION MODE: serial_fallback - the parallel parse pool failed "
                  f"({parse_governor.get('parallel_fallback_reason')}). All "
                  f"{file_count} scanned file(s) were re-parsed serially; coverage unchanged, "
                  f"scan slower.")
    if file_counts and file_counts.get("sca", 0) > 0:
        from scanners.cve_index import get_db_status
        _db = get_db_status()
        if _db["mode"] == "hybrid":
            _stale = ""
            try:
                import datetime as _dt
                _age = (_dt.datetime.now(_dt.timezone.utc).date() - _dt.date.fromisoformat(str(_db["updated_at"]))).days
                if _age > 30:
                    _stale = f" [stale: {_age}d old, run 'timecs update-db']"
            except Exception:
                pass
            print(f"SCA DB: built-in + local OSV cache (updated {_db['updated_at']}, {_db['cache_packages']} packages){_stale}")
        else:
            print("SCA DB: built-in offline snapshot (run 'timecs update-db' for latest CVEs)")
    print(f"Scan duration: {duration_ms:.2f} ms")
    print("Findings by severity: " + ", ".join(f"{severity.title()}: {counts[severity]}" for severity in SEVERITIES))
    print("Findings by scope: " + ", ".join(
        f"{SCOPE_LABELS[scope]}: {scope_counts[scope]}" for scope in SCOPE_ORDER
    ))


def _cross_trace_report(findings, cwd):
    """Render the multi-hop attack path for every cross-file finding, or '' if none."""
    traced = [
        (index, finding)
        for index, finding in enumerate(findings, 1)
        if finding.get("category") == "cross_file" and finding.get("flow_trace")
    ]
    if not traced:
        return ""

    rule = "-" * 80
    lines = ["", rule, "        TIMECODESECURITY - CROSS-FILE EXPLOIT CHAINS", rule]
    for index, finding in traced:
        rule_meta = get_rule(finding["cwe"])
        label = (rule_meta.category if rule_meta else finding.get("category", "")).replace("_", " ").upper()
        lines.append(f"[TRACE] Finding #{index}: {finding['cwe']} ({label})")
        for step, hop in enumerate(finding["flow_trace"], 1):
            location = _file_key(Path(hop["file"]), cwd)
            lines.append(f"  {step}. {hop['role'].ljust(7)}: {location}:{hop['line']} ({hop['label']})")
        lines.append(rule)
    return "\n".join(lines)



class CrossFinding(dict):
    """Hybrid finding: acts as dict and object simultaneously."""
    def __init__(self, cwe, file_path, lineno, message, severity="HIGH", flow_trace=None,
                 confidence="HIGH"):
        super().__init__(
            cwe=cwe,
            rule_id=cwe,
            severity="HIGH",
            confidence=confidence,
            file_path=file_path,
            file=file_path,
            path=file_path,
            lineno=lineno,
            line=lineno,
            message=message,
            desc=message,
            description=message,
            category="cross_file",
            flow_trace=flow_trace or [],
        )
        self.category = "cross_file"
        self.confidence = confidence
        self.flow_trace = flow_trace or []
        self.cwe = cwe
        self.rule_id = cwe
        self.severity = "HIGH"
        self.file_path = file_path
        self.file = file_path
        self.path = file_path
        self.lineno = lineno
        self.line = lineno
        self.message = message
        self.desc = message
        self.description = message

def _cross_scan_reuse_trees(tracker, files=None):
    """The scanner's already-parsed ASTs, offered to the cross-file indexer for a second use.

    Reuse preconditions, each one checked before this dict is handed over:
    - parser mode is not `treesitter`: the engine reparses with the built-in `ast` module and
      a treesitter-produced tree is not what `GlobalSymbolIndex._index_file` walks;
    - files the scanner skipped (unparseable), recovered (block-pass substituted) or rescued
      are excluded - the engine's own disk parse would build a *different* tree for them,
      and the baseline behaviour for those files is the fresh parse, not the scanner's one;
    - the indexer still re-reads every path and reuses its tree only when the on-disk source
      equals the scanner's snapshot byte-for-byte, so a file changed mid-scan falls back.

    `files` carries the original collected text. Passing it preserves a final newline, which
    `_module_source_text()` reconstructs as joined lines; the indexer compares exact bytes.

    Returns None when nothing qualifies; the engine then behaves exactly as before.
    """
    if tracker is None or not getattr(tracker, "modules", None):
        return None
    if getattr(tracker, "execution_mode", None) == "treesitter":
        return None
    cwd = Path.cwd()
    excluded = (set(tracker.skipped_files) | set(tracker.recovered_files)
                | set(tracker.rescued_files))
    reuse = {}
    for mod, tree in tracker.modules.items():
        key = tracker.file_paths.get(mod)
        if key is None or key in excluded or tree is None:
            continue
        try:
            source = (files or {}).get(key)
            if source is None:
                source = tracker._module_source_text(mod)
            if source is None:
                continue
            reuse[str((cwd / key).resolve())] = (source, tree)
        except (KeyError, OSError):
            continue
    return reuse or None


def _cross_scan_ast_trees(tracker):
    """Return pre-parsed {abs_path: tree} for GlobalSymbolIndex without retaining raw source text.

    Complete verified rescued ASTs (future-syntax compat normalization and ``clean_parse``
    tree-sitter rescues) are included so cross-file taint covers them. Lossy block-sweep
    ``recovered_files`` (``pass``-substituted) and unparseable ``skipped_files`` remain
    excluded so partial trees cannot fabricate false clean or tainted cross-file summaries.
    """
    if tracker is None or not getattr(tracker, "modules", None):
        return None
    if getattr(tracker, "execution_mode", None) == "treesitter":
        return None
    cwd = Path.cwd()
    excluded = set(tracker.skipped_files) | set(tracker.recovered_files)
    trees = {}
    for mod, tree in tracker.modules.items():
        key = tracker.file_paths.get(mod)
        if key is None or key in excluded or tree is None:
            continue
        try:
            trees[str((cwd / key).resolve())] = tree
        except (KeyError, OSError):
            continue
    return trees or None


def _run_cross_scan(target_path, reuse_trees=None, ast_trees=None,
                    function_cache=None, engine_version=""):
    """Executes CrossFileTaintEngine. Returns (findings, engine).

    An engine failure is fatal rather than empty: swallowing the exception made a broken
    cross-file analysis indistinguishable from a clean scan, silently dropping both the
    cross-file findings and the sanitizer suppression that depends on the engine.
    """
    try:
        engine = CrossFileTaintEngine(
            target_path,
            reuse_trees=reuse_trees,
            ast_trees=ast_trees,
            function_cache=function_cache,
            engine_version=engine_version,
        )
        raw_findings = engine.run()
    except Exception as exc:
        print(f"[FATAL] CrossFileTaintEngine crashed: {exc}", file=sys.stderr)
        traceback.print_exc()
        raise SystemExit(1)

    results = []
    cwd = Path.cwd()
    _target_p = Path(target_path) if target_path else cwd
    _base_dir = _target_p if _target_p.is_dir() else _target_p.parent

    def _cf_key(raw_path):
        if not raw_path:
            return raw_path
        p = Path(raw_path)
        if not p.is_absolute():
            cand = _base_dir / p
            if cand.exists() or not p.exists():
                p = cand
        return _file_key(p, cwd)

    for cf in raw_findings:
        caller_file = _cf_key(cf.caller_file)
        callee_file = _cf_key(cf.callee_file)
        msg = f"Cross-file leak: {cf.caller_func} flows into {cf.callee_func} ({cf.callee_sink_name}) at {callee_file}:{cf.callee_sink_lineno}"
        results.append(CrossFinding(
            cwe=cf.cwe,
            file_path=caller_file,
            lineno=cf.caller_lineno,
            message=msg,
            severity="HIGH",
            flow_trace=[
                {"role": hop.role, "file": _cf_key(hop.file_path),
                 "line": hop.lineno, "label": hop.label}
                for hop in getattr(cf, "flow_trace", None) or []
            ],
        ))
    return results, engine


def _suppress_cross_file_sanitized(findings, engine):
    """Drop single-file findings whose tainted arguments a cross-file sanitizer neutralized.

    The AST scanner has no visibility into callee contracts, so `cmd = format_command(x)`
    followed by `os.system(cmd)` is reported as injectable even when the helper escapes its
    argument. Cross-file findings are left untouched: that engine already honours contracts.

    A failure here is fatal, not ignored: returning the findings unchanged would silently
    re-introduce every sanitizer false positive and still report a successful scan.
    """
    if not findings:
        return findings
    candidate_files = {
        _normalize_compare_path(finding["file"])
        for finding in findings
        if finding.get("category") != "cross_file" and finding.get("file")
    }
    if not candidate_files:
        return findings
    try:
        sanitized_sites = {
            (_normalize_compare_path(file_path), lineno)
            for file_path, lineno in engine.sanitized_sink_locations(candidate_files=candidate_files)
        }
    except Exception as exc:
        print(f"[FATAL] CrossFileTaintEngine sanitizer analysis crashed: {exc}", file=sys.stderr)
        traceback.print_exc()
        raise SystemExit(1)
    if not sanitized_sites:
        kept = list(findings)
    else:
        kept = []
        for finding in findings:
            if finding.get("category") == "cross_file":
                kept.append(finding)
                continue
            identity = (_normalize_compare_path(finding["file"]), finding["line"])
            if identity in sanitized_sites:
                continue
            kept.append(finding)
    # Item E: suppress single-file CWE-78 `subprocess.run(cmd.split())` findings only when
    # the enclosing function is internal (not a route/MCP/CLI entry point), has >=1 caller
    # in the scanned repo, and EVERY call site passes compile-time constant string literals.
    const_cwe78_fn = getattr(engine, "constant_only_cwe78_sink_locations", None)
    if callable(const_cwe78_fn):
        cwe78_candidates = [
            f for f in kept
            if f.get("category") != "cross_file"
            and f.get("cwe") == "CWE-78"
            and f.get("file")
            and f.get("line")
        ]
        if cwe78_candidates:
            try:
                const_sites = {
                    (_normalize_compare_path(file_path), lineno)
                    for file_path, lineno in const_cwe78_fn(cwe78_candidates)
                }
            except Exception as exc:
                print(f"[FATAL] CrossFileTaintEngine constant-caller CWE-78 check crashed: {exc}", file=sys.stderr)
                traceback.print_exc()
                raise SystemExit(1)
            if const_sites:
                kept = [
                    f for f in kept
                    if f.get("category") == "cross_file"
                    or f.get("cwe") != "CWE-78"
                    or (_normalize_compare_path(f["file"]), f["line"]) not in const_sites
                ]
    return kept

def _js_ts_findings(path):
    """Map the isolated tree-sitter JS/TS findings onto this module's finding shape."""
    mapped = []
    for finding in run_js_ts_scan_isolated(path, base_dir=Path.cwd().resolve()):
        mapped.append({
            "file": str(finding.get("file", "")).replace("\\", "/"),
            "line": finding.get("line_number") or 1,
            "cwe": finding.get("cwe") or "UNKNOWN_CWE",
            "severity": str(finding.get("severity") or "HIGH").upper(),
            "confidence": "MEDIUM",
            "category": finding.get("category") or "Security",
            "message": finding.get("message") or "",
        })
    return sorted(mapped, key=lambda item: (item["file"], item["line"], item["cwe"]))


def _collect_sarif_targets(args) -> list[str]:
    """Return deduplicated output paths that should receive SARIF 2.1.0 JSON."""
    targets: list[str] = []
    for raw in (
        getattr(args, "sarif", None),
        getattr(args, "output_path", None) if getattr(args, "format", None) == "sarif" else None,
    ):
        if raw and raw not in targets:
            targets.append(raw)
    return targets


def _scan_failure(args, exc):
    """A crashed scan still owes CI parsable artefacts, then reports exit 2.

    Without this the process dies on a traceback: stdout JSON stays empty (0-byte file
    after redirection) and the SARIF target never exists, which GitHub's uploader
    reports as an unrelated failure.
    """
    message = f"{type(exc).__name__}: {exc}"
    print(f"[FATAL] TimeCodeSecurity scan aborted: {message}", file=sys.stderr)
    fmt = getattr(args, "format", "")
    out_path = getattr(args, "output_path", None)
    if fmt == "json":
        payload_text = json.dumps({
            "scope": getattr(args, "scope", "all"),
            "status": "incomplete",
            "error": message,
            "total_discovered_files": 0,
            "scanned_files": 0,
            "fast_path_skipped_files": 0,
            "unparseable_files": 0,
            "findings": [],
        }, indent=2) + "\n"
        if out_path:
            try:
                atomic_write_text(Path(out_path), payload_text)
            except OSError as write_exc:
                print(f"Error writing JSON file: {write_exc}", file=sys.stderr)
        else:
            sys.stdout.write(payload_text)
    sarif_targets = _collect_sarif_targets(args)
    if sarif_targets or fmt == "sarif":
        try:
            document = bound_sarif_document(
                _sarif_document([], Path.cwd().resolve(), execution_successful=False))
            sarif_text = json.dumps(document, indent=2) + "\n"
            for target in sarif_targets:
                atomic_write_text(Path(target), sarif_text)
            if fmt == "sarif" and not sarif_targets:
                sys.stdout.write(sarif_text)
        except OSError as write_exc:
            print(f"Error writing fallback SARIF file: {write_exc}", file=sys.stderr)
    return 2


# A runner that kills the process at a step timeout leaves no SARIF at all, and the referee can only
# report that as "0 findings" - indistinguishable from a clean scan. The handlers below turn that
# truncation into a real (partial) report: whatever the scan already holds gets written to the
# requested --sarif / --format json targets. Two limits are stated plainly: findings the engine has
# not produced yet cannot be flushed, and GitHub's own step timeout does not reliably signal child
# processes, so a caller must bound the run with `timeout --signal=TERM` to actually reach this path.
_PARTIAL = {
    "args": None,
    "findings": [],
    "tracker": None,
    "files": None,
    "file_count": None,
    "written": False,
    "current_file": None,
    "t0": None,
}


def _partial_findings():
    """Findings as far as the scan has got: stage list first, live tracker index second."""
    findings = list(_PARTIAL["findings"])
    if findings:
        return findings
    tracker = _PARTIAL["tracker"]
    if tracker is None:
        return []
    try:
        return _findings_for(tracker, list(tracker.edges))
    except Exception as exc:
        # A half-built index must not hide the artefact: report an empty partial run instead.
        print(f"[warning] Partial index unreadable: {type(exc).__name__}: {exc}",
              file=sys.stderr, flush=True)
        return []


def _print_termination_telemetry():
    """Say where the scan stopped, on stderr, before the partial payload is emitted.

    A partial SARIF/JSON file only carries the findings that existed at the moment of the
    kill; it cannot say how far the engine had got. Without this line a timeout at file 3 of
    9,000 and a timeout inside the final cascade look identical to whoever reads the artefact.
    Everything here is observational: it writes to stderr and never touches the JSON shape or
    the SARIF document.
    """
    tracker = _PARTIAL["tracker"]
    point = None
    if tracker is not None:
        try:
            point = tracker.termination_checkpoint()
        except Exception as exc:
            print(f"[telemetry] Checkpoint unavailable: {type(exc).__name__}: {exc}",
                  file=sys.stderr, flush=True)
    if point is None:
        print("[telemetry] Active phase: pre-analysis (discovery/parse), analyze() not started",
              file=sys.stderr, flush=True)
    else:
        print(f"[telemetry] Active phase: {point['phase']}", file=sys.stderr, flush=True)
        profile = point.get("collector_profile_s") or {}
        if profile:
            ordered = sorted(profile.items(), key=lambda kv: (-kv[1], kv[0]))
            print("[telemetry] Collector timings so far (s): "
                  + " ".join(f"{name}={secs:.2f}" for name, secs in ordered),
                  file=sys.stderr, flush=True)
    t0 = _PARTIAL.get("t0")
    if t0 is not None:
        line = f"[telemetry] Elapsed since scan start: {time.perf_counter() - t0:.2f}s"
        if point is not None and point.get("analyze_elapsed_s") is not None:
            line += f" (analyze(): {point['analyze_elapsed_s']:.2f}s)"
        print(line, file=sys.stderr, flush=True)


def _flush_partial(reason):
    """Serialize the current scan state into the requested artefacts, once."""
    args = _PARTIAL["args"]
    if args is None or _PARTIAL["written"]:
        return []
    _PARTIAL["written"] = True
    # Telemetry first: stdout carries the JSON payload, so the checkpoint has to be on stderr
    # and flushed before it, or a consumer piping stdout never sees it in order.
    _print_termination_telemetry()
    findings = _partial_findings()
    files = _PARTIAL["files"]
    if files is not None:
        file_count = len(files)
    else:
        file_count = _PARTIAL.get("file_count") or 0
    fmt = getattr(args, "format", "")
    out_path = getattr(args, "output_path", None)
    if fmt == "json":
        payload_text = json.dumps({
            "scope": getattr(args, "scope", "all"),
            "status": "partial",
            "terminated_by": reason,
            "total_discovered_files": file_count,
            "scanned_files": file_count,
            "findings": findings,
        }, indent=2) + "\n"
        if out_path:
            try:
                atomic_write_text(Path(out_path), payload_text)
            except OSError as exc:
                print(f"[warning] Partial JSON write failed: {exc}", file=sys.stderr, flush=True)
        else:
            print(payload_text.rstrip("\n"), flush=True)
    sarif_targets = _collect_sarif_targets(args)
    if sarif_targets or fmt == "sarif":
        try:
            document = bound_sarif_document(
                _sarif_document(findings, Path.cwd().resolve(), execution_successful=False))
            sarif_text = json.dumps(document, indent=2) + "\n"
            for target in sarif_targets:
                atomic_write_text(Path(target), sarif_text)
            if fmt == "sarif" and not sarif_targets:
                print(sarif_text.rstrip("\n"), flush=True)
        except OSError as exc:
            print(f"[warning] Partial SARIF write failed: {exc}", file=sys.stderr, flush=True)
            return findings
    print("[warning] Caught termination signal; flushed partial findings to SARIF",
          file=sys.stderr, flush=True)
    return findings


def _install_partial_flush(args):
    """Arm SIGTERM/SIGINT for this scan run, then let the caller work normally."""
    _PARTIAL.update({"args": args, "findings": [], "tracker": None, "files": None,
                     "file_count": None, "written": False, "current_file": None,
                     "t0": time.perf_counter()})

    def _handle(signum, _frame):
        reason = signal.Signals(signum).name
        # Progress lines are throttled to one per PROGRESS_FILE_EVERY files, so the file the scan
        # is actually inside comes from _PARTIAL["current_file"] rather than the last log line.
        current = _PARTIAL["current_file"]
        where = f" while reading {current}" if current else " mid-scan"
        print(f"[warning] Caught {reason}{where}; flushing what is known so far",
              file=sys.stderr, flush=True)
        _flush_partial(reason)
        # 128 + signum is the shell convention for "died of that signal": 143 SIGTERM, 130 SIGINT.
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handle)
        except (AttributeError, OSError, ValueError):
            # No such signal on this platform, or not the main thread.
            pass


def _parse_parser_arg(parser_str: Optional[str]) -> str:
    """Normalise --parser into one of PARSER_MODES. Anything unexpected is the default, never a crash.

    argparse restricts the choices for a real command line; this exists for callers that build an args
    namespace themselves, where `getattr(args, "parser", None)` comes back None.
    """
    if isinstance(parser_str, str) and parser_str.strip().lower() in PARSER_MODES:
        return parser_str.strip().lower()
    return DEFAULT_PARSER_MODE


def _auto_worker_count() -> int:
    """Default pool size for `--workers auto`: the hardware governor's answer and nothing after it.

    Two faults made `auto` the most expensive setting in the product. It returned `os.cpu_count()`,
    so it never asked the governor that budgets RAM per worker, and a worker here was not cheap --
    each one was a fresh interpreter that imported its own copy of the rule bank, so a 4-core laptop
    opened 5 processes and roughly 1 GB of peak RSS before it had read a single file. The pool is
    now governed by measurement alone: `tcs.parallel_scanner.compute_safe_workers()` reads free RAM,
    forces 1 worker below `HARD_SAFETY_THRESHOLD_MB` (900 MB, the laptop case), divides what is left
    by `WORKER_RAM_BUDGET_MB`, and holds a free-core reservation, so the same flag answers 1 on a
    machine that cannot afford a second interpreter and scales up to `MAX_WORKERS_CEILING` on a cloud
    runner. The cap that used to sit on top of that answer -- 2 workers on any machine at or below
    16 GB -- was a second, dumber governor: it overrode a measurement the first one had already made
    and cost a 16 GB runner half the pool it had RAM for. An explicit `--workers N` never comes
    through here, so a user who wants a different pool still has it.
    """
    try:
        from tcs.parallel_scanner import compute_safe_workers
        return max(1, int(compute_safe_workers()))
    except Exception as exc:
        print(f"TimeCodeSecurity [WORKERS] --workers auto: governor unavailable "
              f"({type(exc).__name__}: {exc}); staying serial rather than guessing a pool size.",
              file=sys.stderr)
        return 1


def _parse_workers_arg(workers_str: Optional[str]) -> int:
    """Normalise --workers into a pool size.

    Args:
        workers_str: String value from CLI ('1', '2', '4', '8', 'auto', or None)

    Returns:
        Integer worker count. `None` and `'auto'` are the RAM-governed default
        (`_auto_worker_count`); a number is honoured as given, because an explicit request is the
        user overriding the governor on a machine the governor cannot see.
    """
    if workers_str is None:
        workers_str = "auto"

    workers_str = workers_str.strip().lower()

    if workers_str == "auto":
        return _auto_worker_count()

    try:
        n = int(workers_str)
        if n < 1:
            print("Warning: --workers must be >= 1, using 1", file=sys.stderr)
            return 1
        if n > 64:
            print(f"Warning: --workers={n} is excessive, capping at 32", file=sys.stderr)
            return 32
        return n
    except ValueError:
        print(f"Warning: invalid --workers value '{workers_str}', using auto-detect", file=sys.stderr)
        return _auto_worker_count()


def _maybe_warn_js_ts(args):
    """Warn about a missing JS/TS grammar only when JS/TS was actually part of this run.

    Pure-Python scans used to inherit an import-time warning from js_scanner that the user could
    do nothing with. The grammar is already imported fine in most runs, so that case costs one
    boolean; only a broken install pays the (early-exit) tree walk that decides whether the
    target holds any JS/TS file.
    """
    if _JS_TS_SCANNER_AVAILABLE and js_ts_available():
        return
    if not getattr(args, "include_js", False) and not has_js_ts_files(args.path):
        return
    warn_js_ts_unavailable()


def _run_cached_aux_scope(cache, use_cache, items, scope_kind, options_hash, engine_version, scanner_fn):
    """Run an auxiliary per-file scanner with content-hash caching."""
    if not items:
        return []
    if not use_cache:
        return scanner_fn(items)
    cached_findings = []
    misses = {}
    miss_keys = {}
    for fpath, source in items.items():
        raw_bytes = source.encode("utf-8", errors="replace")
        if not is_cacheable_bytes(raw_bytes):
            misses[fpath] = source
            continue
        key = compute_cache_key(
            raw_bytes,
            options_hash,
            engine_version,
            scope_kind=scope_kind,
            file_key=fpath,
        )
        entry = cache.get(key)
        if entry is not None:
            cached_findings.extend(entry.get("findings", []))
        else:
            misses[fpath] = source
            miss_keys[fpath] = (key, len(raw_bytes))
    if not misses:
        return cached_findings
    fresh = scanner_fn(misses)
    by_file = {}
    for row in fresh:
        rf = str(row.get("file", "")).replace("\\", "/")
        by_file.setdefault(rf, []).append(row)
    for fpath, (key, raw_size) in miss_keys.items():
        norm_path = str(fpath).replace("\\", "/")
        cache.set(key, {"findings": by_file.get(norm_path, [])}, file_size=raw_size)
    return [*cached_findings, *fresh]


def _scan(args):
    scope = args.scope
    # The quality-gate spec is validated before any work happens: a malformed gate is a CLI usage
    # error (exit 2), never a surprise discovered after a long scan.
    try:
        fail_on_spec = _parse_fail_on(args.fail_on) if getattr(args, "fail_on", None) else None
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    # Fail closed before initializing workers, banner, or policy line when the target is missing.
    if not args.path.exists():
        return _scan_failure(args, FileNotFoundError(f"Path does not exist: {args.path}"))
    # Phase-1 outer clock: anchored at the earliest scan entry point, i.e. BEFORE
    # `_maybe_warn_js_ts`, auxiliary collection and `_collect_files`. The pre-existing
    # `started`/`duration_ms` anchor (after file collection) is left untouched so the
    # JSON schema keeps its documented meaning; Outer(...) TOTAL is the wider boundary.
    _clock = _StageClock("scan")
    _install_partial_flush(args)
    _maybe_warn_js_ts(args)
    
    # Parse workers and parser mode arguments before printing the banner so single-process
    # modes (e.g. --parser treesitter) never announce unused workers.
    workers = _parse_workers_arg(getattr(args, "workers", None))
    _parser_mode = _parse_parser_arg(getattr(args, "parser", None))
    ux = _ux_enabled(args)
    if ux:
        _banner_workers = 1 if _parser_mode == "treesitter" else workers
        banner.print_banner(args.path, scope=scope, workers=_banner_workers, stream=sys.stderr)
    # The output policy is announced on every scan, TTY or not, so a reader always knows whether
    # clean-default, custom or full-audit mode produced the report. stderr keeps stdout a data pipe.
    banner.badge("INF", _policy_banner(args), stream=sys.stderr)

    cache = None
    _FILE_KEY_CACHE.clear()
    _post_gc_old = None
    try:
        line_ranges = _parse_line_ranges(getattr(args, "lines", None))
        exclude_patterns = _parse_exclude_patterns(getattr(args, "exclude", None))
        # Root configuration is optional and read from the working directory only, so a
        # checkout without `.tcs.yaml` keeps the byte-identical default scan.
        config = load_config()
        use_cache = (
            not bool(getattr(args, "no_cache", False))
            and line_ranges is None
            and not getattr(args, "diff", None)
        )
        clear_cache = bool(getattr(args, "clear_cache", False))
        if use_cache or clear_cache:
            cache = ScanCache()
            if clear_cache:
                cache.clear()
        policy_digest = ""
        if config is not None:
            raw_cfg = getattr(config, "raw", None) or getattr(config, "__dict__", {})
            try:
                policy_digest = hashlib.sha256(
                    json.dumps(raw_cfg, sort_keys=True, default=str).encode("utf-8")
                ).hexdigest()
            except Exception:
                policy_digest = str(config)
        cache_options_hash = canonical_options_hash({
            "parser": _parser_mode,
            "audit_all": bool(getattr(args, "audit_all", False)),
            "scope": scope,
            "policy_digest": policy_digest,
        })
        cache_engine_version = _resolve_cli_version()
        # Collected keys are spelled relative to the working directory, so the root is
        # resolved once here and reused by every `.tcs.yaml` match below.
        _config_root = _file_key(args.path, Path.cwd().resolve())
        config_excludes = (
            (lambda key: config.excludes_path(key, _config_root))
            if config is not None else None
        )
        tree_scan = args.path.is_dir()
        # Pruning non-production trees is the default for a directory walk; `--include-tests` (or
        # `--all`) opts back in, and `--skip-non-production` is accepted but no longer changes anything.
        # Only a walk prunes: a file or directory named on the command line is analysed in full.
        skip_non_production = tree_scan and not bool(getattr(args, "include_tests", False)) \
            and not bool(getattr(args, "all", False))
        skip_vendor = tree_scan and not bool(getattr(args, "include_vendor", False)) \
            and not bool(getattr(args, "all", False))
        for _stat in _SCOPE_STATS:
            _SCOPE_STATS[_stat] = 0
        templates, iac, manifests, secrets, aux_scopes = _collect_auxiliary_files(
            args.path, exclude_patterns, config_excludes, skip_non_production, skip_vendor)
        if scope not in ("all", "html"):
            templates = {}
        if scope not in ("all", "sca"):
            manifests = {}
        if scope not in ("all", "secrets"):
            secrets = {}
        if scope in ("docker", "iac"):
            iac = {key: source for key, source in iac.items() if aux_scopes.get(key) == scope}
        elif scope != "all":
            iac = {}
        aux_scopes = {key: value for key, value in aux_scopes.items()
                      if scope == "all" or value == scope}
        _clock.mark("AuxCollect")
        tracker = None
        files = {}
        if scope in ("all", "python"):
            try:
                files = _collect_files(args.path, exclude_patterns=exclude_patterns,
                                       config_excludes=config_excludes,
                                       skip_non_production=skip_non_production,
                                       skip_vendor=skip_vendor)
            except ValueError:
                if not templates and not iac and not manifests and not secrets:
                    raise
        _clock.mark("CollectPy")
        has_python_scan = bool(files)
        autofix_source_paths = list(files) if getattr(args, "with_autofix", False) else []
        if ux:
            auxiliary = len(templates) + len(iac) + len(manifests) + len(secrets)
            banner.print_phase(1, 4, "discovery", stream=sys.stderr)
            banner.print_step(1, "files discovered",
                              f"{len(files)} python, {auxiliary} auxiliary", stream=sys.stderr)

        # TimeCodeSecurity: Capture pre-scan memory stats
        try:
            import psutil
            mem_before = psutil.virtual_memory()
            available_ram_before_gb = mem_before.available / (1024 ** 3)
            rss_before_mb = psutil.Process().memory_info().rss / (1024 ** 2)
        except ImportError:
            available_ram_before_gb = 0
            rss_before_mb = 0

        low_ram_wave_size = _low_ram_wave_size(
            len(files), available_ram_before_gb * 1024)
        try:
            from tcs.parallel_scanner import compute_effective_parse_plan
            _parse_plan = compute_effective_parse_plan(len(files), workers, _parser_mode)
        except Exception:
            _parse_plan = {
                "execution_mode": "treesitter" if _parser_mode == "treesitter" else "inline",
                "parse_mode": "single" if _parser_mode == "treesitter" else "inline",
                "effective_workers": 1 if files else 0,
                "parse_threads": 1 if files else 0,
            }
        effective_workers = _parse_plan["effective_workers"]
        if ux:
            banner.print_phase(2, 4, "analysis", stream=sys.stderr)
            for worker_id in range(effective_workers if files else 0):
                banner.print_worker(worker_id, "ready", stream=sys.stderr)
        started = time.perf_counter()
        python_cache_hit = False
        cached_skipped = {}
        if files:
            _PARTIAL["files"] = files
            py_cache_keys = {}
            if use_cache and cache.has_scan_entries():
                dep_hashes_by_path = _local_import_dep_hashes(files, args.path)
                cached_entries = {}
                all_cacheable = True
                cache_miss_seen = False
                for fpath, source in files.items():
                    raw_bytes = source.encode("utf-8", errors="replace")
                    if not is_cacheable_bytes(raw_bytes):
                        all_cacheable = False
                        continue
                    ck = compute_cache_key(
                        raw_bytes,
                        cache_options_hash,
                        cache_engine_version,
                        scope_kind="python",
                        file_key=fpath,
                        dep_hashes=dep_hashes_by_path.get(fpath),
                    )
                    py_cache_keys[fpath] = (ck, len(raw_bytes))
                    if not cache_miss_seen:
                        entry = cache.get(ck)
                        if entry is not None:
                            cached_entries[fpath] = entry
                        else:
                            cache_miss_seen = True
                if all_cacheable and len(cached_entries) == len(files):
                    python_cache_hit = True
                    ast_findings = []
                    for fpath in sorted(files):
                        entry = cached_entries[fpath]
                        if entry.get("skipped_reason"):
                            cached_skipped[fpath] = entry["skipped_reason"]
                            print(f"Warning: skipping unparseable file {fpath}: {entry['skipped_reason']}",
                                  file=sys.stderr)
                        ast_findings.extend(entry.get("findings", []))
                    ast_findings.sort(key=lambda item: (item["file"], item["line"], item["cwe"]))
                    _clock.mark("Parse+Init")
                    _clock.mark("Analyze")
                    _clock.mark("ASTFindings")
                    _progress(f"cache hit for {len(files)} python file(s), {len(ast_findings)} AST finding(s)")
            if not python_cache_hit:
                _parse_threads = _parse_plan.get("parse_threads", 1)
                _plan_desc = (
                    f"{_parse_threads} parse thread(s), {effective_workers} analysis worker(s)"
                    if _parse_threads > 1
                    else f"{effective_workers} worker(s)"
                )
                _progress(f"parsing {len(files)} python file(s) with {_plan_desc}"
                          + ("" if _parser_mode == DEFAULT_PARSER_MODE else f", parser={_parser_mode}")
                          + (f", low_ram_wave_size={low_ram_wave_size}"
                             if low_ram_wave_size is not None else ""))
                tracker = TaintTracker(
                    files=files,
                    max_workers=workers,
                    parser_mode=_parser_mode,
                    audit_all=getattr(args, "audit_all", False),
                    low_ram_wave_size=low_ram_wave_size,
                )
                _PARTIAL["tracker"] = tracker
                _clock.mark("Parse+Init")
                for fpath, reason in sorted(tracker.skipped_files.items()):
                    print(f"Warning: skipping unparseable file {fpath}: {reason}", file=sys.stderr)
                try:
                    _, _, edges = tracker.analyze()
                    _clock.mark("Analyze")
                    ast_findings = _findings_for(tracker, edges)
                    if use_cache:
                        if not py_cache_keys:
                            preparsed = (
                                {tracker.file_paths[m]: t for m, t in tracker.modules.items()}
                                if getattr(tracker, "low_ram_wave_size", None) is None
                                else None
                            )
                            dep_hashes_by_path = _local_import_dep_hashes(
                                files, args.path, preparsed_trees=preparsed,
                            )
                            for fpath, source in files.items():
                                raw_bytes = source.encode("utf-8", errors="replace")
                                if not is_cacheable_bytes(raw_bytes):
                                    continue
                                ck = compute_cache_key(
                                    raw_bytes,
                                    cache_options_hash,
                                    cache_engine_version,
                                    scope_kind="python",
                                    file_key=fpath,
                                    dep_hashes=dep_hashes_by_path.get(fpath),
                                )
                                py_cache_keys[fpath] = (ck, len(raw_bytes))
                        by_file = {}
                        for row in ast_findings:
                            by_file.setdefault(str(row.get("file", "")).replace("\\", "/"), []).append(row)
                        for fpath, (ck, raw_size) in py_cache_keys.items():
                            norm_f = str(fpath).replace("\\", "/")
                            cache.set(
                                ck,
                                {
                                    "findings": by_file.get(norm_f, []),
                                    "skipped_reason": tracker.skipped_files.get(fpath),
                                },
                                file_size=raw_size,
                            )
                except Exception as exc:
                    print(f"Warning: analyzer error during scan ({type(exc).__name__}: {exc}); "
                          f"continuing with partial findings", file=sys.stderr)
                    _clock.mark("Analyze")
                    ast_findings = _partial_findings()
                _clock.mark("ASTFindings")
                _progress(f"parsed + traced, {len(ast_findings)} AST finding(s) so far")
        else:
            ast_findings = []
            _clock.mark("Parse+Init")
            _clock.mark("Analyze")
            _clock.mark("ASTFindings")
        if ux:
            banner.print_step(2, "ast findings", f"{len(ast_findings)} row(s)", stream=sys.stderr)
        aux_file_counts = {"docker": 0, "iac": 0, "sca": 0, "secrets": 0}
        for aux_scope in aux_scopes.values():
            aux_file_counts[aux_scope] += 1
        file_counts = {
            "python": (
                len(files) - len(cached_skipped)
                if python_cache_hit
                else (getattr(tracker, "analyzed_module_count", len(tracker.modules)) if tracker else 0)
            ),
            "docker": aux_file_counts["docker"],
            "iac": aux_file_counts["iac"],
            "sca": aux_file_counts["sca"],
            "secrets": aux_file_counts["secrets"],
            "html": len(templates),
        }
        scanned_files = sum(file_counts.values())
        parse_stats = getattr(tracker, "parse_stats", None) or {}
        python_discovered = parse_stats.get("discovered", len(files))
        fast_path_skipped_files = parse_stats.get("fast_path_skipped", 0)
        unparseable_files = (
            len(cached_skipped)
            if python_cache_hit
            else parse_stats.get("unparseable", len(tracker.skipped_files) if tracker else 0)
        )
        scope_breakdown = {
            "python": {
                "discovered": python_discovered,
                "scanned": file_counts["python"],
                "fast_path_skipped": fast_path_skipped_files,
                "unparseable": unparseable_files,
            },
            "docker": {
                "discovered": aux_file_counts["docker"],
                "scanned": file_counts["docker"],
            },
            "iac": {
                "discovered": aux_file_counts["iac"],
                "scanned": file_counts["iac"],
            },
            "sca": {
                "discovered": aux_file_counts["sca"],
                "scanned": file_counts["sca"],
            },
            "secrets": {
                "discovered": aux_file_counts["secrets"],
                "scanned": file_counts["secrets"],
            },
            "html": {
                "discovered": len(templates),
                "scanned": file_counts["html"],
            },
        }
        total_discovered_files = sum(bucket["discovered"] for bucket in scope_breakdown.values())
        parse_governor = {
            key: parse_stats[key]
            for key in ("parse_mode", "workers_used", "workers_initial",
                        "workers_final", "governor_events",
                        "execution_mode", "parallel_fallback_reason",
                        # Phase 3: which reader was allowed, and how many modules it actually produced
                        # (a shadow run can be checked against those two numbers instead of a log).
                        "parser_mode", "parsed_by_packer")
            if key in parse_stats
        }
        # The engine attribute is the authority; parse_stats carries it only when a tracker ran.
        parse_governor.setdefault(
            "execution_mode",
            "cached" if python_cache_hit else getattr(tracker, "execution_mode", "not_started"),
        )
        parse_governor.setdefault("parallel_fallback_reason",
                                  getattr(tracker, "parallel_fallback_reason", None))
        # The legacy auditor keeps owning every CWE-1357 row and the Dockerfile CWE-250/CWE-269
        # pair, byte-identical. The modular scanners add the container and CI/IaC rule families on
        # top and are handed the legacy rows so one root-user defect is never booked twice.
        audit_all_flag = getattr(args, "audit_all", False)
        iac_findings = _run_cached_aux_scope(
            cache, use_cache, iac, "iac", cache_options_hash, cache_engine_version,
            lambda sub_iac: _merge_findings(
                legacy := audit_iac_files(sub_iac, audit_all=audit_all_flag),
                audit_security_files(sub_iac, legacy_findings=legacy),
            ),
        )
        template_findings = _run_cached_aux_scope(
            cache, use_cache, templates, "html", cache_options_hash, cache_engine_version,
            audit_templates,
        )
        secret_findings = _run_cached_aux_scope(
            cache, use_cache, secrets, "secrets", cache_options_hash, cache_engine_version,
            audit_secret_files,
        )
        sca_findings = audit_sca_files(manifests)
        sca_reachability_mode = "full_scan"
        import_scan_python_files = 0
        sca_floor_lifted = (
            scope == "sca"
            or bool(getattr(args, "all", False))
            or bool(getattr(args, "include_unreachable", False))
        )
        if sca_findings:
            if scope == "sca" and tracker is None and not files:
                # Lightweight import-only reachability when --scope sca skips full Python analysis.
                sca_reachability_mode = "import_only_sca_scope"
                sca_py_files = {}
                try:
                    sca_py_files = _collect_files(
                        args.path, exclude_patterns=exclude_patterns,
                        config_excludes=config_excludes,
                        skip_non_production=skip_non_production,
                        skip_vendor=skip_vendor,
                    )
                except (OSError, ValueError):
                    sca_py_files = {}
                import_scan_python_files = len(sca_py_files)
                sca_roots, sca_root_hits = _imported_root_index(None, files=sca_py_files)
                tag_reachability(sca_findings, sca_roots, root_hits=sca_root_hits,
                                 include_floor_note=False)
                refine_sca_findings_with_reachability(
                    sca_findings, manifests, sca_py_files,
                    filter_unused_cves=False,
                )
                print("Note: --scope sca used import-only reachability; manifest advisories are shown "
                      "without clean-default unreachable suppression.", file=sys.stderr)
            else:
                # The import walk is paid for only when a vulnerable pin exists, so a Python-only tree
                # -- every latency gate's workload -- does no extra work at all.
                import_scan_python_files = len(files)
                sca_roots, sca_root_hits = _imported_root_index(tracker, files=files)
                tag_reachability(sca_findings, sca_roots, root_hits=sca_root_hits,
                                 include_floor_note=not sca_floor_lifted)
                _sca_trees = None
                if tracker is not None and getattr(tracker, "modules", None):
                    _by_norm = {}
                    _t_mods = tracker.modules
                    for m, fp in getattr(tracker, "file_paths", {}).items():
                        tr_node = _t_mods.get(m)
                        if tr_node is None:
                            continue
                        _by_norm[fp] = tr_node
                        _by_norm[os.path.normcase(os.path.normpath(fp))] = tr_node
                        try:
                            _by_norm[os.path.normcase(str(Path(fp).resolve()))] = tr_node
                        except OSError:
                            pass
                    _sca_trees = {}
                    for fp_key in files:
                        hit = _by_norm.get(fp_key)
                        if hit is None:
                            hit = _by_norm.get(os.path.normcase(os.path.normpath(fp_key)))
                        if hit is None:
                            try:
                                hit = _by_norm.get(os.path.normcase(str(Path(fp_key).resolve())))
                            except OSError:
                                hit = None
                        if hit is not None:
                            _sca_trees[fp_key] = hit
                refine_sca_findings_with_reachability(
                    sca_findings, manifests, files,
                    ast_trees=_sca_trees,
                    filter_unused_cves=not sca_floor_lifted,
                )
        findings = _merge_findings(
            ast_findings,
            template_findings,
            iac_findings,
            sca_findings,
            secret_findings,
        )
        findings = consolidate_findings(findings)
        # Template/IaC auditors report a structural match and no data-flow provenance, which
        # is exactly MEDIUM; AST findings arrive with their own label.
        for finding in findings:
            finding.setdefault("confidence", "MEDIUM")
        _clock.mark("Merge+Consolidate")
        _PARTIAL["findings"] = findings
        # Restrict inline-suppression tokenization strictly to files with candidate findings
        # before `_release_python_scan_state` clears in-memory sources.
        inline_suppressions = {}
        _suppression_checked_files = set()
        if findings:
            _cand_supp_files = {str(f.get("file", "")) for f in findings if f.get("file")}
            _cand_supp_norm = {_norm_dedup_path(p) for p in _cand_supp_files}
            _supp_subset = {}
            for _smap in (files, templates, iac, manifests, secrets):
                for _sp, _scontent in _smap.items():
                    if _sp in _cand_supp_files or _norm_dedup_path(_sp) in _cand_supp_norm:
                        _supp_subset[_sp] = _scontent
                        _suppression_checked_files.add(_norm_dedup_path(_sp))
            if _supp_subset:
                inline_suppressions = _extract_inline_suppressions(_supp_subset)
        cross_ast_trees = None
        if (has_python_scan and scope in ("all", "python")
                and getattr(tracker, "low_ram_wave_size", None) is None):
            cross_ast_trees = _cross_scan_ast_trees(tracker)
        _low_ram_gc = _should_collect_gc_for_low_ram(
            low_ram_wave_size, available_ram_before_gb)
        if has_python_scan:
            _release_python_scan_state(tracker, files, low_ram=_low_ram_gc)
            tracker = None
            _PARTIAL["tracker"] = None
        cross_findings = []
        if scope in ("all", "python"):
            cross_findings, cross_engine = _run_cross_scan(
                args.path,
                ast_trees=cross_ast_trees,
                function_cache=(cache if use_cache else None),
                engine_version=cache_engine_version,
            )
            cross_ast_trees = None
            _clock.mark("CrossScan")
            findings = _suppress_cross_file_sanitized(findings, cross_engine)
            cross_engine.release_transient_ast_caches()
            del cross_engine
            if _low_ram_gc:
                gc.collect()
            _clock.mark("Suppression")
            findings.extend(cross_findings)
            _PARTIAL["findings"] = findings
        else:
            _clock.mark("CrossScan")
            _clock.mark("Suppression")
        if not _low_ram_gc:
            _post_gc_old = gc.get_threshold()
            gc.set_threshold(50000, 20, 20)
        if use_cache and cache is not None:
            try:
                cache.save()
            except OSError:
                pass
        elif cache is not None:
            cache.close()
        if ux:
            banner.print_phase(3, 4, "correlation", stream=sys.stderr)
            banner.print_step(3, "cross-file + suppression", f"{len(findings)} row(s)",
                              stream=sys.stderr)

        # Incremental scan: keep only diagnostics intersecting the modified lines.
        # Applied before autofix generation so patching work is scoped too.
        findings = _scope_findings_to_lines(findings, line_ranges)

        # Opt-in tree-sitter JS/TS pass. Off by default: the grammar is a native
        # extension whose access violation takes the whole process down.
        _js_ran = False
        if getattr(args, "include_js", False) and _JS_TS_SCANNER_AVAILABLE and js_ts_available():
            findings = _merge_findings(findings, _js_ts_findings(args.path))
            _js_ran = True
        if cross_findings or _js_ran:
            findings = consolidate_findings(findings)

        # Root `.tcs.yaml`: path exclusions and per-rule path overrides from the working
        # directory. Applied after every producer so cross-file and JS rows obey it too.
        findings = _apply_config_filters(findings, config, path_excludes=tree_scan,
                                         scan_root=_config_root, aux_scopes=aux_scopes)
        if findings:
            _extra_supp = {}
            for _ef in findings:
                _efp = str(_ef.get("file", ""))
                _efp_norm = _norm_dedup_path(_efp)
                if _efp and _efp_norm not in _suppression_checked_files:
                    _suppression_checked_files.add(_efp_norm)
                    try:
                        _extra_supp[_efp] = Path(_efp).read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass
            if _extra_supp:
                inline_suppressions.update(_extract_inline_suppressions(_extra_supp))
        findings = _apply_inline_suppressions(findings, inline_suppressions)
        findings = _apply_semantic_safelist_filters(findings, audit_all=audit_all_flag)

        # --diff narrows *reporting* to added/modified lines. The analysis above already
        # saw the whole tree, so cross-file context is never truncated.
        diff_ref = getattr(args, "diff", None)
        if diff_ref:
            _diff_repo_root = resolve_repo_root()
            findings = _scope_findings_to_diff(
                findings, changed_line_intervals(_diff_repo_root, diff_ref), _diff_repo_root)

        # SonarQube-style debt baseline (v3.3.3): a report-layer step after inline suppressions
        # and --diff. The emission set above is untouched, so with neither flag passed the scan,
        # every gate and every output format behave byte-identically to before.
        _baseline_root = _baseline_scan_root(args)
        if getattr(args, "write_baseline", None):
            try:
                written = _write_baseline_file(args.write_baseline, findings, _baseline_root)
            except OSError as exc:
                print(f"Error writing baseline file: {exc}", file=sys.stderr)
                return 2
            print(f"[+] Baseline written: {written} fingerprint(s) -> {args.write_baseline}",
                  file=sys.stderr)
            return 0
        if getattr(args, "baseline", None):
            try:
                known = _load_baseline_fingerprints(args.baseline)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            findings, baseline_suppressed = _apply_baseline(findings, known, _baseline_root)
            print(f"Note: Suppressed {baseline_suppressed} baseline finding(s) from {args.baseline}.",
                  file=sys.stderr)

        # Display-only output policy; the engine's emission set is already final. The explicit
        # --min-confidence floor stays the single confidence call site; the clean-default policy is a
        # separate report layer that runs only when no opt-in flag asked for a wider or narrower view.
        requested_minimum = getattr(args, "min_confidence", None)
        confidence_minimum = None if requested_minimum in (None, "all") else requested_minimum
        findings = _filter_by_confidence(findings, confidence_minimum)
        policy_mode = _output_policy_mode(args)
        held_back = []
        if policy_mode == "clean-default":
            findings, held_back = _apply_clean_default(findings, args)
        else:
            findings = _filter_by_severity(findings, getattr(args, "min_severity", None))
        # In clean-default and full-audit modes the table shows exactly what JSON and SARIF show, so the
        # three formats agree. The legacy high table floor survives only in custom mode, where a caller
        # opted into a wider emission set but named no confidence level for the human-readable table.
        hidden_rows = []
        display_rows = findings
        if (policy_mode == "custom" and requested_minimum is None
                and getattr(args, "format", "table") == "table"):
            display_rows, hidden_rows = _split_by_table_default(findings)
        _PARTIAL["findings"] = findings

        # Generate autofix suggestions if requested (JSON only)
        if args.with_autofix and args.format == "json" and autofix_source_paths:
            # Build source cache from scanned files
            source_cache = {}
            for file_path in autofix_source_paths:
                try:
                    with open(file_path, 'r', encoding='utf-8-sig') as f:
                        _src_txt = f.read()
                        source_cache[file_path.replace("\\", "/")] = _src_txt
                        source_cache[os.path.abspath(file_path).replace("\\", "/")] = _src_txt
                except (OSError, UnicodeDecodeError):
                    pass
            
            # Attach autofixes where deterministic fixes are available
            autofix_engine = RemediationEngine()
            findings = _attach_autofixes(findings, source_cache, autofix_engine)
        _clock.mark("LineScope+JS+Autofix")
        
        duration_ms = (time.perf_counter() - started) * 1000
        
        # TimeCodeSecurity: Capture post-scan memory stats
        try:
            import psutil
            mem_after = psutil.virtual_memory()
            available_ram_after_gb = mem_after.available / (1024 ** 3)
            rss_after_mb = psutil.Process().memory_info().rss / (1024 ** 2)
            peak_rss_mb = rss_after_mb
            available_ram_gb = min(available_ram_before_gb, available_ram_after_gb)
        except ImportError:
            peak_rss_mb = 0
            available_ram_gb = 0
    except (OSError, ValueError) as exc:
        return _scan_failure(args, exc)
    finally:
        if _post_gc_old is not None:
            gc.set_threshold(*_post_gc_old)
        _FILE_KEY_CACHE.clear()
        if cache is not None:
            cache.close()

    if ux:
        banner.print_phase(4, 4, "reporting", stream=sys.stderr)
    if args.format == "json":
        json_text = json.dumps({
            "scope": scope,
            "line_filter": [list(r) for r in line_ranges] if line_ranges else None,
            "diff_ref": diff_ref,
            "confidence_filter": confidence_minimum,
            "output_policy": policy_mode,
            "held_back_findings": len(held_back),
            "held_back_by_cwe": _held_back_by_cwe(held_back),
            "total_discovered_files": total_discovered_files,
            "scanned_files": scanned_files,
            "scanned_files_by_scope": file_counts,
            "fast_path_skipped_files": fast_path_skipped_files,
            "unparseable_files": unparseable_files,
            "scope_breakdown": scope_breakdown,
            "parse_governor": parse_governor,
            "execution_mode": parse_governor.get("execution_mode", "not_started"),
            "parallel_fallback_reason": parse_governor.get("parallel_fallback_reason"),
            "duration_ms": round(duration_ms, 2),
            "findings_by_scope": _scope_breakdown(findings, aux_scopes),
            "findings": findings,
            "sca_reachability_mode": sca_reachability_mode,
            "import_scan_python_files": import_scan_python_files,
            "sca_fix_plan": _sca_fix_plan(findings),
        }, indent=2) + "\n"
        out_path = getattr(args, "output_path", None)
        if out_path:
            try:
                atomic_write_text(Path(out_path), json_text)
            except OSError as exc:
                print(f"Error writing JSON file: {exc}", file=sys.stderr)
                return 2
        else:
            sys.stdout.write(json_text)
        # A scope note belongs on stderr for a machine run: the payload and its keys stay exactly
        # as they are, so nothing that parses this output changes behaviour.
        scope_note = non_production_scope_note()
        if scope_note:
            print(scope_note, file=sys.stderr)
        policy_note = clean_default_note(held_back)
        if policy_note:
            print(policy_note, file=sys.stderr)
        vendor_note = vendor_scope_note()
        if vendor_note:
            print(vendor_note, file=sys.stderr)
    elif args.format == "sarif":
        scope_note = non_production_scope_note()
        if scope_note:
            print(scope_note, file=sys.stderr)
        policy_note = clean_default_note(held_back)
        if policy_note:
            print(policy_note, file=sys.stderr)
        vendor_note = vendor_scope_note()
        if vendor_note:
            print(vendor_note, file=sys.stderr)
    else:
        if display_rows:
            print(_ascii_table(display_rows))
        elif hidden_rows:
            print(f"[+] No findings at the default {TABLE_DEFAULT_CONFIDENCE.upper()} confidence "
                  f"floor; {len(hidden_rows)} row(s) are held back (details below).")
        elif held_back:
            print(f"[+] No findings at the clean default policy floor; {len(held_back)} "
                  f"lower-priority/hygiene finding(s) held back (pass --all to inspect).")
        else:
            if _SCOPE_STATS["skipped_files"] or _SCOPE_STATS["skipped_filenames"]:
                # Nothing was reported, but the walk did not read everything: "Clean scan!" over a
                # tree whose tests/ and examples/ were pruned would be the most misleading line
                # this tool can print.
                held_files = _SCOPE_STATS["skipped_files"] + _SCOPE_STATS["skipped_filenames"]
                print(f"[+] No findings in the {scanned_files} file(s) that were read; "
                      f"{held_files} non-production file(s) were held back -- see the note below.")
            else:
                print("[+] No vulnerabilities found. Clean scan!")
        note = table_default_note(hidden_rows)
        if note:
            print(note)
        scope_note = non_production_scope_note()
        if scope_note:
            print(scope_note)
        policy_note = clean_default_note(held_back)
        if policy_note:
            print(policy_note)
        vendor_note = vendor_scope_note()
        if vendor_note:
            print(vendor_note)
        sca_plan = _sca_fix_plan(display_rows)
        if sca_plan:
            print(_format_sca_fix_plan(sca_plan))
        _print_summary(scanned_files, duration_ms, display_rows, file_counts,
                       discovered_files=total_discovered_files,
                       fast_path_skipped_files=fast_path_skipped_files,
                       unparseable_files=unparseable_files,
                       parse_governor=parse_governor, aux_scopes=aux_scopes)
        traces = _cross_trace_report(findings, Path.cwd().resolve())
        if traces:
            print(traces)
    _clock.mark("StdoutOutput")

    sarif_targets = _collect_sarif_targets(args)
    sarif_size_mb = 0
    if sarif_targets or args.format == "sarif":
        try:
            document = bound_sarif_document(_sarif_document(findings, Path.cwd().resolve()))
            sarif_text = json.dumps(document, indent=2) + "\n"
            for target in sarif_targets:
                sarif_path = Path(target)
                atomic_write_text(sarif_path, sarif_text)
                sarif_size_mb = sarif_path.stat().st_size / (1024 ** 2) if sarif_path.exists() else 0
            if args.format == "sarif" and not sarif_targets:
                sys.stdout.write(sarif_text)
        except OSError as exc:
            print(f"Error writing SARIF file: {exc}", file=sys.stderr)
            return 2
    _clock.mark("SARIFDump")

    sbom_path_text = getattr(args, "sbom", None)
    if sbom_path_text:
        try:
            document = build_sbom(collect_components(manifests), findings,
                                  root_name=Path(args.path).resolve().name or "target")
            sbom_path = Path(sbom_path_text)
            atomic_write_text(sbom_path, json.dumps(document, indent=2) + "\n")
        except OSError as exc:
            print(f"Error writing SBOM file: {exc}", file=sys.stderr)
            return 2
    _clock.mark("SBOMDump")
    
    # TimeCodeSecurity: Print performance metrics to stderr
    if has_python_scan:
        try:
            from tcs.parallel_scanner import HARD_SAFETY_THRESHOLD_MB

            _total_cli_s = time.perf_counter() - _clock.t_start
            print("\n" + "="*70, file=sys.stderr)
            print("TimeCodeSecurity - Performance Metrics", file=sys.stderr)
            print("="*70, file=sys.stderr)
            print(f"Analysis Time (excl. discovery): {duration_ms/1000:.2f}s ({duration_ms:.0f}ms)", file=sys.stderr)
            print(f"Total CLI Time (incl. discovery): {_total_cli_s:.2f}s ({_total_cli_s*1000:.0f}ms)", file=sys.stderr)
            _p_threads = "0 (cached)" if python_cache_hit else (
                _parse_plan.get("parse_threads", 1) if "_parse_plan" in locals() else 1
            )
            _p_mode_label = parse_governor.get("parse_mode", "unknown")
            _exec_label = parse_governor.get("execution_mode", "unknown")
            print(f"Parser Mode:              {_p_mode_label}"
                  f"  (analysis execution: {_exec_label}, parse threads: {_p_threads})", file=sys.stderr)
            print(f"Worker Count Utilized:    {parse_governor.get('workers_final', parse_governor.get('workers_used', 'n/a'))}"
                  f" (governor requested: {parse_governor.get('workers_initial', parse_governor.get('workers_used', 'n/a'))}, "
                  f"reductions: {parse_governor.get('governor_events', 0)})", file=sys.stderr)
            print(f"Governor RAM Floor:       {HARD_SAFETY_THRESHOLD_MB} MB", file=sys.stderr)
            print(f"Peak Memory RSS:          {peak_rss_mb:.1f} MB", file=sys.stderr)
            print(f"Available RAM (min):      {available_ram_gb:.2f} GB", file=sys.stderr)
            print(f"Total Findings:           {len(findings)}", file=sys.stderr)
            if sarif_targets:
                print(f"SARIF File Size:          {sarif_size_mb:.2f} MB {'✓' if sarif_size_mb < 10 else '⚠ EXCEEDS 10 MB'}", file=sys.stderr)
            print(f"Files Discovered:         {total_discovered_files} "
                  f"(python: {python_discovered}, docker: {aux_file_counts['docker']}, "
                  f"iac: {aux_file_counts['iac']}, sca: {aux_file_counts['sca']}, "
                  f"secrets: {aux_file_counts['secrets']}, "
                  f"html: {len(templates)})", file=sys.stderr)
            print(f"Files Scanned:            {scanned_files} "
                  f"(python: {file_counts['python']}, docker: {file_counts['docker']}, "
                  f"iac: {file_counts['iac']}, sca: {file_counts['sca']}, "
                  f"secrets: {file_counts['secrets']}, "
                  f"html: {file_counts['html']})", file=sys.stderr)
            print(f"Zero-Risk Fast-Path Skip: {fast_path_skipped_files} skipped", file=sys.stderr)
            print(f"Unparseable Files:        {unparseable_files} skipped", file=sys.stderr)
            print("="*70, file=sys.stderr)
        except ImportError:
            pass  # Parallel scanner not available, skip metrics

    _clock.mark("MetricsBlock")
    # Outer TOTAL spans the whole scan command: entry (before auxiliary/python collection)
    # to just before exit-code computation. Stages before `started` (AuxCollect, CollectPy)
    # are inside TOTAL but NOT inside duration_ms - that is the CLI-vs-UI boundary gap.
    _clock.report()
    if ux:
        banner.print_completion(duration_ms / 1000, len(findings),
                                sarif_path=str(sarif_targets[0]) if sarif_targets else None,
                                sbom_path=sbom_path_text or None, stream=sys.stderr)

    # Exit-code parity with `tcs_cli.py`: a scan that finds something exits 1, so CI can gate
    # on either entry point. 2 stays reserved for an internal error (see the crash handler).
    # `--fail-on` (CLI flag or `.tcs.yaml` policy.fail_on) is the explicit quality gate and wins
    # over the legacy switch; `--fail-on-critical` narrows what blocks: only Critical/High
    # findings count. With neither named, the default behaviour below is byte-identical.
    if fail_on_spec is not None:
        gate_mode, gate_value = fail_on_spec
        if gate_mode == "min":
            floor = _SEVERITY_RANK_GATE[gate_value]
            blocking = [item for item in findings
                        if _SEVERITY_RANK_GATE.get(str(item.get("severity", "")).lower(), -1) >= floor]
            return 1 if blocking else 0
        counts = {}
        for item in findings:
            severity = str(item.get("severity", "")).lower()
            if severity in gate_value:
                counts[severity] = counts.get(severity, 0) + 1
        return 1 if any(count > gate_value[severity] for severity, count in counts.items()) else 0
    if args.fail_on_critical:
        blocking = [item for item in findings if item["severity"] in ("CRITICAL", "HIGH")]
    else:
        blocking = findings
    return 1 if blocking else 0


def _normalize_compare_path(value):
    return os.path.normcase(str(Path(value).resolve()))


def _normalize_cwes(value):
    if isinstance(value, dict):
        value = value.get("id", "")
    values = value if isinstance(value, list) else [value]
    cwes = set()
    for item in values:
        if isinstance(item, dict):
            item = item.get("id", "")
        text = str(item or "").upper()
        cwes.update(f"CWE-{number}" for number in re.findall(r"\bCWE[-_ ]?(\d+)\b", text))
        if text.isdigit():
            cwes.add(f"CWE-{text}")
    return sorted(cwes) if cwes else ["UNKNOWN_CWE"]


def _competitor_findings(tool, data):
    findings = []
    if tool == "semgrep":
        for item in data.get("results", []):
            metadata = item.get("extra", {}).get("metadata", {})
            cwes = _normalize_cwes(metadata.get("cwe"))
            if cwes == ["UNKNOWN_CWE"]:
                cwes = _normalize_cwes(item.get("check_id", ""))
            path = item.get("path", "")
            line = item.get("start", {}).get("line", 0)
            rule = item.get("check_id", "")
            message = item.get("extra", {}).get("message", "")
            for cwe in cwes:
                findings.append({"file": _normalize_compare_path(path), "line": line, "cwe": cwe, "rule": rule, "message": message})
    else:
        for item in data.get("results", []):
            cwes = _normalize_cwes(item.get("issue_cwe"))
            path = item.get("filename", "")
            line = item.get("line_number", 0)
            rule = item.get("test_id", "")
            message = item.get("issue_text", "")
            for cwe in cwes:
                findings.append({"file": _normalize_compare_path(path), "line": line, "cwe": cwe, "rule": rule, "message": message})
    return findings


def _run_competitor(tool, scan_path):
    executable = shutil.which(tool)
    if executable is None:
        print(f"Error: {tool} is not installed or not available on PATH.", file=sys.stderr)
        return None, None, 127
    if tool == "semgrep":
        command = [executable, "scan", "--json", "--config", "auto", str(scan_path)]
    else:
        command = [executable, "-r", "-f", "json", str(scan_path)]

    started = time.perf_counter()
    try:
        completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    except OSError as exc:
        print(f"Error: unable to run {tool}: {exc}", file=sys.stderr)
        return None, None, 2
    duration_ms = (time.perf_counter() - started) * 1000
    try:
        data = json.loads(completed.stdout)
    except (json.JSONDecodeError, TypeError):
        detail = completed.stderr.strip() or completed.stdout.strip() or f"process exited with status {completed.returncode}"
        print(f"Error: {tool} did not return valid JSON: {detail}", file=sys.stderr)
        return None, None, 2
    return _competitor_findings(tool, data), duration_ms, 0


def _compare_findings(tcs_findings, competitor_findings, tolerance):
    matched = []
    matched_tcs = set()
    competitor_only = []
    for competitor in competitor_findings:
        candidates = [
            (index, finding) for index, finding in enumerate(tcs_findings)
            if finding["_normalized_file"] == competitor["file"]
            and finding["cwe"] == competitor["cwe"]
            and abs(finding["line"] - competitor["line"]) <= tolerance
        ]
        if candidates:
            tcs_index, finding = min(candidates, key=lambda pair: abs(pair[1]["line"] - competitor["line"]))
            matched_tcs.add(tcs_index)
            matched.append({"cwe": competitor["cwe"], "file": finding["file"], "tcs_line": finding["line"], "competitor_line": competitor["line"], "rule": competitor["rule"]})
        else:
            competitor_only.append(competitor)

    tcs_only = [finding for index, finding in enumerate(tcs_findings) if index not in matched_tcs]
    return matched, tcs_only, competitor_only


def _cwe_breakdown(matched, tcs_only, competitor_only):
    cwes = sorted({item["cwe"] for item in matched + tcs_only + competitor_only})
    return [
        {
            "cwe": cwe,
            "both": sum(item["cwe"] == cwe for item in matched),
            "tcs_only": sum(item["cwe"] == cwe for item in tcs_only),
            "competitor_only": sum(item["cwe"] == cwe for item in competitor_only),
        }
        for cwe in cwes
    ]


def _print_compare_scoreboard(tool, tcs_ms, competitor_ms, matched, tcs_only, competitor_only, breakdown):
    summary_rows = [
        ("Execution speed", f"TimeCodeSecurity {tcs_ms:.2f} ms vs {tool.title()} {competitor_ms:.2f} ms"),
        ("Matched Findings (both)", str(len(matched))),
        ("TimeCodeSecurity Exclusive Findings", str(len(tcs_only))),
        (f"{tool.title()} Only Findings", str(len(competitor_only))),
    ]
    summary_headers = ("Metric", "Result")
    summary_widths = [max(len(summary_headers[index]), *(len(row[index]) for row in summary_rows)) for index in range(len(summary_headers))]
    summary_border = "+" + "+".join("-" * (width + 2) for width in summary_widths) + "+"
    print("Comparison Scoreboard")
    print(summary_border)
    print("| " + " | ".join(summary_headers[index].ljust(summary_widths[index]) for index in range(len(summary_headers))) + " |")
    print(summary_border)
    for row in summary_rows:
        print("| " + " | ".join(row[index].ljust(summary_widths[index]) for index in range(len(summary_headers))) + " |")
    print(summary_border)
    rows = [(item["cwe"], str(item["both"]), str(item["tcs_only"]), str(item["competitor_only"])) for item in breakdown]
    headers = ("CWE", "Both", "TimeCodeSecurity only", f"{tool.title()} only")
    widths = [max(len(headers[index]), *(len(row[index]) for row in rows)) for index in range(len(headers))]
    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"
    print("\nCWE Breakdown")
    print(border)
    print("| " + " | ".join(headers[index].ljust(widths[index]) for index in range(len(headers))) + " |")
    print(border)
    for row in rows:
        print("| " + " | ".join(row[index].ljust(widths[index]) for index in range(len(headers))) + " |")
    print(border)


def _compare(args):
    try:
        exclude_patterns = _parse_exclude_patterns(getattr(args, "exclude", None))
        templates, iac, manifests, secrets, _aux_scopes = _collect_auxiliary_files(
            args.path, exclude_patterns)

        try:
            files = _collect_files(args.path, exclude_patterns=exclude_patterns)
        except ValueError:
            if not templates and not iac and not manifests and not secrets:
                raise
            files = {}
        started = time.perf_counter()
        if files:
            tracker = TaintTracker(files=files)
            _, _, edges = tracker.analyze()
            ast_findings = _findings_for(tracker, edges)
        else:
            ast_findings = []
            tracker = None
        legacy_iac = audit_iac_files(iac)
        sca_findings = audit_sca_files(manifests)
        if sca_findings:
            tag_reachability(sca_findings, _imported_roots(tracker))
        tcs_findings = _merge_findings(ast_findings, audit_templates(templates), legacy_iac,
                                       audit_security_files(iac, legacy_findings=legacy_iac),
                                       sca_findings, audit_secret_files(secrets))
        tcs_ms = (time.perf_counter() - started) * 1000
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    for finding in tcs_findings:
        finding["_normalized_file"] = _normalize_compare_path(finding["file"])
    competitor_findings, competitor_ms, status = _run_competitor(args.vs, args.path)
    if status:
        return status

    matched, tcs_only, competitor_only = _compare_findings(tcs_findings, competitor_findings, args.tolerance)
    breakdown = _cwe_breakdown(matched, tcs_only, competitor_only)
    _print_compare_scoreboard(args.vs, tcs_ms, competitor_ms, matched, tcs_only, competitor_only, breakdown)

    report = {
        "competitor": args.vs,
        "tolerance": args.tolerance,
        "execution_ms": {"tcs": round(tcs_ms, 2), "competitor": round(competitor_ms, 2)},
        "counts": {"both": len(matched), "tcs_only": len(tcs_only), "competitor_only": len(competitor_only)},
        "cwe_breakdown": breakdown,
        "matched": matched,
        "tcs_exclusive": [{key: value for key, value in item.items() if not key.startswith("_")} for item in tcs_only],
        "competitor_only_findings": competitor_only,
    }
    if args.output_json:
        try:
            atomic_write_text(Path(args.output_json), json.dumps(report, indent=2) + "\n")
        except OSError as exc:
            print(f"Error writing comparison report: {exc}", file=sys.stderr)
            return 2
    return 0


def _resolve_cli_version() -> str:
    """Resolve CLI version from package metadata, falling back to pyproject.toml or '4.3.3'."""
    try:
        import importlib.metadata
        ver = importlib.metadata.version("timecs")
        if ver:
            return str(ver)
    except Exception:
        pass
    try:
        try:
            import tomllib
        except ModuleNotFoundError:
            import tomli as tomllib
        pyproject = Path(__file__).resolve().parent / "pyproject.toml"
        if pyproject.is_file():
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            ver = data.get("project", {}).get("version")
            if ver:
                return str(ver)
    except Exception:
        pass
    return "4.3.3"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="cli.py", description="Standalone TimeCodeSecurity scanner")
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"timecs {_resolve_cli_version()}",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="Scan a Python file or directory", epilog="Persistent policy: save defaults under a policy: block in root .tcs.yaml (CLI flags always override).")
    scan_parser.add_argument("path", type=Path, help="Python file or directory to scan")
    scan_parser.add_argument("-v", "--verbose", action="store_true", help="Show internal [PROFILE] and [COLLECTOR-LIVE] debug logs")
    scan_parser.add_argument("--sarif", metavar="OUTPUT_PATH", help="Write findings as SARIF 2.1.0 JSON")
    scan_parser.add_argument("--sbom", metavar="OUTPUT_PATH",
                             help="Write the dependency inventory and its advisories as a "
                                  "CycloneDX 1.5 JSON SBOM (stdout output is unchanged)")
    scan_parser.add_argument("--fail-on-critical", action="store_true", help="Only exit 1 on a Critical or High finding (default: any finding exits 1, matching tcs_cli.py)")
    scan_parser.add_argument(
        "--fail-on", metavar="SPEC", default=None,
        help="Quality gate: exit 1 on a minimum severity (--fail-on high) or when a per-severity "
             "budget is strictly exceeded (--fail-on critical:0,high:5). Also settable via "
             "policy.fail_on in .tcs.yaml. Takes precedence over --fail-on-critical; with "
             "neither named, the default exit behaviour is unchanged",
    )
    scan_parser.add_argument(
        "--write-baseline", metavar="PATH", default=None,
        help="Write deterministic portable fingerprints of this scan's findings to PATH as "
             '{"version": 1, "fingerprints": [...]} and exit 0. Fingerprints never store '
             "absolute machine paths and survive line-number shifts",
    )
    scan_parser.add_argument(
        "--baseline", metavar="PATH", default=None,
        help="Suppress findings whose fingerprint appears in the baseline JSON written by "
             "--write-baseline, so only NEW findings are reported (applied after inline "
             "suppressions and --diff)",
    )
    scan_parser.add_argument("--format", choices=("table", "json", "sarif"), default="table", help="Output format (default: table)")
    scan_parser.add_argument(
        "-o", "--output", dest="output_path", metavar="OUTPUT_PATH", default=None,
        help="Write formatted output (--format json or --format sarif) to OUTPUT_PATH instead of stdout",
    )
    scan_parser.add_argument(
        "--scope", choices=("all", "python", "docker", "iac", "sca", "secrets", "html"),
        default="all",
        help="Limit analysis to Python code, container images/compose, CI-CD & IaC "
             "(workflows, Kubernetes, Terraform), dependency manifests/lockfiles (SCA), "
             "config/env documents carrying credentials, "
             "or HTML templates (default: all)",
    )
    scan_parser.add_argument(
        "--with-autofix", action="store_true", default=False,
        help="Include deterministic autofix suggestions in JSON output (only for supported CWEs)",
    )
    scan_parser.add_argument(
        "--lines", metavar="START[-END][,START[-END]...]", default=None,
        help="Incremental scan: restrict findings to the given 1-indexed line ranges, e.g. --lines 4-5",
    )
    scan_parser.add_argument(
        "--diff", nargs="?", const="HEAD", default=None, metavar="REF",
        help="Report only findings on lines added or modified in the working tree versus REF "
             "(default REF: HEAD). The whole tree is still analysed, so cross-file context is "
             "never truncated. Requires a git repository",
    )
    scan_parser.add_argument(
        "--min-confidence", choices=("all", "low", "medium", "high"), default=None,
        help="Only show findings at or above this confidence level: high = an explicit "
             "source->sink flow, medium = pattern/structural match, low = heuristic comparison. "
             "`all` shows every finding. Default: clean-default starts at high across terminal, "
             "JSON and SARIF; naming a level lifts clean-default report floors. Detection is unchanged",
    )
    scan_parser.add_argument(
        "--include-js", dest="include_js", action="store_true", default=False,
        help="Also run the tree-sitter JS/TS scanner (CWE-79/CWE-95 in .js/.jsx/.ts/.tsx). "
             "Off by default so the analysis stays scoped to Python",
    )
    scan_parser.add_argument(
        "--workers", type=str, default="auto",
        help="Number of parallel worker processes for scanning. Use integer (1-64) or 'auto' (default: auto = all available CPU cores via os.cpu_count())",
    )
    scan_parser.add_argument(
        "--exclude", type=str, default=None,
        help="Comma-separated glob patterns to exclude from scanning (e.g., tests,test_*,*_test.py,migrations)",
    )
    scan_parser.add_argument(
        "--include-tests", action="store_true",
        help="Scan non-production trees (tests/, docs/, demos/, examples/, samples/, cookbook/, benchmarks/, tutorials/, migrations/) and test/demo filenames (test_*.py, *_test.py, conftest.py, demo_*.py, *_mock.py) too, and lift clean-default report floors. Directory walks "
             "prune those trees before descending by default, which is where fixtures and samples "
             "live -- and also where a hardcoded secret is classically committed, so use this flag "
             "for a full-coverage sweep. A file or directory named on the command line is always "
             "scanned in full, with or without it.",
    )
    scan_parser.add_argument(
        "--skip-non-production", action="store_true",
        help="Accepted for compatibility with scripts written before skipping became the default; "
             "it now asks for what already happens and changes nothing.",
    )
    scan_parser.add_argument(
        "--parser", choices=PARSER_MODES, default=DEFAULT_PARSER_MODE,
        help="Which reader builds the ASTs. 'hybrid' (default) = native ast.parse, with the "
             "tree-sitter rescue shield only on a file that raises SyntaxError; 'treesitter' = the "
             "tolerant tree-sitter CST reader for every file, single-process, CPython still catches "
             "what it declines; 'ast' = native ast.parse and the block-level sweep, tree-sitter "
             "never invoked",
    )
    scan_parser.add_argument(
        "--audit-all", action="store_true", default=False,
        help="Emit speculative POTENTIAL findings and non-actionable IaC notes",
    )
    scan_parser.add_argument(
        "--include-hygiene", action="store_true", default=False,
        help="Show hygiene/audit-tier findings (CSRF, SRI, cookie configuration, weak hash, "
             "diagnostic exposure, unbounded allocation, insecure umask/UUID1, mutable default) "
             "that the clean default report holds back. Detection is unchanged",
    )
    scan_parser.add_argument(
        "--include-unreachable", action="store_true", default=False,
        help="Lift the dormant dependency reachability block (UNREACHABLE_MANIFEST_ONLY) in clean-default "
             "mode. Confidence floor stays high; pass --min-confidence low or --all for LOW-confidence dormant advisories",
    )
    scan_parser.add_argument(
        "--include-vendor", action="store_true", default=False,
        help="Scan vendor/, _vendor/, third_party/ and *_pb2.py too. A directory walk prunes those "
             "vendored/auto-generated trees by default; a path named on the command line is always "
             "scanned in full",
    )
    scan_parser.add_argument(
        "--min-severity", choices=("low", "medium", "high", "critical"), default=None,
        help="Only show findings at or above this severity. Default: the clean default report starts "
             "at medium (LOW held back); naming a level keeps clean-default active for other dimensions. Detection is unchanged",
    )
    scan_parser.add_argument(
        "--all", action="store_true", default=False,
        help="Full audit: --include-hygiene --include-tests --include-vendor --include-unreachable "
             "--min-severity low --min-confidence low. Restores the complete emission set across "
             "terminal, JSON and SARIF",
    )
    scan_parser.add_argument(
        "--no-cache", dest="no_cache", action="store_true", default=False,
        help="Disable the deterministic SQLite scan cache (scan_cache.db) for this run",
    )
    scan_parser.add_argument(
        "--clear-cache", dest="clear_cache", action="store_true", default=False,
        help="Clear the deterministic SQLite scan cache (scan_cache.db) before scanning",
    )
    compare_parser = commands.add_parser("compare", help="Compare TimeCodeSecurity findings with Semgrep or Bandit")
    compare_parser.add_argument("path", type=Path, help="Python file or directory to compare")
    compare_parser.add_argument("--vs", choices=("semgrep", "bandit"), default="semgrep", help="Competitor scanner (default: semgrep)")
    compare_parser.add_argument("--tolerance", type=int, default=5, help="Maximum line distance for a match (default: 5)")
    compare_parser.add_argument("--output-json", metavar="REPORT_PATH", help="Write detailed comparison report as JSON")
    guide_parser = commands.add_parser("guide", help="Print the TimeCodeSecurity CLI & policy guide")
    guide_parser.add_argument("--section", default=None, help="Filter guide by section keyword (e.g. baseline, gate, policy, flags, examples)")
    update_db_parser = commands.add_parser(
        "update-db",
        help="Download latest PyPI CVE advisories from OSV into local offline cache",
    )
    update_db_parser.add_argument("--status", action="store_true", help="Show local CVE cache status without network access")
    update_db_parser.add_argument("--clear", action="store_true", help="Remove local CVE cache and use built-in offline snapshot")
    args = parser.parse_args(argv)
    args._yaml_policy_keys = ()
    if getattr(args, "all", False):
        # CLI --all is the strongest explicit signal: it overrides any `.tcs.yaml` policy and keeps
        # the byte-identical full expansion below.
        args.audit_all = True
        args.include_hygiene = True
        args.include_tests = True
        args.include_vendor = True
        args.include_unreachable = True
        args.min_severity = "low"
        args.min_confidence = "low"
    if args.command == "update-db":
        from scanners.cve_index import clear_local_db, get_db_status, update_local_db
        if getattr(args, "clear", False):
            removed = clear_local_db()
            print("[SUC] Removed local CVE cache; reverted to built-in offline snapshot." if removed else "[INF] No local CVE cache to remove.")
            return 0
        if getattr(args, "status", False):
            st = get_db_status()
            if st["mode"] == "hybrid":
                print(f"[INF] SCA DB: built-in ({st['builtin_advisories']} advisories) + local OSV cache ({st['cache_advisories']} advisories across {st['cache_packages']} packages, updated {st['updated_at']})")
                print(f"[INF] Cache path: {st['cache_path']}")
            else:
                print(f"[INF] SCA DB: built-in offline snapshot ({st['builtin_advisories']} advisories across {st['builtin_packages']} packages)")
                print("[INF] Run 'timecs update-db' to download latest OSV PyPI advisories.")
            return 0
        print("[INF] Downloading latest PyPI advisories from OSV (offline scan stays default)...")
        try:
            st = update_local_db()
            print(f"[SUC] Local SCA DB updated ({st['updated_at']}): {st['cache_advisories']} advisories across {st['cache_packages']} PyPI packages.")
            print(f"[INF] Saved to: {st['cache_path']}")
            return 0
        except Exception as exc:
            print(f"[ERR] Failed to update local SCA DB: {exc}", file=sys.stderr)
            return 1
    if args.command == "guide":
        import importlib.metadata as _im
        _gp = Path(__file__).resolve().parent / 'INSTRUCTIONS_OF_TIMECS.md'
        try:
            _gt = _gp.read_text(encoding='utf-8') if _gp.is_file() else (_im.metadata('timecs').get_payload() or '')
        except Exception:
            _gt = ''
        if not _gt.strip():
            print('Guide unavailable.', file=sys.stderr)
            return 2
        _sec = (getattr(args, 'section', None) or '').strip().lower()
        if _sec:
            _parts = ('\n' + _gt).split('\n## ')[1:]
            _hits = ['## ' + p for p in _parts if _sec in p.splitlines()[0].lower()]
            if not _hits:
                _avail = ', '.join(p.splitlines()[0].strip() for p in _parts)
                print(f'Unknown guide section {args.section!r}. Available: {_avail}', file=sys.stderr)
                return 2
            print('\n\n'.join(_hits).strip())
        else:
            print(_gt.strip())
        return 0
    if args.command == "scan":
        try:
            if not getattr(args, "all", False):
                _apply_yaml_policy(args)
            _show_prof = getattr(args, "verbose", False) or os.environ.get("TIMECS_PROFILE", "").strip().lower() in ("1", "true", "yes")
            _orig_stderr = sys.stderr
            if not _show_prof:
                sys.stderr = _QuietProfileStderr(_orig_stderr)
            try:
                rc = _scan(args)
            finally:
                sys.stderr = _orig_stderr
            _maybe_notify_update(args)
            return rc
        except Exception as exc:
            # Anything unhandled is an internal error: emit the fallback artefacts and
            # exit 2 instead of dying on a traceback with an empty report.
            traceback.print_exc()
            return _scan_failure(args, exc)
    if args.tolerance < 0:
        parser.error("--tolerance must be zero or greater")
    return _compare(args)


class _QuietProfileStderr:
    """Suppress internal [PROFILE] and [COLLECTOR-LIVE] lines unless --verbose is set."""
    def __init__(self, wrapped):
        self._wrapped = wrapped
        self._skip_nl = False

    def write(self, s):
        if not s:
            return 0
        if self._skip_nl and s == "\n":
            self._skip_nl = False
            return len(s)
        if "TimeCodeSecurity [PROFILE]" in s or "TimeCodeSecurity [COLLECTOR-LIVE]" in s:
            self._skip_nl = not s.endswith("\n")
            return len(s)
        self._skip_nl = False
        return self._wrapped.write(s)

    def flush(self):
        return self._wrapped.flush()

    def __getattr__(self, name):
        return getattr(self._wrapped, name)


def _parse_ver_tuple(ver_str: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", str(ver_str or ""))
    return tuple(int(x) for x in nums[:4]) if nums else (0,)


def _maybe_notify_update(args=None, *, _force_tty: bool = False, _current_ver: str | None = None) -> None:
    """Print a 1-line PyPI update notice to stderr (24h cached, 1s timeout, CI/JSON/offline safe)."""
    try:
        if os.environ.get("TIMECS_NO_UPDATE_CHECK", "").strip().lower() in ("1", "true", "yes"):
            return
        if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
            return
        if args is not None and getattr(args, "format", None) in ("json", "sarif"):
            return
        if not _force_tty and not getattr(sys.stderr, "isatty", lambda: False)():
            return

        if _current_ver is None:
            import importlib.metadata as _im
            try:
                _current_ver = _im.version("timecs")
            except Exception:
                return

        cache_path = Path.home() / ".timecs_update_cache.json"
        now = time.time()
        latest_ver = None

        try:
            if cache_path.is_file():
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(cached, dict) and (now - float(cached.get("checked_at", 0))) < 86400:
                    latest_ver = str(cached.get("latest") or "").strip() or None
        except Exception:
            pass

        if latest_ver is None:
            import urllib.request
            req = urllib.request.Request(
                "https://pypi.org/pypi/timecs/json",
                headers={"User-Agent": f"timecs/{_current_ver}"},
            )
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            latest_ver = str((data.get("info") or {}).get("version") or "").strip() or None
            if latest_ver:
                try:
                    cache_path.write_text(
                        json.dumps({"checked_at": now, "latest": latest_ver}),
                        encoding="utf-8",
                    )
                except Exception:
                    pass

        if latest_ver and _parse_ver_tuple(latest_ver) > _parse_ver_tuple(_current_ver):
            print(
                f"\n[INF] New timecs version available: {_current_ver} -> {latest_ver}  "
                f"(run: pip install -U timecs)",
                file=sys.stderr,
            )
    except Exception:
        return


if __name__ == "__main__":
    sys.exit(main())
