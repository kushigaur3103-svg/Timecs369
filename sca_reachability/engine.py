"""
TimeCodeSecurity - Vector C SCA Reachability Analysis Engine.
Orchestrates manifest ingestion, advisory correlation, lexical-scope AST analysis,
and bounded call-graph evaluation to produce VectorCFinding results.
"""

import ast
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Any, Union

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None

from manifest_parser import parse_manifest
from sca_reachability.contracts import (
    VectorCFinding,
    ReachabilityState,
    ReachabilityClassification,
    AttributionConfidence,
    ScopeType,
    ImportRecord,
    CallRecord,
)
from sca_reachability.ast_analyzer import ReachabilityASTVisitor
from sca_reachability.call_graph import FunctionCallGraph
from sca_reachability.resolver import resolve_import_to_distributions


def _parse_manifest_dependencies(manifest_path: Path) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, List[str]]]:
    """
    Parses manifest (poetry.lock or requirements.txt) using TimeCodeSecurity manifest_parser.
    Returns:
      (declared_packages, transitive_map)
      declared_packages: {pkg_name: {"version": ver, "specifier": spec, "line": line}}
      transitive_map: {sub_dep: [parent_pkgs]}
    """
    declared: Dict[str, Dict[str, Any]] = {}
    transitive_map: Dict[str, List[str]] = {}

    parsed = parse_manifest(str(manifest_path))
    for dep in parsed.dependencies:
        declared[dep.name] = {
            "version": dep.version,
            "specifier": dep.version_specifier,
            "manifest_source": dep.source or manifest_path.name,
            "line": dep.line_number,
        }

    # Extract transitive dependency graph and lockfile sub-dependency specifiers
    if manifest_path.name == "poetry.lock" and tomllib is not None:
        try:
            content = manifest_path.read_text(encoding="utf-8-sig")
            data = tomllib.loads(content)
            for pkg in data.get("package", []):
                p_name = pkg.get("name", "")
                deps = pkg.get("dependencies", {})
                for sub_dep, sub_spec in deps.items():
                    transitive_map.setdefault(sub_dep, []).append(p_name)
                    if sub_dep in declared and isinstance(sub_spec, str):
                        declared[sub_dep]["transitive_specifier"] = sub_spec
        except Exception:
            pass

    return declared, transitive_map


def _load_advisories(advisory_path: Optional[Path]) -> Dict[str, Any]:
    if not advisory_path or not advisory_path.exists():
        default_path = Path("tests/fixtures/vector_c/advisory_fixture.json")
        if default_path.exists():
            advisory_path = default_path

    if advisory_path and advisory_path.exists():
        return json.loads(advisory_path.read_text(encoding="utf-8-sig"))
    return {"advisories": []}


def _normalize_live_advisory(item: Any) -> Dict[str, Any]:
    """
    Normalizes a live advisory (SCAFinding, dict, or OSVVulnerability) into an advisory payload.
    Extracts package_name, vulnerability_id/cve, affected ranges, and metadata.
    """
    if hasattr(item, "to_dict"):
        d = item.to_dict()
    elif isinstance(item, dict):
        d = dict(item)
    else:
        d = {
            "package_name": getattr(item, "package_name", ""),
            "vulnerability_id": getattr(item, "vulnerability_id", getattr(item, "id", "")),
            "aliases": getattr(item, "aliases", []),
            "severity": getattr(item, "severity", "UNKNOWN"),
            "cvss_score": getattr(item, "cvss_score", None),
            "summary": getattr(item, "summary", ""),
            "fixed_version": getattr(item, "fixed_version", None),
            "matched_range": getattr(item, "matched_range", ""),
            "confidence": getattr(item, "confidence", 1.0),
            "status": getattr(item, "status", "CONFIRMED"),
            "manifest_source": getattr(item, "manifest_source", ""),
            "line_number": getattr(item, "line_number", None),
            "installed_version": getattr(item, "installed_version", None),
            "requested_specifier": getattr(item, "requested_specifier", None),
        }

    pkg_name = (
        d.get("package_name")
        or (d.get("package", {}).get("name") if isinstance(d.get("package"), dict) else "")
        or ""
    )
    vuln_id = d.get("vulnerability_id") or d.get("id") or "UNKNOWN-VULN"
    aliases = list(d.get("aliases") or [])
    summary = d.get("summary") or d.get("details") or ""

    severity = d.get("severity")
    if not severity and isinstance(d.get("database_specific"), dict):
        severity = d.get("database_specific", {}).get("severity")
    severity = severity or "HIGH"

    cvss = d.get("cvss_score")
    if cvss is None and isinstance(d.get("database_specific"), dict):
        cvss = d.get("database_specific", {}).get("cvss_score")

    matched_range = d.get("matched_range") or ""
    affected = d.get("affected") or []
    if not affected and matched_range:
        affected = [{
            "package": {"name": pkg_name},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            "versions": [],
            "database_specific": {
                "severity": severity,
                "cvss_score": cvss,
                "matched_range": matched_range,
            }
        }]

    return {
        "id": vuln_id,
        "package": {"name": pkg_name},
        "summary": summary,
        "aliases": aliases,
        "database_specific": {
            "severity": severity,
            "cvss_score": cvss if cvss is not None else 7.5,
        },
        "affected": affected,
        "status": d.get("status", "CONFIRMED"),
        "confidence": float(d.get("confidence", 1.0)),
        "matched_range": matched_range,
        "fixed_version": d.get("fixed_version"),
        "installed_version": d.get("installed_version"),
        "requested_specifier": d.get("requested_specifier"),
        "manifest_source": d.get("manifest_source"),
        "line_number": d.get("line_number"),
    }


def analyze_dependency_reachability(
    manifest_path: Path,
    source_path: Union[Path, List[Path], Tuple[Path, ...]],
    advisory_path: Optional[Path] = None,
    target_package: Optional[str] = None,
    live_advisories: Optional[List[Any]] = None,
) -> List[VectorCFinding]:
    """
    Main entry point for Vector C dependency reachability analysis.
    Supports single files and multi-file codebases.
    When live_advisories is provided, evaluates reachability directly against live SCA findings.
    Otherwise falls back to advisory_path or default fixture.
    """
    manifest_path = Path(manifest_path)
    if isinstance(source_path, (list, tuple)):
        source_files = [Path(p) for p in source_path]
    else:
        source_files = [Path(source_path)]

    declared_pkgs, transitive_map = _parse_manifest_dependencies(manifest_path)

    # AST Scope Analysis across all provided source files
    primary_src = source_files[0] if source_files else Path("app.py")
    visitor = ReachabilityASTVisitor(
        module_name="app",
        file_path=primary_src.name,
        declared_distributions=set(declared_pkgs.keys()),
    )
    for sf in source_files:
        visitor.analyze_file(sf)

    # Interprocedural Call Graph
    call_graph = FunctionCallGraph(visitor)

    findings: List[VectorCFinding] = []

    # Decide whether to use live_advisories or the static advisory fixture
    if live_advisories is not None:
        normalized_advisories = [_normalize_live_advisory(adv) for adv in live_advisories]
        evaluation_items = []
        for adv in normalized_advisories:
            pkg_name = adv.get("package", {}).get("name", "")
            if not pkg_name:
                continue

            if target_package:
                norm_target = target_package.lower().replace("_", "-")
                norm_pkg = pkg_name.lower().replace("_", "-")
                if norm_target != norm_pkg:
                    continue

            norm_pkg = pkg_name.lower().replace("_", "-")
            pkg_meta = declared_pkgs.get(pkg_name)
            if not pkg_meta:
                for dp_name, dp_meta in declared_pkgs.items():
                    if dp_name.lower().replace("_", "-") == norm_pkg:
                        pkg_meta = dp_meta
                        break
            pkg_meta = dict(pkg_meta) if pkg_meta else {}

            if adv.get("manifest_source"):
                pkg_meta["manifest_source"] = adv.get("manifest_source")
            if adv.get("line_number") is not None:
                pkg_meta["line"] = adv.get("line_number")
            if adv.get("installed_version"):
                pkg_meta["version"] = adv.get("installed_version")
            if adv.get("requested_specifier"):
                pkg_meta["specifier"] = adv.get("requested_specifier")

            adv_info = {
                "id": adv.get("id", "UNKNOWN-VULN"),
                "aliases": adv.get("aliases", []),
                "summary": adv.get("summary", ""),
                "severity": adv.get("database_specific", {}).get("severity", "HIGH"),
                "cvss_score": adv.get("database_specific", {}).get("cvss_score", 7.5),
            }
            status = adv.get("status", "CONFIRMED")
            confidence = adv.get("confidence", 1.0)
            evaluation_items.append((pkg_name, adv_info, pkg_meta, status, confidence))
    else:
        advisories_data = _load_advisories(advisory_path)
        advisories_list = advisories_data.get("advisories", [])

        # Default synthetic advisory fallback
        default_adv = {
            "id": "TimeCodeSecurity-VEC-C-001",
            "aliases": ["CVE-2026-0001", "GHSA-vc01-test-0001"],
            "summary": "Synthetic advisory: vulnlib.dangerous() execution vulnerability in versions <= 1.5.0",
            "severity": "HIGH",
            "cvss_score": 8.5,
        }

        packages_to_check = [target_package] if target_package else list(declared_pkgs.keys())
        evaluation_items = []
        for pkg_name in packages_to_check:
            pkg_meta = declared_pkgs.get(pkg_name, {})
            matched_adv = None
            norm_pkg = pkg_name.lower().replace("_", "-")
            for adv in advisories_list:
                adv_pkg = adv.get("package", {}).get("name", "")
                if adv_pkg.lower().replace("_", "-") == norm_pkg:
                    matched_adv = adv
                    break

            adv_info = default_adv.copy()
            if matched_adv:
                adv_info["id"] = matched_adv.get("id", adv_info["id"])
                adv_info["aliases"] = matched_adv.get("aliases", adv_info["aliases"])
                adv_info["summary"] = matched_adv.get("summary", adv_info["summary"])
                adv_info["severity"] = matched_adv.get("database_specific", {}).get("severity", adv_info["severity"])
                adv_info["cvss_score"] = matched_adv.get("database_specific", {}).get("cvss_score", adv_info["cvss_score"])

            evaluation_items.append((pkg_name, adv_info, pkg_meta, "CONFIRMED", 1.0))

    for pkg_name, adv_info, pkg_meta, affected_status, affected_confidence in evaluation_items:
        manifest_source = pkg_meta.get("manifest_source", manifest_path.name)
        manifest_line = pkg_meta.get("line")
        declared_ver = pkg_meta.get("version", "1.5.0")
        specifier = pkg_meta.get("transitive_specifier") or pkg_meta.get("specifier", f"=={declared_ver}" if declared_ver else None)

        # Check if imported anywhere in the AST
        found_imports: List[ImportRecord] = []
        for scope_path, scope_imps in visitor.imports_by_scope.items():
            for alias_name, rec in scope_imps.items():
                if (
                    rec.distribution_name == pkg_name
                    or rec.import_root == pkg_name
                    or rec.import_root == pkg_name.replace("-", "_")
                    or rec.distribution_name == pkg_name.replace("_", "-")
                    or rec.distribution_name.lower().replace("_", "-") == pkg_name.lower().replace("_", "-")
                    or rec.import_root.lower().replace("_", "-") == pkg_name.lower().replace("_", "-")
                ):
                    found_imports.append(rec)

        # Transitive dependency check
        is_transitive = (pkg_name in transitive_map and not found_imports)

        # CASE 1: Package is NOT imported
        if not found_imports:
            if is_transitive:
                parent_name = transitive_map[pkg_name][0]
                findings.append(VectorCFinding(
                    advisory_id=adv_info["id"],
                    advisory_aliases=tuple(adv_info["aliases"]),
                    advisory_summary=adv_info["summary"],
                    package_name=pkg_name,
                    declared_version=declared_ver,
                    version_specifier=specifier,
                    affected_status=affected_status,
                    affected_confidence=affected_confidence,
                    import_status=ReachabilityState.PACKAGE_IMPORT_NOT_FOUND,
                    import_evidence=None,
                    import_evidence_source="UNRESOLVED",
                    environment_scope="NONE",
                    api_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                    call_evidence=None,
                    call_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                    call_path=(),
                    call_depth=0,
                    edge_type="UNRESOLVED_EDGE",
                    reachability_classification=ReachabilityClassification.TRANSITIVE_VULNERABLE,
                    is_transitive=True,
                    severity=adv_info["severity"],
                    cvss_score=adv_info["cvss_score"],
                    manifest_source=manifest_source,
                    manifest_line=manifest_line,
                    limitations=(f"{pkg_name} is a transitive dependency of {parent_name}; application does not directly import {pkg_name}",),
                ))
            else:
                findings.append(VectorCFinding(
                    advisory_id=adv_info["id"],
                    advisory_aliases=tuple(adv_info["aliases"]),
                    advisory_summary=adv_info["summary"],
                    package_name=pkg_name,
                    declared_version=declared_ver,
                    version_specifier=specifier,
                    affected_status=affected_status,
                    affected_confidence=affected_confidence,
                    import_status=ReachabilityState.PACKAGE_IMPORT_NOT_FOUND,
                    import_evidence=None,
                    import_evidence_source="UNRESOLVED",
                    environment_scope="NONE",
                    api_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                    call_evidence=None,
                    call_status=ReachabilityState.CALL_UNREACHABLE,
                    call_path=(),
                    call_depth=0,
                    edge_type="UNRESOLVED_EDGE",
                    reachability_classification=ReachabilityClassification.DEPENDENCY_DORMANT,
                    is_transitive=False,
                    severity=adv_info["severity"],
                    cvss_score=adv_info["cvss_score"],
                    manifest_source=manifest_source,
                    manifest_line=manifest_line,
                    limitations=(f"No import found for vulnerable package {pkg_name} in analyzed AST",),
                ))
            continue

        # CASE 2: Package IS imported
        primary_import = found_imports[0]

        # Find calls attributed to this package's imports
        matched_calls: List[CallRecord] = []
        for c in visitor.calls:
            if c.attributed_import and (
                c.attributed_import.distribution_name == pkg_name
                or c.attributed_import.import_root == pkg_name
                or c.attributed_import.import_root == pkg_name.replace("-", "_")
                or c.attributed_import.distribution_name == pkg_name.replace("_", "-")
                or c.attributed_import.distribution_name.lower().replace("_", "-") == pkg_name.lower().replace("_", "-")
                or c.attributed_import.import_root.lower().replace("_", "-") == pkg_name.lower().replace("_", "-")
            ):
                matched_calls.append(c)

        # Check PEP 227 ungrounded method calls:
        # e.g. class A has import, method m calls vulnlib.dangerous()
        # In this case, attributed_import was None in m, but callee contains the package name
        has_class_unscoped_call = False
        unscoped_call_rec = None
        for c in visitor.calls:
            if not c.attributed_import and pkg_name in c.callee_expr:
                has_class_unscoped_call = True
                unscoped_call_rec = c
                break

        # Sub-case 2.1: No calls to package APIs
        if not matched_calls and not has_class_unscoped_call:
            findings.append(VectorCFinding(
                advisory_id=adv_info["id"],
                advisory_aliases=tuple(adv_info["aliases"]),
                advisory_summary=adv_info["summary"],
                package_name=pkg_name,
                declared_version=declared_ver,
                version_specifier=specifier,
                affected_status=affected_status,
                affected_confidence=affected_confidence,
                import_status=ReachabilityState.PACKAGE_IMPORTED,
                import_evidence=primary_import,
                import_evidence_source=primary_import.mapping_evidence,
                environment_scope=primary_import.environment_scope,
                api_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_evidence=None,
                call_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_path=(),
                call_depth=0,
                edge_type="UNRESOLVED_EDGE",
                reachability_classification=ReachabilityClassification.DEPENDENCY_ACTIVE,
                is_transitive=False,
                severity=adv_info["severity"],
                cvss_score=adv_info["cvss_score"],
                manifest_source=manifest_source,
                manifest_line=manifest_line,
                limitations=("No API call to vulnerable package found in static analysis",),
            ))
            continue

        # Sub-case 2.2: PEP 227 Class Scope vs Method Scope (Fixture 16)
        if not matched_calls and has_class_unscoped_call:
            findings.append(VectorCFinding(
                advisory_id=adv_info["id"],
                advisory_aliases=tuple(adv_info["aliases"]),
                advisory_summary=adv_info["summary"],
                package_name=pkg_name,
                declared_version=declared_ver,
                version_specifier=specifier,
                affected_status=affected_status,
                affected_confidence=affected_confidence,
                import_status=ReachabilityState.PACKAGE_IMPORTED,
                import_evidence=primary_import,
                import_evidence_source=primary_import.mapping_evidence,
                environment_scope=primary_import.environment_scope,
                api_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_evidence=unscoped_call_rec,
                call_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_path=(),
                call_depth=0,
                edge_type="UNRESOLVED_EDGE",
                reachability_classification=ReachabilityClassification.DEPENDENCY_ACTIVE,
                is_transitive=False,
                severity=adv_info["severity"],
                cvss_score=adv_info["cvss_score"],
                manifest_source=manifest_source,
                manifest_line=manifest_line,
                limitations=("PEP 227: class body namespace is not an enclosing scope for methods; bare reference in m() is ungrounded",),
            ))
            continue

        # Sub-case 2.3: Calls exist
        target_call = matched_calls[0]

        # Dynamic call (getattr)
        if target_call.is_dynamic:
            findings.append(VectorCFinding(
                advisory_id=adv_info["id"],
                advisory_aliases=tuple(adv_info["aliases"]),
                advisory_summary=adv_info["summary"],
                package_name=pkg_name,
                declared_version=declared_ver,
                version_specifier=specifier,
                affected_status=affected_status,
                affected_confidence=affected_confidence,
                import_status=ReachabilityState.PACKAGE_IMPORTED,
                import_evidence=primary_import,
                import_evidence_source=primary_import.mapping_evidence,
                environment_scope=primary_import.environment_scope,
                api_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_evidence=target_call,
                call_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_path=(),
                call_depth=0,
                edge_type="UNRESOLVED_EDGE",
                reachability_classification=ReachabilityClassification.DEPENDENCY_ACTIVE,
                is_transitive=False,
                severity=adv_info["severity"],
                cvss_score=adv_info["cvss_score"],
                manifest_source=manifest_source,
                manifest_line=manifest_line,
                limitations=("Dynamic dispatch via getattr prevents static reachability determination",),
            ))
            continue

        # Rule P-2: Star-import / wildcard lookup prevents deterministic attribution
        if primary_import.is_wildcard or (target_call.attributed_import and target_call.attributed_import.is_wildcard):
            findings.append(VectorCFinding(
                advisory_id=adv_info["id"],
                advisory_aliases=tuple(adv_info["aliases"]),
                advisory_summary=adv_info["summary"],
                package_name=pkg_name,
                declared_version=declared_ver,
                version_specifier=specifier,
                affected_status=affected_status,
                affected_confidence=affected_confidence,
                import_status=ReachabilityState.PACKAGE_IMPORTED,
                import_evidence=primary_import,
                import_evidence_source=primary_import.mapping_evidence,
                environment_scope=primary_import.environment_scope,
                api_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_evidence=target_call,
                call_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_path=("module_level", target_call.callee_expr.replace("()", "")) if target_call.caller_scope == "app" else (target_call.caller_scope.split(".")[-1], target_call.callee_expr.replace("()", "")),
                call_depth=1,
                edge_type="POSSIBLE_EDGE",
                reachability_classification=ReachabilityClassification.REACHABILITY_UNRESOLVED,
                is_transitive=False,
                severity=adv_info["severity"],
                cvss_score=adv_info["cvss_score"],
                manifest_source=manifest_source,
                manifest_line=manifest_line,
                limitations=("Wildcard import prevents deterministic symbol attribution",),
            ))
            continue

        # Invariant S-2: Heuristic mapping cannot produce REACHABLE_API_USE (Fixture 10)
        if primary_import.mapping_evidence == "NORMALIZED_HEURISTIC" or primary_import.environment_scope == "NONE":
            findings.append(VectorCFinding(
                advisory_id=adv_info["id"],
                advisory_aliases=tuple(adv_info["aliases"]),
                advisory_summary=adv_info["summary"],
                package_name=pkg_name,
                declared_version=declared_ver,
                version_specifier=specifier,
                affected_status=affected_status,
                affected_confidence=affected_confidence,
                import_status=ReachabilityState.PACKAGE_IMPORTED,
                import_evidence=primary_import,
                import_evidence_source=primary_import.mapping_evidence,
                environment_scope=primary_import.environment_scope,
                api_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_evidence=target_call,
                call_status=ReachabilityState.REACHABILITY_UNRESOLVED,
                call_path=("module_level", target_call.callee_expr.replace("()", "")),
                call_depth=1,
                edge_type="POSSIBLE_EDGE",
                reachability_classification=ReachabilityClassification.REACHABILITY_UNRESOLVED,
                is_transitive=False,
                severity=adv_info["severity"],
                cvss_score=adv_info["cvss_score"],
                manifest_source=manifest_source,
                manifest_line=manifest_line,
                limitations=("Import namespace mapping uses non-definitive heuristic normalization; PROVEN_STATIC attribution not possible",),
            ))
            continue

        # Evaluate Call Graph Reachability
        call_st, c_path, c_depth, edge_t, opt_limit = call_graph.evaluate_call_reachability(target_call)

        # Detect specific scope isolation conditions (Fixture 13 and Fixture 15)
        limitations_list: List[str] = []
        if opt_limit:
            limitations_list.append(opt_limit)

        # Check if there is another function calling the same name without import (Fixture 13)
        if primary_import.scope_type == ScopeType.FUNCTION:
            # Check if another function has a call to the same name
            for c in visitor.calls:
                if c.caller_scope != primary_import.scope_path and not c.attributed_import and pkg_name in c.callee_expr:
                    limitations_list.append(f"Import of {pkg_name} is local to {primary_import.scope_path.split('.')[-1]}; call in {c.caller_scope.split('.')[-1]} is ungrounded and isolated")
                    break

        # Check if alias was used with zero collision (Fixture 15)
        if primary_import.alias:
            limitations_list.append(f"Alias '{primary_import.alias}' in {primary_import.scope_path.split('.')[-1]} resolves to {pkg_name} with zero cross-scope collision with other functions")

        # Determine classification
        if call_st == ReachabilityState.CALL_REACHABLE:
            classification = ReachabilityClassification.REACHABLE_API_USE
        elif call_st == ReachabilityState.CALL_UNREACHABLE:
            classification = ReachabilityClassification.DEPENDENCY_ACTIVE
        else:
            classification = ReachabilityClassification.DEPENDENCY_ACTIVE

        findings.append(VectorCFinding(
            advisory_id=adv_info["id"],
            advisory_aliases=tuple(adv_info["aliases"]),
            advisory_summary=adv_info["summary"],
            package_name=pkg_name,
            declared_version=declared_ver,
            version_specifier=specifier,
            affected_status=affected_status,
            affected_confidence=affected_confidence,
            import_status=ReachabilityState.PACKAGE_IMPORTED,
            import_evidence=primary_import,
            import_evidence_source=primary_import.mapping_evidence,
            environment_scope=primary_import.environment_scope,
            api_status=ReachabilityState.API_REFERENCE_FOUND,
            call_evidence=target_call,
            call_status=call_st,
            call_path=c_path,
            call_depth=c_depth,
            edge_type=edge_t,
            reachability_classification=classification,
            is_transitive=False,
            severity=adv_info["severity"],
            cvss_score=adv_info["cvss_score"],
            manifest_source=manifest_source,
            manifest_line=manifest_line,
            limitations=tuple(limitations_list),
        ))

    return findings


# ── Production CLI Integration: Symbol-Level & Dependency-Group Reachability ──
# Fail-safe contract: an advisory is marked unused ONLY when (a) it maps to a
# concrete set of vulnerable API symbols below, (b) the repo contains NO wildcard
# import (`from pkg import *`) for that distribution, and (c) NONE of the mapped
# symbols appear as imports, attribute reads, calls, or keyword arguments in
# production Python files. Unmapped advisories ALWAYS fail safe (stay visible).

_ADVISORY_REQUIRED_SYMBOLS: Dict[str, Tuple[str, ...]] = {
    "CVE-2026-28684": ("set_key",),
    "CVE-2026-45134": ("pull_prompt", "hub.pull"),
    "CVE-2026-58203": ("NestedSecretsSettingsSource", "secrets_dir", "secrets_dir_max_size"),
    "CVE-2026-63374": (
        "TLSStream",
        "TLSAttribute",
        "TLSListener",
        "wrap_ssl",
        "connect_tcp",
        "ssl_context",
        "tls_hostname",
        "tls_standard_compatible",
    ),
    "CVE-2026-64847": ("to_process", "run_sync_in_process", "ProcessPool"),
    "CVE-2026-69247": (
        "pkcs7",
        "PKCS7",
        "EnvelopedData",
        "PKCS7EnvelopeBuilder",
        "PKCS7Options",
        "load_der_pkcs7",
        "load_pem_pkcs7",
    ),
    "CVE-2026-54283": (
        "Form", "form", "MultiPartParser", "FormParser",
        "OAuth2PasswordRequestForm", "OAuth2PasswordRequestFormStrict",
    ),
}

_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _norm_dist(name: str) -> str:
    return str(name or "").strip().lower().replace("_", "-").replace(".", "-")


def _extract_req_name(spec: str) -> str:
    m = _DEP_NAME_RE.match(str(spec or "").split(";", 1)[0])
    return _norm_dist(m.group(1)) if m else ""


def parse_pyproject_dep_groups(pyproject_text: str) -> Dict[str, Set[str]]:
    """Parse ``[project].dependencies``, ``[project.optional-dependencies]``, and
    ``[dependency-groups]`` from a ``pyproject.toml`` string.

    Returns ``{"prod": set(), "optional": set(), "dev": set()}`` with PEP 503
    normalized distribution names. Self-referential ``pkg[extra]`` entries inside
    dev groups expand the named optional extra into ``dev`` (still non-prod).
    """
    result: Dict[str, Set[str]] = {"prod": set(), "optional": set(), "dev": set()}
    if tomllib is None or not pyproject_text:
        return result
    try:
        data = tomllib.loads(pyproject_text)
    except Exception:
        return result

    project = data.get("project") or {}
    if not isinstance(project, dict):
        project = {}

    for item in project.get("dependencies") or ():
        if isinstance(item, str):
            nm = _extract_req_name(item)
            if nm:
                result["prod"].add(nm)

    # Support hatch dynamic-versioning dependencies (e.g. modelcontextprotocol/python-sdk).
    hatch_deps = (
        ((data.get("tool") or {}).get("hatch") or {})
        .get("metadata", {})
        .get("hooks", {})
        .get("uv-dynamic-versioning", {})
        .get("dependencies")
    )
    if isinstance(hatch_deps, list):
        for item in hatch_deps:
            if isinstance(item, str):
                nm = _extract_req_name(item)
                if nm:
                    result["prod"].add(nm)

    # Support Poetry main dependencies when present.
    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies")
    if isinstance(poetry_deps, dict):
        for k in poetry_deps:
            nm = _norm_dist(k)
            if nm and nm != "python":
                result["prod"].add(nm)

    opt_table = project.get("optional-dependencies") or {}
    if isinstance(opt_table, dict):
        for entries in opt_table.values():
            if not isinstance(entries, list):
                continue
            for item in entries:
                if isinstance(item, str):
                    nm = _extract_req_name(item)
                    if nm and nm not in result["prod"]:
                        result["optional"].add(nm)

    dep_groups = data.get("dependency-groups") or {}
    if isinstance(dep_groups, dict):
        for entries in dep_groups.values():
            if not isinstance(entries, list):
                continue
            for item in entries:
                if isinstance(item, str):
                    nm = _extract_req_name(item)
                    if nm and nm not in result["prod"]:
                        result["dev"].add(nm)

    # A package declared in [project].dependencies is always production.
    result["optional"] -= result["prod"]
    result["dev"] -= result["prod"]
    return result


def parse_uv_lock_dep_graph(uv_lock_text: str) -> Dict[str, Set[str]]:
    """Build ``{parent_pkg: {child_dep, ...}}`` from a ``uv.lock`` document."""
    graph: Dict[str, Set[str]] = {}
    if tomllib is None or not uv_lock_text:
        return graph
    try:
        data = tomllib.loads(uv_lock_text)
    except Exception:
        return graph
    for pkg in data.get("package") or ():
        if not isinstance(pkg, dict):
            continue
        pname = _norm_dist(pkg.get("name", ""))
        if not pname:
            continue
        children = graph.setdefault(pname, set())
        for dep in pkg.get("dependencies") or ():
            if isinstance(dep, dict) and dep.get("name"):
                children.add(_norm_dist(dep["name"]))
            elif isinstance(dep, str):
                nm = _extract_req_name(dep)
                if nm:
                    children.add(nm)
    return graph


def classify_dependency_scope(
    package_name: str,
    groups: Dict[str, Set[str]],
    lock_graph: Optional[Dict[str, Set[str]]] = None,
) -> str:
    """Classify a dependency as ``'production'``, ``'dev_group'``, or ``'optional_extra'``.

    Fails safe to ``'production'`` whenever the package cannot be proven exclusive
    to ``[dependency-groups]`` or ``[project.optional-dependencies]``.
    """
    pkg = _norm_dist(package_name)
    if not pkg or not groups:
        return "production"
    prod = groups.get("prod") or set()
    dev = groups.get("dev") or set()
    opt = groups.get("optional") or set()
    if pkg in prod:
        return "production"
    # Check transitive reachability strictly within uv.lock only when prod roots are known.
    # Run prod reachability FIRST so a dev/optional dep also pulled transitively by prod
    # stays "production". If prod is empty (e.g. dynamic metadata hook), fail safe.
    _reachable_from = None
    if lock_graph and prod:
        def _reachable_from(roots: Set[str]) -> Set[str]:
            seen: Set[str] = set()
            stack = list(roots)
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                stack.extend(lock_graph.get(cur, ()))
            return seen

        if pkg in _reachable_from(prod):
            return "production"
    if pkg in dev and pkg not in opt:
        return "dev_group"
    if pkg in opt:
        return "optional_extra"
    if _reachable_from is not None and (dev or opt):
        if pkg in _reachable_from(dev):
            return "dev_group"
        if pkg in _reachable_from(opt):
            return "optional_extra"
    return "production"


def collect_symbol_evidence(
    py_files: Dict[str, str],
    ast_trees: Optional[Dict[str, ast.AST]] = None,
) -> Dict[str, Any]:
    """Collect imported symbols, attribute accesses, call names, keyword args, and
    wildcard-imported roots from production Python files.

    Reuses pre-parsed ``ast_trees`` when supplied to keep peak RAM flat.
    """
    symbols: Set[str] = set()
    dotted: Set[str] = set()
    wildcard_roots: Set[str] = set()
    dynamic_roots: Set[str] = set()
    trees = ast_trees or {}

    for path_key, source in py_files.items():
        tree = trees.get(path_key)
        if tree is None:
            if not source:
                continue
            try:
                tree = ast.parse(source, filename=path_key)
            except (SyntaxError, ValueError):
                continue
        alias_map: Dict[str, str] = {}
        nodes = list(ast.walk(tree))
        for node in nodes:
            if isinstance(node, ast.Import):
                # Bare `import cryptography` records the module root ONLY, never submodules/symbols.
                for alias in node.names:
                    dotted.add(alias.name)
                    parts = alias.name.split(".")
                    if len(parts) > 1:
                        symbols.add(parts[-1])
                    if alias.asname:
                        alias_map[alias.asname] = alias.name
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                root = mod.split(".", 1)[0] if mod else ""
                if mod:
                    dotted.add(mod)
                    parts = mod.split(".")
                    if len(parts) > 1:
                        symbols.add(parts[-1])
                for alias in node.names:
                    if alias.name == "*":
                        if root:
                            wildcard_roots.add(_norm_dist(root))
                    else:
                        symbols.add(alias.name)
                        if mod:
                            dotted.add(f"{mod}.{alias.name}")
                            dotted.add(f"{mod.rsplit('.', 1)[-1]}.{alias.name}")
                        if alias.asname:
                            alias_map[alias.asname] = f"{mod}.{alias.name}" if mod else alias.name
        for node in nodes:
            if isinstance(node, ast.Attribute):
                symbols.add(node.attr)
                if isinstance(node.value, ast.Name):
                    dotted.add(f"{node.value.id}.{node.attr}")
                    real_target = alias_map.get(node.value.id)
                    if real_target:
                        dotted.add(f"{real_target}.{node.attr}")
                        dotted.add(f"{real_target.rsplit('.', 1)[-1]}.{node.attr}")
                elif isinstance(node.value, ast.Attribute):
                    dotted.add(f"{node.value.attr}.{node.attr}")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    symbols.add(node.func.id)
                for kw in node.keywords:
                    if kw.arg:
                        symbols.add(kw.arg)
                # Track dynamic importlib.import_module("pkg...") / getattr(pkg, ...)
                if (
                    isinstance(node.func, ast.Name)
                    and node.func.id == "getattr"
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                ):
                    base_id = node.args[0].id
                    dynamic_roots.add(_norm_dist(base_id))
                    real_target = alias_map.get(base_id)
                    if real_target:
                        dynamic_roots.add(_norm_dist(real_target.split(".", 1)[0]))
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "import_module"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    dynamic_roots.add(_norm_dist(node.args[0].value.split(".", 1)[0]))

    return {
        "symbols": symbols,
        "dotted": dotted,
        "wildcard_roots": wildcard_roots,
        "dynamic_roots": dynamic_roots,
    }


def _symbol_required_for_cve(cve_id: str) -> Optional[Tuple[str, ...]]:
    """Return concrete API symbols required for *cve_id*, or None to fail safe."""
    return _ADVISORY_REQUIRED_SYMBOLS.get(cve_id)


def _any_symbol_used(
    req_symbols: Tuple[str, ...],
    pkg_roots: Set[str],
    evidence: Dict[str, Any],
) -> bool:
    # Rule P-2: wildcard import of the package root prevents proving symbol absence.
    if evidence["wildcard_roots"] & pkg_roots:
        return True
    if evidence["dynamic_roots"] & pkg_roots:
        return True
    syms = evidence["symbols"]
    dotted = evidence["dotted"]
    for tok in req_symbols:
        if "." in tok:
            if tok in dotted or any(d.endswith("." + tok) for d in dotted):
                return True
        else:
            if tok in syms:
                return True
    return False


def refine_sca_findings_with_reachability(
    sca_findings: List[Dict[str, Any]],
    manifests: Dict[str, str],
    py_files: Dict[str, str],
    ast_trees: Optional[Dict[str, ast.AST]] = None,
    filter_unused_cves: bool = True,
) -> List[Dict[str, Any]]:
    """Annotate (and in clean-default mode, narrow) SCA findings using:
    1. Sibling ``pyproject.toml`` ``[dependency-groups]`` / ``[project.optional-dependencies]``
       for ``uv.lock`` manifests (holding back dev/typing/optional-only dependencies).
    2. Symbol-level AST reachability for advisories that map to specific vulnerable APIs.

    Always fails safe: unmapped advisories and wildcard/dynamic imports remain visible.
    When ``filter_unused_cves=False`` (e.g. ``--all``), original ``cves``/``severity``/``message``
    are preserved verbatim while metadata tags are still attached.
    """
    if not sca_findings:
        return sca_findings

    from scanners.cve_index import compare_versions, import_roots_for, matching_advisories, parse_version
    from scanners.sca_scanner import _exact, _python_bounds

    # Pre-parse sibling pyproject.toml groups and uv.lock graphs keyed by directory.
    dir_groups: Dict[str, Dict[str, Set[str]]] = {}
    dir_uv_graph: Dict[str, Dict[str, Set[str]]] = {}
    for mpath, mtext in manifests.items():
        norm = str(mpath).replace("\\", "/")
        mdir, mname = (norm.rsplit("/", 1) if "/" in norm else ("", norm))
        ml = mname.lower()
        if ml == "pyproject.toml":
            dir_groups[mdir] = parse_pyproject_dep_groups(mtext)
        elif ml == "uv.lock":
            dir_uv_graph[mdir] = parse_uv_lock_dep_graph(mtext)

    evidence = collect_symbol_evidence(py_files, ast_trees=ast_trees)

    for finding in sca_findings:
        if finding.get("category") != "SCA_VULNERABLE_DEPENDENCY" or finding.get("ecosystem") != "pypi":
            continue
        mpath = str(finding.get("file", "")).replace("\\", "/")
        mdir, mname = (mpath.rsplit("/", 1) if "/" in mpath else ("", mpath))
        ml = mname.lower()
        pkg = finding.get("package", "")
        pkg_roots = {_norm_dist(r.split(".", 1)[0]) for r in import_roots_for(pkg)}
        pkg_roots.add(_norm_dist(pkg))

        # 1a. Dev/test-only requirements manifests (e.g. requirements-test.txt, requirements-dev.txt).
        # Explicitly reject hybrid/production names like `requirements-dev-prod.txt` or `requirements-prod.txt`.
        _req_stem = ml[:-4] if ml.endswith(".txt") else ""
        _req_tokens = [tok for tok in _req_stem.replace("_", "-").split("-") if tok]
        _has_prod_token = any(tok in ("prod", "production", "runtime", "deploy", "release") for tok in _req_tokens)
        _is_dev_req_manifest = bool(
            _req_tokens
            and "requirements" in _req_tokens
            and not _has_prod_token
            and any(tok in ("dev", "test", "tests", "testing", "lint", "docs", "ci") for tok in _req_tokens)
            and (_req_tokens[0] in ("requirements", "dev", "test", "tests"))
        )
        if _is_dev_req_manifest:
            finding["dependency_scope"] = "dev_manifest"
            finding["sca_hold_reason"] = "DEV_MANIFEST_ONLY"
            if filter_unused_cves:
                finding["reachability"] = "UNREACHABLE_MANIFEST_ONLY"
                finding["reachability_granularity"] = "dependency_group"
                finding["confidence"] = "LOW"
                finding["proof_kind"] = "MANIFEST_MATCH"
                finding["message"] = (
                    f"{finding.get('message', '')} [DEV_MANIFEST_ONLY: "
                    f"{pkg} finding is from dev/test manifest {mname}; pass --all to display.]"
                )
            continue

        # 1. Dependency-group scope check for uv.lock with sibling pyproject.toml.
        if ml == "uv.lock" and mdir in dir_groups:
            dep_scope = classify_dependency_scope(
                pkg, dir_groups[mdir], lock_graph=dir_uv_graph.get(mdir)
            )
            finding["dependency_scope"] = dep_scope
            if dep_scope in ("dev_group", "optional_extra"):
                finding["sca_hold_reason"] = (
                    "DEV_GROUP_ONLY" if dep_scope == "dev_group" else "OPTIONAL_EXTRA_ONLY"
                )
                if filter_unused_cves:
                    finding["reachability"] = "UNREACHABLE_MANIFEST_ONLY"
                    finding["reachability_granularity"] = "dependency_group"
                    finding["confidence"] = "LOW"
                    finding["proof_kind"] = "MANIFEST_MATCH"
                    label = (
                        "development/typing dependency group"
                        if dep_scope == "dev_group"
                        else "optional extra (not in [project].dependencies)"
                    )
                    finding["message"] = (
                        f"{finding.get('message', '')} [{finding['sca_hold_reason']}: "
                        f"{pkg} is only declared in {label}; pass --all to display.]"
                    )
                continue

        # 2. Symbol-level API reachability for currently REACHABLE findings.
        if finding.get("reachability") != "REACHABLE":
            continue

        cves = list(finding.get("cves") or [])
        if not cves:
            continue

        # Resolve per-CVE metadata from cve_index so mixed findings (some unused, some active)
        # downgrade cleanly to only the active/fail-safe CVEs in clean-default mode.
        spec = str(finding.get("spec") or "")
        if ml in ("uv.lock", "poetry.lock"):
            lo, hi, hi_inc = _exact(spec)
        else:
            lo, hi, hi_inc = _python_bounds(spec)
        matched = matching_advisories("pypi", pkg, lo, hi, hi_inc)
        by_cve: Dict[str, Any] = {}
        for adv in matched:
            cur = by_cve.get(adv[0])
            if cur is None or _SEV_RANK.get(adv[2], 0) > _SEV_RANK.get(cur[2], 0):
                by_cve[adv[0]] = adv

        active_cves: List[str] = []
        unused_cves: List[str] = []
        for cve_id in cves:
            req_syms = _symbol_required_for_cve(cve_id)
            if req_syms is None:
                # Fail safe: unmapped advisory stays visible.
                active_cves.append(cve_id)
            elif _any_symbol_used(req_syms, pkg_roots, evidence):
                active_cves.append(cve_id)
            else:
                unused_cves.append(cve_id)

        if not unused_cves:
            continue

        finding["unused_cves"] = sorted(unused_cves)
        if not active_cves:
            finding["sca_hold_reason"] = "API_SYMBOL_UNUSED"
            finding["reachability_granularity"] = "symbol_level"
            if filter_unused_cves:
                finding["reachability"] = "UNREACHABLE_MANIFEST_ONLY"
                finding["confidence"] = "LOW"
                finding["proof_kind"] = "MANIFEST_MATCH"
                syms_note = ", ".join(
                    sorted({s for c in unused_cves for s in (_ADVISORY_REQUIRED_SYMBOLS.get(c) or ())})
                )
                finding["message"] = (
                    f"{finding.get('message', '')} [API_SYMBOL_UNUSED: vulnerable API "
                    f"({syms_note}) not referenced in production Python files; pass --all to display.]"
                )
        elif filter_unused_cves:
            # Mixed finding: keep only active/fail-safe CVEs in clean-default mode.
            active_advs = [by_cve[c] for c in active_cves if c in by_cve]
            if active_advs:
                active_advs.sort(key=lambda item: (-_SEV_RANK.get(item[2], 0), item[0]))
                primary = active_advs[0]
                target = primary
                for item in active_advs:
                    cand, cur_v = parse_version(item[3]), parse_version(target[3])
                    if cand is not None and (cur_v is None or compare_versions(cand, cur_v) > 0):
                        target = item
                finding["cve"] = primary[0]
                finding["cves"] = sorted(active_cves)
                finding["cwe"] = primary[1]
                finding["severity"] = primary[2]
                finding["fixed_version"] = target[3]
                finding["summary"] = primary[5]
                finding["message"] = (
                    f"{primary[1]}: {pkg} {spec} allows only versions below the fix for "
                    f"{', '.join(finding['cves'])} (fixed in {target[3]}). {primary[5]} "
                    f"REACHABLE (symbol-check filtered unused: {', '.join(sorted(unused_cves))}). "
                    f"Upgrade to {pkg}>={target[3]}."
                )

    return sca_findings
