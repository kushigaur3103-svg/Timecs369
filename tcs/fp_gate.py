"""Single source of truth for confidence/severity classification and clean-default policy constants.

Stdlib-only module imported and re-exported by ``cli.py`` so callers and tests share one definition
without circular imports.
"""
from __future__ import annotations

from typing import Any, Mapping, Tuple

CONFIDENCE_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

# Sinks whose finding is a heuristic over an in-process shape rather than an exploitable dataflow
# sink: CWE-208 timing comparisons, CWE-704 unvalidated numeric conversions, CWE-1188 mutable defaults.
LOW_CONFIDENCE_SINK_TYPES = frozenset({
    "TIMING_ATTACK",
    "TYPE_CONFUSION",
    "INSECURE_DEFAULT_INITIALIZATION",
})

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Hygiene (CSRF / subresource integrity / cookie configuration) and noisy MEDIUM audit tier:
# held back in clean-default mode until --include-hygiene / --all asks for them.
HYGIENE_AUDIT_CWES = frozenset({
    "CWE-352", "CWE-353", "CWE-829",
    "CWE-614", "CWE-1004", "CWE-1275",
    "CWE-770", "CWE-200", "CWE-328", "CWE-276", "CWE-330", "CWE-1188",
    "CWE-668",
})

# Exploitable findings that survive every default floor: open redirect, XML entity expansion,
# disabled template autoescape, insecure cipher mode, and any REACHABLE dependency advisory.
EXPLOITABLE_MEDIUM_CWES = frozenset({"CWE-601", "CWE-776", "CWE-116", "CWE-327"})

# Synthetic source IDs whose AST match is high-confidence even without an intra-procedural taint path.
# Context-dependent IDs (INSECURE_SOCKET_BINDING, UNBOUNDED_RESOURCE_ALLOCATION,
# CLEARTEXT_HTTP_TRANSMISSION, DIAGNOSTIC_INFO_EXPOSURE, URL_FOR_EXTERNAL_TRUE,
# DYNAMIC_URLLIB_FETCH, TWIML_XML_INJECTION, INSECURE_UUID1, HARDCODED_ENV_CONFIG,
# HARDCODED_CONFIG) stay out so they report MEDIUM/SYNTHETIC_PATTERN unless TAINT_PROOF exists.
CONTEXT_FREE_HIGH_SOURCE_IDS = frozenset({
    "INSECURE_CONFIGURATION",
    "HARDCODED_CREDENTIAL",
    "HARDCODED_CREDENTIAL_LEAK",
    "HARDCODED_AWS_TOKEN",
    "HARDCODED_PASSWORD_DEFAULT",
    "HARDCODED_JWT_SECRET",
    "HARDCODED_SECRET_KEY",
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
    "INSECURE_INTERFACE_BINDING",
    "ACTIVE_DEBUG_CODE",
    "XML_ENTITY_EXPANSION",
    "CLEARTEXT_SENSITIVE_STORAGE",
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
    "SUBPROCESS_WILDCARD_INJECTION",
})


def classify_finding_confidence(
    edge: Any,
    sink: Any,
    sources_by_id: Mapping[str, Any],
    generic_source_symbols: Any = frozenset(),
) -> Tuple[str, str]:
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
    if src_node is not None and getattr(src_node, "symbol", "") not in generic_source_symbols:
        return "HIGH", "TAINT_PROOF"
    if source_id in CONTEXT_FREE_HIGH_SOURCE_IDS:
        return "HIGH", "CONTEXT_FREE"
    return "MEDIUM", "SYNTHETIC_PATTERN"
