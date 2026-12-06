import json
from typing import Any, Dict, List, Optional

# ==============================================================
# TimeCodeSecurity - Enterprise Compliance Mapping Engine
# ==============================================================
# This module automatically maps code vulnerabilities to massive
# global regulatory frameworks, translating raw code defects into
# actionable compliance scores for enterprise executives.
# ==============================================================

DETERMINISTIC_DEFAULT_TIMESTAMP = "1970-01-01T00:00:00Z"

# Highly structured compliance mapping dictionary
COMPLIANCE_MAP = {
    "hardcoded_secret": {
        "soc2": "CC6.1 (Logical Access Security)",
        "gdpr": "Article 32(1)(a) (Pseudonymisation and Encryption)",
        "iso27001": "A.9.4.3 (Password Management System)",
        "penalty_weight": 25,
    },
    "sql_injection": {
        "soc2": "CC6.6 (Protection against Malicious Software/Attacks)",
        "gdpr": "Article 32(1)(b) (Confidentiality, Integrity, Availability)",
        "iso27001": "A.14.2.1 (Secure Development Policy)",
        "penalty_weight": 30,
    },
    "xss": {
        "soc2": "CC6.6 (Protection against Malicious Software/Attacks)",
        "gdpr": "Article 32(1)(b) (Integrity of Processing Systems)",
        "iso27001": "A.14.2.5 (Secure System Engineering Principles)",
        "penalty_weight": 20,
    },
    "command_injection": {
        "soc2": "CC6.6 (Protection against Malicious Software/Attacks)",
        "gdpr": "Article 32(1)(b) (Confidentiality, Integrity, Availability)",
        "iso27001": "A.14.2.1 (Secure Development Policy)",
        "penalty_weight": 30,
    },
    "path_traversal": {
        "soc2": "CC6.1 (Logical Access Security)",
        "gdpr": "Article 32(1)(b) (Confidentiality, Integrity, Availability)",
        "iso27001": "A.14.2.5 (Secure System Engineering Principles)",
        "penalty_weight": 20,
    },
    "insecure_deserialization": {
        "soc2": "CC6.6 (Protection against Malicious Software/Attacks)",
        "gdpr": "Article 32(1)(b) (Integrity of Processing Systems)",
        "iso27001": "A.14.2.5 (Secure System Engineering Principles)",
        "penalty_weight": 25,
    },
    "weak_cryptography": {
        "soc2": "CC6.7 (Transmission and Encryption Controls)",
        "gdpr": "Article 32(1)(a) (Pseudonymisation and Encryption)",
        "iso27001": "A.10.1.1 (Cryptographic Controls)",
        "penalty_weight": 15,
    },
    "missing_authorization": {
        "soc2": "CC6.3 (Role-Based Access Control)",
        "gdpr": "Article 32(1)(b) (Confidentiality and Access Control)",
        "iso27001": "A.9.2.3 (Management of Privileged Access Rights)",
        "penalty_weight": 25,
    },
    "default_vulnerability": {
        "soc2": "CC7.1 (System Operations and Monitoring)",
        "gdpr": "Article 32(1)(d) (Regular Testing/Evaluating)",
        "iso27001": "A.12.6.1 (Management of Technical Vulnerabilities)",
        "penalty_weight": 10,
    },
}

CWE_TO_COMPLIANCE_KEY = {
    "CWE-798": "hardcoded_secret",
    "CWE-89": "sql_injection",
    "CWE-79": "xss",
    "CWE-78": "command_injection",
    "CWE-95": "command_injection",
    "CWE-22": "path_traversal",
    "CWE-502": "insecure_deserialization",
    "CWE-295": "weak_cryptography",
    "CWE-319": "weak_cryptography",
    "CWE-326": "weak_cryptography",
    "CWE-327": "weak_cryptography",
    "CWE-328": "weak_cryptography",
    "CWE-916": "weak_cryptography",
    "CWE-759": "weak_cryptography",
    "CWE-862": "missing_authorization",
    "CWE-352": "missing_authorization",
}

EXPOSURE_PROFILES = {
    "EXPOSED_PUBLIC_ROUTE": {
        "rank": 2,
        "multiplier": 1.5,
        "priority": "CRITICAL_EXPOSED",
    },
    "AUTH_PROTECTED_ROUTE": {
        "rank": 1,
        "multiplier": 1.0,
        "priority": "ELEVATED_AUTH",
    },
    "INTERNAL_NON_WEB": {
        "rank": 0,
        "multiplier": 0.75,
        "priority": "STANDARD_INTERNAL",
    },
}


class ComplianceAuditor:
    def __init__(self, starting_score: float = 100.0, generated_at: Optional[str] = None):
        try:
            self.starting_score = max(0.0, float(starting_score))
        except (TypeError, ValueError):
            self.starting_score = 100.0
        self.generated_at = generated_at

    @staticmethod
    def _normalize_exposure(raw_exposure: Any) -> str:
        val = str(raw_exposure or "INTERNAL_NON_WEB").strip().upper()
        return val if val in EXPOSURE_PROFILES else "INTERNAL_NON_WEB"

    @staticmethod
    def _resolve_mapping(item: Dict[str, Any]) -> tuple[str, str, Dict[str, Any]]:
        raw_cwe = str(item.get("cwe") or "").strip().upper()
        raw_type = str(item.get("type") or item.get("category") or "").strip().lower()
        if raw_cwe and raw_cwe in CWE_TO_COMPLIANCE_KEY:
            comp_key = CWE_TO_COMPLIANCE_KEY[raw_cwe]
            return raw_cwe, comp_key, COMPLIANCE_MAP.get(comp_key, COMPLIANCE_MAP["default_vulnerability"])
        if raw_type and raw_type in COMPLIANCE_MAP:
            return raw_cwe or "UNKNOWN", raw_type, COMPLIANCE_MAP[raw_type]
        vuln_label = raw_type or (raw_cwe.lower() if raw_cwe else "unknown")
        return raw_cwe or "UNKNOWN", vuln_label, COMPLIANCE_MAP["default_vulnerability"]

    def analyze_scan_results(self, scan_results: Any, generated_at: Optional[str] = None) -> dict:
        """
        Ingests a list of vulnerability dictionaries (or a scan result dict with 'findings')
        and generates a deterministic SOC-2, GDPR, and ISO-27001 readiness report.
        """
        ts = generated_at if generated_at is not None else (
            self.generated_at if self.generated_at is not None else DETERMINISTIC_DEFAULT_TIMESTAMP
        )
        try:
            if isinstance(scan_results, dict) and isinstance(scan_results.get("findings"), list):
                items = scan_results["findings"]
            elif isinstance(scan_results, list):
                items = scan_results
            else:
                items = []

            total_penalty = 0.0
            mapped_violations: List[Dict[str, Any]] = []
            exposure_counts = {
                "EXPOSED_PUBLIC_ROUTE": 0,
                "AUTH_PROTECTED_ROUTE": 0,
                "INTERNAL_NON_WEB": 0,
            }
            soc2_controls = set()
            gdpr_controls = set()
            iso_controls = set()

            for item in items:
                try:
                    if not isinstance(item, dict):
                        continue

                    cwe_id, vuln_type, mapping = self._resolve_mapping(item)
                    description = str(
                        item.get("description") or item.get("message") or "No description provided."
                    )
                    exposure = self._normalize_exposure(item.get("exposure"))
                    profile = EXPOSURE_PROFILES[exposure]
                    exposure_counts[exposure] += 1

                    base_penalty = float(mapping.get("penalty_weight", 10))
                    penalty = round(base_penalty * profile["multiplier"], 2)
                    total_penalty += penalty

                    raw_line = item.get("line_number") if item.get("line_number") is not None else item.get("line", 0)
                    try:
                        line_no = int(raw_line or 0)
                    except (TypeError, ValueError):
                        line_no = 0
                    file_path = str(item.get("file") or "").replace("\\", "/")
                    confidence = item.get("confidence", "UNKNOWN")

                    soc2_ctrl = mapping.get("soc2", "CC7.1 (System Operations and Monitoring)")
                    gdpr_ctrl = mapping.get("gdpr", "Article 32(1)(d) (Regular Testing/Evaluating)")
                    iso_ctrl = mapping.get("iso27001", "A.12.6.1 (Management of Technical Vulnerabilities)")
                    soc2_controls.add(soc2_ctrl)
                    gdpr_controls.add(gdpr_ctrl)
                    iso_controls.add(iso_ctrl)

                    mapped_violations.append({
                        "vulnerability_type": vuln_type,
                        "cwe": cwe_id,
                        "file": file_path,
                        "line": line_no,
                        "description": description,
                        "exposure": exposure,
                        "risk_priority": profile["priority"],
                        "confidence": confidence,
                        "regulatory_impact": {
                            "SOC_2": soc2_ctrl,
                            "GDPR": gdpr_ctrl,
                            "ISO_27001": iso_ctrl,
                        },
                        "score_penalty": penalty,
                    })
                except Exception:
                    continue

            mapped_violations.sort(
                key=lambda v: (
                    -EXPOSURE_PROFILES.get(v["exposure"], EXPOSURE_PROFILES["INTERNAL_NON_WEB"])["rank"],
                    -float(v["score_penalty"]),
                    str(v["cwe"]),
                    str(v["vulnerability_type"]),
                    str(v["file"]),
                    int(v["line"]),
                    str(v["description"]),
                )
            )

            final_score = round(max(0.0, self.starting_score - total_penalty), 2)

            if final_score < 50.0:
                readiness_status = "CRITICAL FAIL (AUDIT BLOCKED)"
            elif final_score < 80.0:
                readiness_status = "AT RISK (REMEDIATION REQUIRED)"
            else:
                readiness_status = "AUDIT READY"

            exposed_items = [v for v in mapped_violations if v["exposure"] == "EXPOSED_PUBLIC_ROUTE"]
            if not mapped_violations:
                headline = f"0 findings processed - {readiness_status} ({final_score:.1f}/100)."
            elif exposed_items:
                headline = (
                    f"PRIORITY ALERT: {len(exposed_items)} internet-exposed public route finding(s) "
                    f"out of {len(mapped_violations)} total violation(s); score {final_score:.1f}/100 ({readiness_status})."
                )
            else:
                headline = (
                    f"{len(mapped_violations)} violation(s) processed (0 public-route exposed); "
                    f"score {final_score:.1f}/100 ({readiness_status})."
                )

            return {
                "generated_at": ts,
                "company_compliance_score": final_score,
                "audit_readiness_status": readiness_status,
                "total_vulnerabilities_processed": len(mapped_violations),
                "mapped_controls": {
                    "SOC_2": sorted(soc2_controls),
                    "GDPR": sorted(gdpr_controls),
                    "ISO_27001": sorted(iso_controls),
                },
                "executive_summary": {
                    "headline": headline,
                    "internet_exposed_count": len(exposed_items),
                    "exposure_breakdown": exposure_counts,
                    "internet_exposed_highlights": [
                        {
                            "cwe": v["cwe"],
                            "vulnerability_type": v["vulnerability_type"],
                            "file": v["file"],
                            "line": v["line"],
                            "risk_priority": v["risk_priority"],
                            "score_penalty": v["score_penalty"],
                        }
                        for v in exposed_items[:10]
                    ],
                },
                "compliance_violations": mapped_violations,
            }

        except Exception as e:
            return {
                "generated_at": ts,
                "company_compliance_score": 0.0,
                "audit_readiness_status": "ENGINE FAILURE",
                "total_vulnerabilities_processed": 0,
                "mapped_controls": {"SOC_2": [], "GDPR": [], "ISO_27001": []},
                "executive_summary": {
                    "headline": f"Compliance engine error: {e}",
                    "internet_exposed_count": 0,
                    "exposure_breakdown": {
                        "EXPOSED_PUBLIC_ROUTE": 0,
                        "AUTH_PROTECTED_ROUTE": 0,
                        "INTERNAL_NON_WEB": 0,
                    },
                    "internet_exposed_highlights": [],
                },
                "compliance_violations": [],
                "error": str(e),
            }


if __name__ == "__main__":
    auditor = ComplianceAuditor()
    audit_report = auditor.analyze_scan_results([
        {"type": "hardcoded_secret", "description": "AWS API Key found in production config."},
        {"type": "sql_injection", "description": "Unsanitized user input in user retrieval query.", "exposure": "EXPOSED_PUBLIC_ROUTE"},
        {"type": "unknown_bug", "description": "Memory leak detected in background thread."},
        "Malformed entry",
    ])
    print(json.dumps(audit_report, indent=4))
