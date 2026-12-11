"""
Inline Suppression Resolver for TimeCodeSecurity.
Deterministically parses in-source suppression directives and applies
non-destructive suppression flags to AST scan findings.

Supported syntax:
    # tcs:ignore CWE-89
    # tcs:ignore CWE-89: justification text
    # tcs:ignore cwe-89
    # tcs:ignore all
    # tcs:ignore all: justification text
    # tcs:ignore CWE-89, CWE-78: justification text
    # tcs: ignore[CWE-611]
    # tcs: ignore[ALL]: justification text

The bracketed form is scoped to the one line it sits on: it silences a finding only when the
finding's own line is that line and only for the CWE names inside the brackets. The older
unbracketed form keeps its historical scope (same line, or the comment block immediately above
a statement), because `app.py` and `tcs_cli.py` already ship that behaviour.
"""

import io
import re
import tokenize
from typing import Dict, List, Optional, Set, Any, Tuple


# Regex pattern to identify tcs:ignore comment directives
TCS_IGNORE_PATTERN = re.compile(r'#\s*tcs\s*:\s*ignore\b\s*(.*)', re.IGNORECASE)

# Bracketed, exact-line form: `# tcs: ignore[CWE-611]` or `# tcs: ignore[ALL]`.
TCS_IGNORE_BRACKET_PATTERN = re.compile(
    r'#\s*tcs\s*:\s*ignore\s*\[([^\]]*)\]\s*(.*)', re.IGNORECASE)

# Hyphenated `# tcs-ignore` form (same-line or preceding-line)
TCS_IGNORE_HYPHEN_PATTERN = re.compile(
    r'#\s*tcs-ignore\b(?:\s*\[([^\]]*)\])?(?:\s*:\s*([^\n#]*))?', re.IGNORECASE)

# Semgrep / Bandit suppression comments (same-line or preceding-line)
NOSEMGREP_PATTERN = re.compile(r'#\s*nosemgrep\b(?:\s*:\s*([^\n#]*))?', re.IGNORECASE)
NOSEM_PATTERN = re.compile(r'#\s*nosem\b(?:\s*:\s*([^\n#]*))?', re.IGNORECASE)
NOSEC_PATTERN = re.compile(r'#\s*nosec\b(?:\s+([^\n#]*))?', re.IGNORECASE)

# Standard `# noqa` / `# noqa: S102, S603` inline suppression comments (Bandit / Ruff).
NOQA_PATTERN = re.compile(r'#\s*noqa\b(?:\s*:\s*([^\n#]*))?', re.IGNORECASE)

# Bandit (`B*`) and Ruff (`S*`) security rule codes mapped to their CWE(s).
NOQA_CODE_TO_CWES: Dict[str, Set[str]] = {
    "S102": {"CWE-95", "CWE-94", "CWE-78"},
    "B102": {"CWE-95", "CWE-94", "CWE-78"},
    "S307": {"CWE-95", "CWE-94"},
    "B307": {"CWE-95", "CWE-94"},
    "S602": {"CWE-78"},
    "B602": {"CWE-78"},
    "S603": {"CWE-78"},
    "B603": {"CWE-78"},
    "S604": {"CWE-78"},
    "B604": {"CWE-78"},
    "S605": {"CWE-78"},
    "B605": {"CWE-78"},
    "S606": {"CWE-78"},
    "B606": {"CWE-78"},
    "S607": {"CWE-78"},
    "B607": {"CWE-78"},
    "S608": {"CWE-89"},
    "B608": {"CWE-89"},
    "S301": {"CWE-502"},
    "B301": {"CWE-502"},
    "S302": {"CWE-502"},
    "B302": {"CWE-502"},
    "S403": {"CWE-502"},
    "B403": {"CWE-502"},
    "S506": {"CWE-502", "CWE-94"},
    "B506": {"CWE-502", "CWE-94"},
    "S105": {"CWE-798"},
    "B105": {"CWE-798"},
    "S106": {"CWE-798"},
    "B106": {"CWE-798"},
    "S107": {"CWE-798"},
    "B107": {"CWE-798"},
    "S108": {"CWE-377"},
    "B108": {"CWE-377"},
    "S324": {"CWE-327", "CWE-328"},
    "B324": {"CWE-327", "CWE-328"},
    "S303": {"CWE-327", "CWE-328"},
    "B303": {"CWE-327", "CWE-328"},
    "S304": {"CWE-327", "CWE-328"},
    "B304": {"CWE-327", "CWE-328"},
    "S305": {"CWE-327", "CWE-328"},
    "B305": {"CWE-327", "CWE-328"},
    "S501": {"CWE-295"},
    "B501": {"CWE-295"},
    "S502": {"CWE-295"},
    "B502": {"CWE-295"},
    "S503": {"CWE-295"},
    "B503": {"CWE-295"},
    "S504": {"CWE-295"},
    "B504": {"CWE-295"},
    "S310": {"CWE-22", "CWE-918", "CWE-939"},
    "B310": {"CWE-22", "CWE-918", "CWE-939"},
    "S311": {"CWE-338", "CWE-330"},
    "B311": {"CWE-338", "CWE-330"},
    "S701": {"CWE-79", "CWE-1336"},
    "B701": {"CWE-79", "CWE-1336"},
    "S702": {"CWE-79", "CWE-1336"},
    "B702": {"CWE-79", "CWE-1336"},
    "S703": {"CWE-79", "CWE-1336"},
    "B703": {"CWE-79", "CWE-1336"},
    "S704": {"CWE-79", "CWE-1336"},
    "B704": {"CWE-79", "CWE-1336"},
    "S308": {"CWE-79"},
    "B308": {"CWE-79"},
    "S610": {"CWE-89"},
    "B610": {"CWE-89"},
    "S611": {"CWE-89"},
    "B611": {"CWE-89"},
}
for _xml_code in ("S314", "S315", "S316", "S317", "S318", "S319", "S320",
                  "S405", "S406", "S407", "S408", "S410",
                  "B314", "B315", "B316", "B317", "B318", "B319", "B320",
                  "B405", "B406", "B407", "B408", "B410"):
    NOQA_CODE_TO_CWES[_xml_code] = {"CWE-611"}


def parse_noqa_comment(comment_str: str) -> Optional[Dict[str, Any]]:
    """Parse bare `# noqa` or scoped `# noqa: S102, ...` into CWE directive targets."""
    if not comment_str or "noqa" not in comment_str.lower():
        return None
    m = NOQA_PATTERN.search(comment_str)
    if not m:
        return None
    raw_codes = (m.group(1) or "").strip()
    if not raw_codes:
        # Check if caller wrote `# noqa:` with nothing valid vs bare `# noqa`
        # Wait: `# noqa` followed by explanation or end-of-line suppresses all;
        # `# noqa: E501` has group(1) non-empty.
        return {"targets": {"ALL"}, "justification": "noqa"}
    # Strip trailing dash/explanation after code list (e.g. "S102 - dynamic plugin")
    codes_head = raw_codes.split(" - ", 1)[0].strip()
    tokens = [t.strip().upper() for t in re.split(r"[,;\s]+", codes_head) if t.strip()]
    if not tokens:
        return {"targets": {"ALL"}, "justification": "noqa"}
    targets: Set[str] = set()
    for tok in tokens:
        if tok in NOQA_CODE_TO_CWES:
            targets.update(NOQA_CODE_TO_CWES[tok])
        elif tok.startswith("CWE-"):
            norm = normalize_cwe_target(tok)
            if norm:
                targets.add(norm)
    if not targets:
        return None
    return {"targets": targets, "justification": f"noqa: {', '.join(tokens)}"}


def parse_extra_suppression_comment(comment_str: str) -> Optional[Dict[str, Any]]:
    """Parse `# tcs-ignore`, `# nosemgrep`, `# nosem`, and `# nosec` directives."""
    if not comment_str:
        return None
    low = comment_str.lower()
    if "tcs-ignore" in low:
        hm = TCS_IGNORE_HYPHEN_PATTERN.search(comment_str)
        if hm:
            raw_bracket = (hm.group(1) or "").strip()
            raw_tail = (hm.group(2) or "").strip()
            parsed = parse_directive_payload(raw_bracket) if raw_bracket else None
            if parsed is None and raw_tail:
                parsed = parse_directive_payload(raw_tail)
            if parsed is not None:
                parsed["prev_line_ok"] = True
                return parsed
            return {
                "targets": {"ALL"},
                "justification": raw_tail or "tcs-ignore",
                "prev_line_ok": True,
            }
    if "nosemgrep" not in low and "nosem" not in low and "nosec" not in low:
        return None
    for pat, label in (
        (NOSEMGREP_PATTERN, "nosemgrep"),
        (NOSEM_PATTERN, "nosem"),
        (NOSEC_PATTERN, "nosec"),
    ):
        m = pat.search(comment_str)
        if not m:
            continue
        raw_spec = (m.group(1) or "").strip()
        targets: Set[str] = set()
        if raw_spec:
            head = raw_spec.split(" - ", 1)[0].strip()
            for tok in re.split(r"[,;\s]+", head):
                up = tok.strip().upper()
                if not up:
                    continue
                if up in NOQA_CODE_TO_CWES:
                    targets.update(NOQA_CODE_TO_CWES[up])
                elif up.startswith("CWE-"):
                    norm = normalize_cwe_target(up)
                    if norm:
                        targets.add(norm)
        if not targets:
            targets = {"ALL"}
        return {
            "targets": targets,
            "justification": f"{label}: {raw_spec}" if raw_spec else label,
            "prev_line_ok": True,
        }
    return None


def normalize_cwe_target(val: str) -> Optional[str]:
    """
    Normalizes a directive target string (e.g. 'cwe-89', '89', 'all') to standard format.
    Returns: 'CWE-<NUM>', 'ALL', or None if unrecognized.
    """
    v = val.strip().upper()
    if not v:
        return None
    if v == "ALL":
        return "ALL"
    if v.startswith("CWE-"):
        num_part = v[4:].strip()
        if num_part.isdigit():
            return f"CWE-{num_part}"
        return v
    if v.startswith("CWE"):
        num_part = v[3:].strip("-")
        if num_part.isdigit():
            return f"CWE-{num_part}"
    if v.isdigit():
        return f"CWE-{v}"
    return None


def parse_directive_payload(payload: str) -> Optional[Dict[str, Any]]:
    """
    Parses the text following '# tcs:ignore'.
    Returns a dict with 'targets' (Set[str]) and 'justification' (Optional[str]),
    or None if malformed.
    """
    payload = payload.strip()
    if not payload:
        return None

    justification: Optional[str] = None
    if ":" in payload:
        targets_part, just_part = payload.split(":", 1)
        justification = just_part.strip() or None
    else:
        targets_part = payload

    targets_part = targets_part.strip()
    if not targets_part:
        return None

    raw_items = [t.strip() for t in re.split(r'[,;]+', targets_part) if t.strip()]
    if not raw_items:
        return None

    normalized_targets: Set[str] = set()
    for item in raw_items:
        norm = normalize_cwe_target(item)
        if norm:
            normalized_targets.add(norm)

    if not normalized_targets:
        return None

    return {
        "targets": normalized_targets,
        "justification": justification
    }


def extract_file_directives(source_code: str) -> Dict[int, List[Dict[str, Any]]]:
    """
    Extracts all valid tcs:ignore directives from source_code indexed by 1-based line number.
    Uses Python tokenize to ignore string literals that happen to contain '# tcs:ignore'.
    Falls back to line-by-line scanning if tokenization encounters a syntax error.
    """
    directives_by_line: Dict[int, List[Dict[str, Any]]] = {}
    comments: List[Tuple[int, str]] = []

    try:
        reader = io.StringIO(source_code).readline
        tokens = tokenize.generate_tokens(reader)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                comments.append((tok.start[0], tok.string))
    except Exception:
        for idx, line in enumerate(source_code.splitlines(), start=1):
            if "#" in line:
                comments.append((idx, line[line.index("#"):]))

    for line_num, comment_str in comments:
        bracket = TCS_IGNORE_BRACKET_PATTERN.search(comment_str)
        if bracket:
            parsed = parse_directive_payload(bracket.group(1))
            if parsed:
                tail = bracket.group(2).strip()
                if tail.startswith(":") and tail[1:].strip():
                    parsed["justification"] = tail[1:].strip()
                parsed["line"] = line_num
                parsed["exact_line"] = True
                directives_by_line.setdefault(line_num, []).append(parsed)
            continue
        noqa_parsed = parse_noqa_comment(comment_str)
        if noqa_parsed:
            noqa_parsed["line"] = line_num
            noqa_parsed["exact_line"] = True
            noqa_parsed["prev_line_ok"] = True
            directives_by_line.setdefault(line_num, []).append(noqa_parsed)
        extra_parsed = parse_extra_suppression_comment(comment_str)
        if extra_parsed:
            extra_parsed["line"] = line_num
            extra_parsed["exact_line"] = True
            directives_by_line.setdefault(line_num, []).append(extra_parsed)
        m = TCS_IGNORE_PATTERN.search(comment_str)
        if not m:
            continue
        parsed = parse_directive_payload(m.group(1))
        if parsed:
            parsed["line"] = line_num
            parsed["exact_line"] = False
            directives_by_line.setdefault(line_num, []).append(parsed)

    return directives_by_line


def find_matching_directive(
    sink_line: int,
    cwe: str,
    directives_by_line: Dict[int, List[Dict[str, Any]]],
    source_lines: List[str]
) -> Optional[Dict[str, Any]]:
    """
    Finds an applicable directive for a sink at sink_line targeting the given CWE.
    Checks:
      1. Same-line (sink_line)
      2. Previous-line (sink_line - 1)
      3. Upward contiguous comment block immediately preceding the sink statement.
    Stops search upward immediately if any code statement is encountered.
    """
    norm_cwe = cwe.upper()

    # 1. Check same line
    if sink_line in directives_by_line:
        for d in directives_by_line[sink_line]:
            if "ALL" in d["targets"] or norm_cwe in d["targets"]:
                return d

    # 2. Check previous lines (moving upward from sink_line - 1)
    curr_line = sink_line - 1
    max_steps = 10
    steps = 0

    while curr_line >= 1 and steps < max_steps:
        steps += 1
        line_content = source_lines[curr_line - 1] if curr_line - 1 < len(source_lines) else ""
        stripped = line_content.strip()

        # If line has directives, check them. A bracketed directive is scoped to its own
        # line only, so it is not allowed to travel upward onto a later statement.
        if curr_line in directives_by_line:
            for d in directives_by_line[curr_line]:
                if d.get("exact_line"):
                    continue
                if "ALL" in d["targets"] or norm_cwe in d["targets"]:
                    return d
            curr_line -= 1
            continue

        # If empty or blank line, allow bridging comment block to statement
        if not stripped:
            curr_line -= 1
            continue

        # If ordinary comment, continue scanning upward
        if stripped.startswith("#"):
            curr_line -= 1
            continue

        # Encountered actual code statement: stop searching
        break

    return None


def extract_exact_line_directives(
    normalized_files: Dict[str, str]
) -> Dict[str, Dict[int, List[Dict[str, Any]]]]:
    """Pre-extract the exact-line directives from a set of sources.

    The result intentionally retains only parsed directive data, so a scanner can release its
    raw source texts before the post-analysis suppression pass without tokenizing them again.
    """
    exact_directives: Dict[str, Dict[int, List[Dict[str, Any]]]] = {}
    for fpath, content in normalized_files.items():
        low_content = content.lower()
        if ("tcs" not in low_content and "noqa" not in low_content
                and "nosem" not in low_content and "nosec" not in low_content):
            continue
        by_line: Dict[int, List[Dict[str, Any]]] = {}
        for line, entries in extract_file_directives(content).items():
            kept = [entry for entry in entries if entry.get("exact_line")]
            if kept:
                by_line[line] = kept
        if by_line:
            exact_directives[fpath] = by_line
    return exact_directives


def apply_exact_line_directives(
    findings: List[Dict[str, Any]],
    exact_directives: Dict[str, Dict[int, List[Dict[str, Any]]]]
) -> List[Dict[str, Any]]:
    """Mark findings silenced by a previously extracted exact-line directive map."""
    if not findings or not exact_directives:
        return findings

    for finding in findings:
        line = finding.get("line")
        raw_file = str(finding.get("file", ""))
        directives = exact_directives.get(raw_file) or exact_directives.get(raw_file.replace("\\", "/"))
        if not directives or not isinstance(line, int):
            continue
        cwe = str(finding.get("cwe", "")).upper()
        candidates = list(directives.get(line, []))
        for prev_dir in directives.get(line - 1, []):
            if prev_dir.get("prev_line_ok"):
                candidates.append(prev_dir)
        for directive in candidates:
            if "ALL" in directive["targets"] or cwe in directive["targets"]:
                finding["suppressed"] = True
                finding["suppression_justification"] = directive.get("justification")
                finding["suppression_kind"] = "inSourceLine"
                break

    return findings


def resolve_line_suppressions(
    findings: List[Dict[str, Any]],
    normalized_files: Dict[str, str]
) -> List[Dict[str, Any]]:
    """Mark findings silenced by an exact-line `# tcs: ignore[CWE-XXX]` directive.

    Only the bracketed form is consulted here, and only on the finding's own line: a
    `# tcs: ignore[CWE-611]` written next to a statement cannot hide a finding on the line
    above or below it. Files without the substring `tcs` are never tokenized, so a tree
    that uses no directives pays one case-folded scan per file and nothing else.
    """
    return apply_exact_line_directives(
        findings, extract_exact_line_directives(normalized_files)
    )


def resolve_suppressions(
    findings: List[Dict[str, Any]],
    normalized_files: Dict[str, str]
) -> List[Dict[str, Any]]:
    """
    Evaluates in-source suppression directives against detected findings.
    Modifies findings non-destructively by attaching suppression status and justification.
    """
    # Pre-extract directives per file
    file_directives: Dict[str, Dict[int, List[Dict[str, Any]]]] = {}
    file_lines: Dict[str, List[str]] = {}

    for fpath, content in normalized_files.items():
        file_directives[fpath] = extract_file_directives(content)
        file_lines[fpath] = content.splitlines()

    for finding in findings:
        fpath = finding.get("file", "")
        sink_line = int(finding.get("line_number") or 1)
        cwe = str(finding.get("cwe", ""))

        dirs = file_directives.get(fpath, {})
        lines = file_lines.get(fpath, [])

        matched = find_matching_directive(sink_line, cwe, dirs, lines)

        if matched is not None:
            finding["suppressed"] = True
            finding["suppression_justification"] = matched.get("justification")
            finding["suppression_kind"] = "inSource"
            finding["active"] = False
        else:
            finding["suppressed"] = False
            finding["suppression_justification"] = None
            finding["suppression_kind"] = None
            finding["active"] = True

    return findings
