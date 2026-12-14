"""
TimeCodeSecurity - Vector D Deterministic AST Remediation Engine.
Orchestrates:
1. Finding intake
2. AST parse & rule dispatch
3. AST transformation & source splicing
4. Syntax & compilation validation gate (D-1)
5. Vector B closed-loop re-scan verification gate (D-2)
6. Unified diff generation
7. Frozen RemediationRecord production
"""

from typing import Any, Dict, List, Optional, Tuple
import ast
import difflib
import textwrap

from remediation.contracts import (
    PatchStatus,
    RemediationRule,
    RemediationRecord,
)
from remediation.dispatcher import RuleDispatcher
from remediation.verification import RemediationVerifier


def validate_autofix_splice(
    source_code: str,
    start_line: int,
    end_line: int,
    replacement_text: str,
) -> Optional[str]:
    """Validate an autofix patch by applying it in memory and running `ast.parse()`.

    Replaces lines `[start_line..end_line]` (1-based inclusive) in `source_code` with
    `replacement_text` (aligning leading indentation when the transformer emitted an
    unindented snippet for an indented statement) and checks both the dedented snippet
    and the resulting full source via `ast.parse()`.

    Returns the validated replacement text, or `None` if empty or if `ast.parse()` fails.
    """
    if not isinstance(source_code, str) or not isinstance(replacement_text, str):
        return None
    if not replacement_text.strip():
        return None

    source_code = source_code.lstrip(chr(0xFEFF))
    source_lines = source_code.splitlines(keepends=True)
    if not source_lines or start_line < 1 or end_line < start_line or end_line > len(source_lines):
        return None

    orig_first = source_lines[start_line - 1]
    indent = orig_first[: len(orig_first) - len(orig_first.lstrip(" \t"))]
    line_ending = "\r\n" if orig_first.endswith("\r\n") else "\n"

    candidate = replacement_text.rstrip("\r\n")
    if indent and candidate and not candidate[0].isspace():
        candidate = "\n".join(
            f"{indent}{ln}" if ln.strip() else ln
            for ln in candidate.split("\n")
        )

    try:
        ast.parse(textwrap.dedent(candidate))
    except (SyntaxError, ValueError, IndentationError):
        return None

    trailing = line_ending if (orig_first.endswith(("\n", "\r\n")) or end_line < len(source_lines)) else ""
    spliced_lines = list(source_lines)
    spliced_lines[start_line - 1 : end_line] = [candidate + trailing]
    spliced_source = "".join(spliced_lines)
    try:
        ast.parse(spliced_source)
    except (SyntaxError, ValueError, IndentationError):
        return None

    return candidate


class RemediationEngine:
    """
    Production deterministic AST remediation engine.
    Applies AST-guided vulnerability patches and enforces strict verification gates.
    """

    def __init__(
        self,
        dispatcher: Optional[RuleDispatcher] = None,
        verifier: Optional[RemediationVerifier] = None
    ):
        self.dispatcher = dispatcher or RuleDispatcher()
        self.verifier = verifier or RemediationVerifier()

    @staticmethod
    def _prefer_surgical_source(
        source_code: str,
        orig_tree: ast.AST,
        line_number: int,
        patched_source: str,
        patched_snippet: Optional[str],
    ) -> str:
        """Replace only the target statement (plus any new top-level imports) when
        semantically identical to patched_source, preserving comments and formatting."""
        if not patched_snippet or not patched_snippet.strip() or line_number <= 0:
            return patched_source
        try:
            candidates = [
                n for n in ast.walk(orig_tree)
                if isinstance(n, ast.stmt)
                and getattr(n, "lineno", 0)
                and n.lineno <= line_number <= (n.end_lineno or n.lineno)
            ]
            if not candidates:
                return patched_source
            stmt = min(candidates, key=lambda n: (n.end_lineno or n.lineno) - n.lineno)
            start_line = stmt.lineno
            end_line = stmt.end_lineno or stmt.lineno

            eol = "\r\n" if "\r\n" in source_code else "\n"
            orig_lines = source_code.splitlines(keepends=True)
            if end_line > len(orig_lines):
                return patched_source

            snip_raw_lines = patched_snippet.splitlines()
            snip_lines = [ln + eol for ln in snip_raw_lines]
            if end_line == len(orig_lines) and not orig_lines[end_line - 1].endswith(("\n", "\r\n")):
                snip_lines[-1] = snip_raw_lines[-1]

            new_lines = orig_lines[: start_line - 1] + snip_lines + orig_lines[end_line:]

            patched_tree = ast.parse(patched_source)
            orig_imports = {
                ast.unparse(n) for n in orig_tree.body
                if isinstance(n, (ast.Import, ast.ImportFrom))
            }
            added_imports = []
            for s in patched_tree.body:
                if isinstance(s, (ast.Import, ast.ImportFrom)):
                    imp_str = ast.unparse(s)
                    if imp_str not in orig_imports:
                        orig_imports.add(imp_str)
                        added_imports.append(imp_str + eol)

            if added_imports:
                insert_line = 1
                if (
                    orig_tree.body
                    and isinstance(orig_tree.body[0], ast.Expr)
                    and isinstance(orig_tree.body[0].value, ast.Constant)
                    and isinstance(orig_tree.body[0].value.value, str)
                ):
                    insert_line = (orig_tree.body[0].end_lineno or orig_tree.body[0].lineno) + 1
                for s in orig_tree.body:
                    if isinstance(s, ast.ImportFrom) and s.module == "__future__":
                        insert_line = max(insert_line, (s.end_lineno or s.lineno) + 1)
                idx = min(max(insert_line - 1, 0), len(new_lines))
                new_lines = new_lines[:idx] + added_imports + new_lines[idx:]

            candidate = "".join(new_lines)
            cand_tree = ast.parse(candidate)

            cand_imps = {ast.unparse(n) for n in cand_tree.body if isinstance(n, (ast.Import, ast.ImportFrom))}
            patch_imps = {ast.unparse(n) for n in patched_tree.body if isinstance(n, (ast.Import, ast.ImportFrom))}
            if cand_imps != patch_imps:
                return patched_source

            cand_body = [ast.dump(n) for n in cand_tree.body if not isinstance(n, (ast.Import, ast.ImportFrom))]
            patch_body = [ast.dump(n) for n in patched_tree.body if not isinstance(n, (ast.Import, ast.ImportFrom))]
            if cand_body == patch_body:
                return candidate
        except Exception:
            return patched_source
        return patched_source

    def remediate(
        self,
        finding: Dict[str, Any],
        source_code: str,
        file_path: Optional[str] = None
    ) -> RemediationRecord:
        """
        Executes the end-to-end deterministic remediation pipeline for a given finding.
        Never mutates the input source_code in place.
        """
        finding_id = str(finding.get("id", "TimeCodeSecurity-REM-000"))
        cwe = str(finding.get("cwe", "UNKNOWN_CWE"))
        line_number = int(finding.get("line_number", 0))
        original_file = str(file_path or finding.get("file", "source.py"))
        if source_code.startswith(chr(0xFEFF)):
            source_code = source_code.lstrip(chr(0xFEFF))
        original_snippet = str(finding.get("code_snippet", ""))

        # Rule mapping fallback for reporting non-SUCCESS states
        default_rule = RemediationRule.SQLI_PARAMETERIZE
        if cwe == "CWE-78":
            default_rule = RemediationRule.CMD_INJECTION_SPLIT
        elif cwe == "CWE-22":
            default_rule = RemediationRule.PATH_TRAVERSAL_RESOLVE
        elif cwe in ("CWE-614", "CWE-1275", "CWE-668"):
            default_rule = RemediationRule.COOKIE_SECURE_FLAGS
        elif cwe in ("CWE-1336", "CWE-116"):
            default_rule = RemediationRule.TEMPLATE_AUTOESCAPE
        elif cwe in ("CWE-327", "CWE-328"):
            default_rule = RemediationRule.WEAK_HASH_REPLACE
        elif cwe in ("CWE-916", "CWE-759"):
            default_rule = RemediationRule.PASSWORD_HASH_KDF
        elif cwe == "CWE-502":
            default_rule = RemediationRule.YAML_SAFE_LOADER
        elif cwe == "CWE-798":
            default_rule = RemediationRule.CREDENTIAL_ENVIRON_GET
        elif cwe == "CWE-489":
            default_rule = RemediationRule.DEBUG_FLAG_DISABLE
        elif cwe == "CWE-295":
            default_rule = RemediationRule.SSL_VERIFY_ENABLE
        elif cwe == "CWE-377":
            default_rule = RemediationRule.TEMPFILE_SECURE
        elif cwe == "CWE-95":
            default_rule = RemediationRule.EVAL_LITERAL_REPLACE
        elif cwe == "CWE-1188":
            default_rule = RemediationRule.NETWORK_BINDING_LOCALHOST
        elif cwe == "CWE-79":
            default_rule = RemediationRule.XSS_HTML_ESCAPE

        # 1. Syntax check on original input source
        try:
            tree = ast.parse(source_code, filename=original_file)
        except (SyntaxError, ValueError) as se:
            return RemediationRecord(
                finding_id=finding_id,
                cwe=cwe,
                remediation_rule=default_rule,
                original_file=original_file,
                line_number=line_number,
                patch_status=PatchStatus.FAILED_SYNTAX,
                original_code_snippet=original_snippet,
                patched_code_snippet="",
                unified_diff="",
                verification_passed=False,
                limitations=(f"Original source code contains syntax error: {se}",)
            )

        # 2. Rule Dispatcher
        transformer = self.dispatcher.get_transformer(cwe=cwe)
        if not transformer:
            return RemediationRecord(
                finding_id=finding_id,
                cwe=cwe,
                remediation_rule=default_rule,
                original_file=original_file,
                line_number=line_number,
                patch_status=PatchStatus.UNSUPPORTED_CWE,
                original_code_snippet=original_snippet,
                patched_code_snippet="",
                unified_diff="",
                verification_passed=False,
                limitations=(f"Automated remediation for {cwe} is not supported in Phase 2",)
            )

        # 3. AST Transformation & Structural Validation
        status, patched_source, patched_snippet, limitations = transformer.transform(tree, finding, source_code)
        if status != PatchStatus.SUCCESS or patched_source is None:
            return RemediationRecord(
                finding_id=finding_id,
                cwe=cwe,
                remediation_rule=transformer.rule,
                original_file=original_file,
                line_number=line_number,
                patch_status=status,
                original_code_snippet=original_snippet,
                patched_code_snippet=patched_snippet or "",
                unified_diff="",
                verification_passed=False,
                limitations=limitations or ("Code construct or SQL pattern is unsupported for automated parameterization",)
            )

        # 4. Surgical Source Preservation (avoid full-file ast.unparse diff)
        patched_source = self._prefer_surgical_source(
            source_code, tree, line_number, patched_source, patched_snippet
        )

        # 5. Syntax Gate (D-1)
        try:
            patched_tree = ast.parse(patched_source, filename=original_file)
            compile(patched_tree, original_file, "exec")
            if patched_snippet and patched_snippet.strip():
                ast.parse(textwrap.dedent(patched_snippet), filename=original_file)
        except (SyntaxError, ValueError, IndentationError) as se:
            return RemediationRecord(
                finding_id=finding_id,
                cwe=cwe,
                remediation_rule=transformer.rule,
                original_file=original_file,
                line_number=line_number,
                patch_status=PatchStatus.FAILED_SYNTAX,
                original_code_snippet=original_snippet,
                patched_code_snippet=patched_snippet or "",
                unified_diff="",
                verification_passed=False,
                limitations=(f"Patched code failed syntax or compile validation: {se}",)
            )

        # 6. Vector B Closed-Loop Re-Scan Verification Gate (D-2)
        verify_passed, verify_err = self.verifier.verify(
            original_file=original_file,
            original_source=source_code,
            patched_source=patched_source,
            target_finding=finding
        )
        if not verify_passed:
            return RemediationRecord(
                finding_id=finding_id,
                cwe=cwe,
                remediation_rule=transformer.rule,
                original_file=original_file,
                line_number=line_number,
                patch_status=PatchStatus.FAILED_VERIFICATION,
                original_code_snippet=original_snippet,
                patched_code_snippet=patched_snippet or "",
                unified_diff="",
                verification_passed=False,
                limitations=(f"Re-scan verification failed: {verify_err}",)
            )

        # 7. Unified Diff Generation
        is_crlf = "\r\n" in source_code
        eol = "\r\n" if is_crlf else "\n"

        orig_lines = [l if (l.endswith("\n") or l.endswith("\r\n")) else l + eol for l in source_code.splitlines(keepends=True)]
        patched_lines = [l if (l.endswith("\n") or l.endswith("\r\n")) else l + eol for l in patched_source.splitlines(keepends=True)]
        norm_file = original_file.replace("\\", "/")
        diff_lines = list(difflib.unified_diff(
            orig_lines,
            patched_lines,
            fromfile=f"a/{norm_file}",
            tofile=f"b/{norm_file}"
        ))
        cleaned_diff_lines = []
        for dl in diff_lines:
            if not (dl.endswith("\n") or dl.endswith("\r\n")):
                cleaned_diff_lines.append(dl + eol)
            else:
                cleaned_diff_lines.append(dl)
        diff_str = "".join(cleaned_diff_lines)

        # 8. Success Record
        return RemediationRecord(
            finding_id=finding_id,
            cwe=cwe,
            remediation_rule=transformer.rule,
            original_file=original_file,
            line_number=line_number,
            patch_status=PatchStatus.SUCCESS,
            original_code_snippet=original_snippet,
            patched_code_snippet=patched_snippet or "",
            unified_diff=diff_str,
            verification_passed=True,
            limitations=limitations,
            patched_source=patched_source
        )
