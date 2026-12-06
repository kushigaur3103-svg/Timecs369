"""
TimeCodeSecurity - Vector D CWE-79 Cross-Site Scripting (XSS) Transformer.
Implements deterministic AST-guided remediation wrapping dynamic HTML interpolations
and unsafe markup arguments in html.escape().
"""

from typing import Any, Dict, List, Optional, Tuple
import ast

from remediation.base import BaseRemediationTransformer
from remediation.contracts import RemediationRule, PatchStatus

_HTML_RESPONSE_FUNCS = frozenset({
    "HttpResponse",
    "HTMLResponse",
    "make_response",
    "Response",
    "mark_safe",
    "SafeString",
    "Markup",
})
_ESCAPE_FUNC_LEAVES = frozenset({"escape", "html_escape", "conditional_escape"})


class Cwe79HtmlEscapeTransformer(BaseRemediationTransformer):
    """
    Deterministic AST transformer for CWE-79 (Reflected/DOM XSS).
    Wraps dynamic expressions inside HTML responses or strings with `html.escape(...)`.
    """

    @property
    def rule(self) -> RemediationRule:
        return RemediationRule.XSS_HTML_ESCAPE

    @staticmethod
    def _is_already_escaped(node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Call):
            func = node.func
            leaf = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
            if leaf in _ESCAPE_FUNC_LEAVES:
                return True
        return False

    @staticmethod
    def _wrap_html_escape(expr: ast.AST) -> ast.Call:
        return ast.Call(
            func=ast.Attribute(value=ast.Name(id="html", ctx=ast.Load()), attr="escape", ctx=ast.Load()),
            args=[expr],
            keywords=[],
        )

    @staticmethod
    def _has_html_import(tree: ast.AST) -> bool:
        for stmt in getattr(tree, "body", []):
            if isinstance(stmt, ast.Import):
                if any(a.name == "html" and (a.asname is None or a.asname == "html") for a in stmt.names):
                    return True
        return False

    @staticmethod
    def _insert_html_import(tree: ast.AST) -> None:
        body = getattr(tree, "body", None)
        if not isinstance(body, list):
            return
        insert_idx = 0
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            insert_idx = 1
        while insert_idx < len(body) and isinstance(body[insert_idx], ast.ImportFrom) and body[insert_idx].module == "__future__":
            insert_idx += 1
        imp_node = ast.Import(names=[ast.alias(name="html", asname=None)])
        ast.fix_missing_locations(imp_node)
        body.insert(insert_idx, imp_node)

    def _find_target_statement(self, tree: ast.AST, line_number: int) -> Optional[ast.stmt]:
        candidates = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.stmt)
            and getattr(node, "lineno", 0)
            and node.lineno <= line_number <= (node.end_lineno or node.lineno)
        ]
        if not candidates:
            return None
        return min(candidates, key=lambda n: (n.end_lineno or n.lineno) - n.lineno)

    def _escape_expr(self, expr: ast.AST) -> Tuple[ast.AST, bool]:
        if isinstance(expr, ast.Constant):
            return expr, False
        if self._is_already_escaped(expr):
            return expr, False
        if isinstance(expr, ast.JoinedStr):
            changed = False
            new_values = []
            for part in expr.values:
                if isinstance(part, ast.FormattedValue) and not self._is_already_escaped(part.value):
                    part.value = self._wrap_html_escape(part.value)
                    changed = True
                new_values.append(part)
            expr.values = new_values
            return expr, changed
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left, ch_l = self._escape_expr(expr.left)
            right, ch_r = self._escape_expr(expr.right)
            expr.left = left
            expr.right = right
            return expr, (ch_l or ch_r)
        if isinstance(expr, ast.Tuple):
            changed = False
            new_elts = []
            for idx, elt in enumerate(expr.elts):
                if idx == 0:
                    escaped, ch = self._escape_expr(elt)
                    new_elts.append(escaped)
                    changed = changed or ch
                else:
                    new_elts.append(elt)
            expr.elts = new_elts
            return expr, changed
        return self._wrap_html_escape(expr), True

    def _transform_stmt(self, stmt: ast.stmt) -> bool:
        if isinstance(stmt, ast.Return) and stmt.value is not None:
            val = stmt.value
            if isinstance(val, ast.Call):
                leaf = val.func.attr if isinstance(val.func, ast.Attribute) else (val.func.id if isinstance(val.func, ast.Name) else "")
                if leaf in _HTML_RESPONSE_FUNCS and val.args:
                    new_arg, changed = self._escape_expr(val.args[0])
                    if changed:
                        val.args[0] = new_arg
                        return True
                    return False
            if isinstance(val, (ast.JoinedStr, ast.BinOp, ast.Tuple)):
                new_val, changed = self._escape_expr(val)
                if changed:
                    stmt.value = new_val
                    return True
                return False

        for node in ast.walk(stmt):
            if isinstance(node, ast.Call):
                leaf = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else "")
                if leaf in _HTML_RESPONSE_FUNCS and node.args:
                    new_arg, changed = self._escape_expr(node.args[0])
                    if changed:
                        node.args[0] = new_arg
                        return True
        return False

    def can_transform(
        self,
        tree: ast.AST,
        finding: Dict[str, Any],
        source_code: str
    ) -> bool:
        line_number = int(finding.get("line_number", 0) or 0)
        stmt = self._find_target_statement(tree, line_number)
        if stmt is None:
            return False
        for node in ast.walk(stmt):
            if isinstance(node, ast.JoinedStr):
                return True
            if isinstance(node, ast.Call):
                leaf = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else "")
                if leaf in _HTML_RESPONSE_FUNCS and node.args:
                    return True
        return False

    def transform(
        self,
        tree: ast.AST,
        finding: Dict[str, Any],
        source_code: str
    ) -> Tuple[PatchStatus, Optional[str], Optional[str], Tuple[str, ...]]:
        line_number = int(finding.get("line_number", 0) or 0)
        stmt = self._find_target_statement(tree, line_number)
        if stmt is None:
            return (PatchStatus.UNSUPPORTED_CWE, None, None, (f"No statement found at line {line_number}",))

        changed = self._transform_stmt(stmt)
        if not changed:
            return (PatchStatus.UNSUPPORTED_CWE, None, None, ("No escapable dynamic HTML expression found",))

        if not self._has_html_import(tree):
            self._insert_html_import(tree)

        ast.fix_missing_locations(tree)
        try:
            patched_source = ast.unparse(tree)
            snippet = self.patched_statement_snippet(tree, source_code, line_number) or ""
            if not snippet.strip():
                return (PatchStatus.FAILED_SYNTAX, None, None, ("Empty patched snippet",))
            return (PatchStatus.SUCCESS, patched_source, snippet, ())
        except Exception as e:
            return (PatchStatus.FAILED_SYNTAX, None, None, (f"AST unparse failed: {e}",))
