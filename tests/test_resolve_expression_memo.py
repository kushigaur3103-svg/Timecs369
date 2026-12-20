from __future__ import annotations

import ast
import textwrap
import time

import ast_scanner
from ast_scanner import CodeLocation, NodeType, SecurityNode, TaintState, TaintTracker, TaintValue


def _make_sink(sink_id: str, file_path: str, line_start: int, cwe: str = "CWE-89",
               sink_type: str = "SQL_INJECTION", category: str = "SQL_INJECTION") -> SecurityNode:
    return SecurityNode(
        id=sink_id,
        node_type=NodeType.SINK,
        symbol="cursor.execute",
        operation="SQL_QUERY_EXECUTION",
        location=CodeLocation(file=file_path, line_start=line_start, line_end=line_start, column_start=0, column_end=0),
        metadata={"cwe": cwe, "sink_type": sink_type, "category": category},
    )


def test_diamond_dag_memo_bounds_calls_and_clears_local_state():
    # 18-level binary diamond: without memoization resolving v18 takes >2^18 calls.
    lines = ["from flask import request", "def f():", "    v0 = 'safe'"]
    for i in range(1, 19):
        lines.append(f"    v{i} = v{i - 1} + ':' + v{i - 1}")
    lines.append("    return v18")
    code = "\n".join(lines) + "\n"

    tracker = TaintTracker(source=code, file_path="diamond.py")
    tracker.analyze()
    # Ensure structural/standalone call with _cascade_node_memo=None uses bounded local memo and clears it.
    tracker._cascade_node_memo = None
    fn_scope = "diamond:function:f"
    ret_node = tracker.returns_by_scope[fn_scope][0]
    sink = _make_sink("S1", "diamond.py", 22)

    orig_impl = tracker._resolve_expression_impl
    calls = 0

    def counting_impl(*args, **kwargs):
        nonlocal calls
        calls += 1
        return orig_impl(*args, **kwargs)

    tracker._resolve_expression_impl = counting_impl
    t0 = time.perf_counter()
    res = tracker.resolve_expression(ret_node.value, sink, fn_scope, ret_node.lineno)
    elapsed = time.perf_counter() - t0

    assert res.state == TaintState.CLEAN
    assert calls < 300, f"Expected memoized diamond DAG < 300 calls, got {calls}"
    assert elapsed < 2.0, f"Expected fast resolution, took {elapsed:.3f}s"
    assert tracker._resolve_expr_local_memo is None
    assert tracker._resolve_expr_active is None
    assert tracker._resolve_expr_dirty is None


def test_mutual_recursion_safe_and_vulnerable_no_truncated_cache():
    safe_code = textwrap.dedent(
        """
        import sqlite3

        def a(x, n):
            if n <= 0:
                return "ok"
            return b(x, n - 1)

        def b(x, n):
            return a(x, n - 1)

        def handler():
            val = a("constant", 2)
            sqlite3.connect("db").execute(val)
        """
    ).lstrip("\n")

    vuln_code = textwrap.dedent(
        """
        import sqlite3
        from flask import request

        def a(x, n):
            if n <= 0:
                return x
            return b(x, n - 1)

        def b(x, n):
            return a(x, n - 1)

        def handler():
            user = request.args.get("id")
            val = a(user, 2)
            sqlite3.connect("db").execute("SELECT * FROM t WHERE id = " + val)
        """
    ).lstrip("\n")

    t_safe = TaintTracker(source=safe_code, file_path="cyc_safe.py")
    _, s_safe, e_safe = t_safe.analyze()
    safe_by_id = {s.id: s for s in s_safe}
    assert not any(safe_by_id[e.target_id].metadata.get("cwe") == "CWE-89" for e in e_safe if e.target_id in safe_by_id)

    t_vuln = TaintTracker(source=vuln_code, file_path="cyc_vuln.py")
    _, s_vuln, e_vuln = t_vuln.analyze()
    vuln_by_id = {s.id: s for s in s_vuln}
    assert any(vuln_by_id[e.target_id].metadata.get("cwe") == "CWE-89" for e in e_vuln if e.target_id in vuln_by_id)

    # Prove dirty cycle entries are never stored into the persistent memo.
    t_vuln._cascade_node_memo = {}
    t_vuln._resolve_expr_active = None
    t_vuln._resolve_expr_dirty = None
    a_scope = "cyc_vuln:function:a"
    a_ret = t_vuln.returns_by_scope[a_scope][1]  # return b(x, n - 1)
    sink = _make_sink("S_CYC", "cyc_vuln.py", 15)
    t_vuln.resolve_expression(
        a_ret.value, sink, a_scope, a_ret.lineno,
        call_context={"x": TaintValue(state=TaintState.TAINTED, source_id="SRC-1", confidence=1.0, path=["SRC-1"], last_operation="req")},
    )
    assert t_vuln._resolve_expr_active is None
    assert t_vuln._resolve_expr_dirty is None
    assert t_vuln._resolve_expr_cycle_memo is None
    assert t_vuln._resolve_expr_dep_stack is None


def test_call_context_isolation_returns_clean_and_tainted():
    code = textwrap.dedent(
        """
        def helper(p):
            return p + "_suffix"
        """
    ).lstrip("\n")
    tracker = TaintTracker(source=code, file_path="ctx.py")
    tracker.analyze()
    tracker._cascade_node_memo = {}

    h_scope = "ctx:function:helper"
    ret_node = tracker.returns_by_scope[h_scope][0]
    sink = _make_sink("S_CTX", "ctx.py", 20)

    clean_ctx = {"p": TaintValue(state=TaintState.CLEAN, confidence=1.0, path=[], last_operation="constant")}
    tainted_ctx = {"p": TaintValue(state=TaintState.TAINTED, source_id="SRC-99", confidence=1.0, path=["SRC-99"], last_operation="request.args.get")}

    r_clean = tracker.resolve_expression(ret_node.value, sink, h_scope, ret_node.lineno, call_context=clean_ctx)
    r_taint = tracker.resolve_expression(ret_node.value, sink, h_scope, ret_node.lineno, call_context=tainted_ctx)
    r_clean_again = tracker.resolve_expression(ret_node.value, sink, h_scope, ret_node.lineno, call_context=clean_ctx)

    assert r_clean.state == TaintState.CLEAN
    assert r_taint.state == TaintState.TAINTED
    assert r_taint.source_id == "SRC-99"
    assert r_clean_again.state == TaintState.CLEAN


def test_sink_location_line_start_separation_in_memo():
    code = textwrap.dedent(
        """
        def f():
            x = "hello"
            return x
        """
    ).lstrip("\n")
    tracker = TaintTracker(source=code, file_path="loc.py")
    tracker.analyze()
    tracker._cascade_node_memo = {}

    f_scope = "loc:function:f"
    ret_node = tracker.returns_by_scope[f_scope][0]
    sink_l10 = _make_sink("S10", "loc.py", 10)
    sink_l25 = _make_sink("S25", "loc.py", 25)
    sink_other = _make_sink("S10B", "other.py", 10)

    tracker.resolve_expression(ret_node.value, sink_l10, f_scope, ret_node.lineno)
    tracker.resolve_expression(ret_node.value, sink_l25, f_scope, ret_node.lineno)
    tracker.resolve_expression(ret_node.value, sink_other, f_scope, ret_node.lineno)

    ret_keys = [k for k in tracker._cascade_node_memo if k[0] == "resolve_expr" and k[1] == id(ret_node.value)]
    sink_ctxs = {k[4] for k in ret_keys}
    assert len(sink_ctxs) == 3, f"Expected 3 distinct sink contexts, got {sink_ctxs}"
    assert ("CWE-89", "SQL_INJECTION", "SQL_INJECTION", "loc.py", 10) in sink_ctxs
    assert ("CWE-89", "SQL_INJECTION", "SQL_INJECTION", "loc.py", 25) in sink_ctxs
    assert ("CWE-89", "SQL_INJECTION", "SQL_INJECTION", "other.py", 10) in sink_ctxs
