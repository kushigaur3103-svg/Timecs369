"""Regression tests for `_c400_receiver_is_http_client_outgoing_request` (`self.classes` set lookup)."""

import ast

from ast_scanner import TaintTracker


def _c400_lines(code: str) -> set[int]:
    tracker = TaintTracker(files={"sample.py": code}, max_workers=1, audit_all=True)
    _sources, sinks, edges = tracker.analyze()
    by_id = {sink.id: sink for sink in sinks}
    return {
        by_id[edge.target_id].location.line_start
        for edge in edges
        if edge.target_id in by_id
        and by_id[edge.target_id].metadata.get("cwe") == "CWE-400"
    }


def test_basetransport_request_read_no_attribute_error_and_suppressed():
    code = """
import httpx


class _TestClientTransport(httpx.BaseTransport):
    def handle_request(self, request):
        body = request.read()
        return body
"""
    assert _c400_lines(code) == set()


def test_auth_subclass_non_web_request_read_suppressed():
    code = """
from requests.auth import AuthBase


class CustomAuth(AuthBase):
    def __call__(self, prepared_request):
        _ = prepared_request.read()
        return prepared_request
"""
    assert _c400_lines(code) == set()


def test_non_client_class_request_read_not_suppressed_and_no_error():
    code = """
from fastapi import Request


class CustomHandler:
    def process(self, request: Request):
        return request.read()
"""
    tracker = TaintTracker(files={"sample.py": code}, max_workers=1, audit_all=True)
    _sources, _sinks, _edges = tracker.analyze()
    tree = tracker.modules["sample"]
    call_node = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "read")
    assert tracker._c400_receiver_is_http_client_outgoing_request(
        call_node.func.value,
        "sample:function:CustomHandler.process",
        "sample",
    ) is False


def test_unlinked_receiver_uses_module_class_table_fallback():
    code = """
import httpx


class _Transport(httpx.AsyncBaseTransport):
    def handle(self, request):
        return request.read()
"""
    tracker = TaintTracker(files={"sample.py": code}, max_workers=1, audit_all=True)
    tracker.analyze()
    detached_receiver = ast.Name(id="request", ctx=ast.Load())
    assert tracker._c400_receiver_is_http_client_outgoing_request(
        detached_receiver,
        "sample:function:_Transport.handle",
        "sample",
    ) is True
