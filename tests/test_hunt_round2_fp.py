from __future__ import annotations

import textwrap

import ast_scanner
import cli


def _cwes(source: str, file_path: str = "sample.py") -> list[dict]:
    code = textwrap.dedent(source).lstrip("\n")
    tracker = ast_scanner.TaintTracker(source=code, file_path=file_path)
    _, _, edges = tracker.analyze()
    return cli._findings_for(tracker, edges)


# 1. Hardcoded literal tuple/list loop interpolation (CWE-652 XPath + CWE-89 list-comp)
def test_cwe652_and_cwe89_literal_loop_pairs():
    safe_xpath = """
    from lxml import html
    def find_inputs(doc):
        found = []
        for p in ("A", "B"):
            found.extend(doc.xpath(f"//input[@name='{p}']"))
        return found
    """
    assert [f for f in _cwes(safe_xpath, "xp_safe.py") if f["cwe"] == "CWE-652"] == []

    vuln_xpath = """
    from lxml import html
    from flask import request
    def find_inputs(doc):
        p = request.args.get("p")
        return doc.xpath(f"//input[@name='{p}']")
    """
    assert any(f["cwe"] == "CWE-652" for f in _cwes(vuln_xpath, "xp_vuln.py"))

    safe_sql = """
    import sqlite3
    def query(conn, cols):
        metadata_columns = [c for c in ("a", "b") if c in cols]
        sql = "SELECT " + ", ".join(metadata_columns) + " FROM t"
        return conn.execute(sql)
    """
    assert [f for f in _cwes(safe_sql, "sql_safe.py") if f["cwe"] == "CWE-89"] == []

    vuln_sql = """
    import sqlite3
    from flask import request
    def query(conn):
        col = request.args.get("col")
        sql = "SELECT " + col + " FROM t"
        return conn.execute(sql)
    """
    assert any(f["cwe"] == "CWE-89" for f in _cwes(vuln_sql, "sql_vuln.py"))

    vuln_mutated_sql = textwrap.dedent(
        """
        import sqlite3
        from flask import request
        def query(conn):
            metadata_columns = ["a", "b"]
            metadata_columns.append(request.args.get("col"))
            sql = "SELECT " + ", ".join(metadata_columns) + " FROM t"
            return conn.execute(sql)
        """
    ).lstrip("\n")
    import ast as _ast
    tr_mut = ast_scanner.TaintTracker(source=vuln_mutated_sql, file_path="sql_mut_vuln.py")
    tr_mut.analyze()
    mut_tree = list(tr_mut.modules.values())[0]
    sql_assign = [n for n in _ast.walk(mut_tree) if isinstance(n, _ast.Assign) and isinstance(n.targets[0], _ast.Name) and n.targets[0].id == "sql"][0]
    assert ast_scanner._c89_statement_is_literal_only(
        sql_assign.value, tr_mut.assignments_by_scope, "sql_mut_vuln:function:query", sql_assign.lineno
    ) is False


# 2. CWE-532 constant-equality branch
def test_cwe532_const_equality_guard_pair():
    safe_log = """
    import logging
    logger = logging.getLogger(__name__)
    def check(api_token):
        if api_token == "public":
            logger.info("mode=%s", api_token)
    """
    assert [f for f in _cwes(safe_log, "log_safe.py") if f["cwe"] == "CWE-532"] == []

    vuln_log = """
    import logging
    logger = logging.getLogger(__name__)
    def check(api_token):
        logger.info("mode=%s", api_token)
    """
    assert any(f["cwe"] == "CWE-532" for f in _cwes(vuln_log, "log_vuln.py"))


# 3. CWE-862 Django Ninja auth inheritance
def test_cwe862_django_ninja_auth_pair():
    safe_ninja = """
    from django.http import HttpRequest
    from django.shortcuts import get_object_or_404
    from ninja import Router
    from myapp.models import Item
    router = Router(auth=my_auth)

    @router.post("/items/{item_id}")
    def get_item(request: HttpRequest, item_id: int):
        return get_object_or_404(Item, id=item_id)
    """
    assert [f for f in _cwes(safe_ninja, "ninja_api_safe.py") if f["cwe"] == "CWE-862"] == []

    vuln_override = """
    from django.http import HttpRequest
    from django.shortcuts import get_object_or_404
    from ninja import Router
    from myapp.models import Item
    router = Router(auth=my_auth)

    @router.post("/items/{item_id}", auth=None)
    def get_item(request: HttpRequest, item_id: int):
        return get_object_or_404(Item, id=item_id)
    """
    assert any(f["cwe"] == "CWE-862" for f in _cwes(vuln_override, "ninja_api_override.py"))

    vuln_unauthed = """
    from django.http import HttpRequest
    from django.shortcuts import get_object_or_404
    from ninja import Router
    from myapp.models import Item
    router = Router()

    @router.post("/items/{item_id}")
    def get_item(request: HttpRequest, item_id: int):
        return get_object_or_404(Item, id=item_id)
    """
    assert any(f["cwe"] == "CWE-862" for f in _cwes(vuln_unauthed, "ninja_api_unauthed.py"))

    vuln_empty_auth = """
    from django.http import HttpRequest
    from django.shortcuts import get_object_or_404
    from ninja import Router
    from myapp.models import Item
    router = Router(auth=[])

    @router.post("/items/{item_id}")
    def get_item(request: HttpRequest, item_id: int):
        return get_object_or_404(Item, id=item_id)
    """
    assert any(f["cwe"] == "CWE-862" for f in _cwes(vuln_empty_auth, "ninja_api_empty.py"))

    mixed_routers = """
    from django.http import HttpRequest
    from django.shortcuts import get_object_or_404
    from ninja import Router
    from myapp.models import Item
    admin_router = Router(auth=my_auth)
    public_router = Router()

    @admin_router.post("/admin/{item_id}")
    def admin_item(request: HttpRequest, item_id: int):
        return get_object_or_404(Item, id=item_id)

    @public_router.post("/public/{item_id}")
    def public_item(request: HttpRequest, item_id: int):
        return get_object_or_404(Item, id=item_id)
    """
    mixed_862 = [f for f in _cwes(mixed_routers, "ninja_api_mixed.py") if f["cwe"] == "CWE-862"]
    assert len(mixed_862) == 1 and mixed_862[0]["line"] >= 12, mixed_862


# 4. CWE-918 non-request sinks (dict assignment & httpx.URL.copy_with)
def test_cwe918_non_request_sinks_pair():
    safe_dict = """
    from flask import request
    def form_init():
        initial = {}
        initial["url"] = "https://" + request.args.get("host")
        return initial
    """
    assert [f for f in _cwes(safe_dict, "ssrf_dict.py") if f["cwe"] == "CWE-918"] == []

    safe_copy = """
    import httpx
    from flask import request
    def rewrite():
        base = httpx.URL("https://example.com")
        return base.copy_with(host=request.args.get("host"))
    """
    assert [f for f in _cwes(safe_copy, "ssrf_copy.py") if f["cwe"] == "CWE-918"] == []

    safe_copy_req = """
    import httpx
    def rewrite(request, formatted_ip):
        new_url = request.url.copy_with(host=formatted_ip)
        return httpx.Request(method=request.method, url=new_url)
    """
    assert [f for f in _cwes(safe_copy_req, "network.py") if f["cwe"] == "CWE-918"] == []

    vuln_http = """
    import requests
    from flask import request
    def fetch():
        url = request.args.get("url")
        return requests.get(url)
    """
    assert any(f["cwe"] == "CWE-918" for f in _cwes(vuln_http, "ssrf_vuln.py"))


# 5. CWE-22 sanitizers: PurePosixPath + parts guard & Django safe_join
def test_cwe22_pureposix_and_safe_join_pair():
    safe_posix = """
    from pathlib import Path, PurePosixPath
    from flask import request
    def read_item():
        base = Path("/srv/data")
        rel = request.args.get("path")
        p = PurePosixPath(rel)
        if p.is_absolute() or any(part in ("", ".", "..") for part in p.parts):
            raise ValueError("bad path")
        return open(str(base / p)).read()
    """
    assert [f for f in _cwes(safe_posix, "c22_posix.py") if f["cwe"] == "CWE-22"] == []

    safe_dj = """
    from django.utils._os import safe_join
    from flask import request
    def read_item():
        rel = request.args.get("path")
        return open(safe_join("/srv/data", rel)).read()
    """
    assert [f for f in _cwes(safe_dj, "c22_safe_join.py") if f["cwe"] == "CWE-22"] == []

    vuln_open = """
    from flask import request
    def read_item():
        rel = request.args.get("path")
        return open(rel).read()
    """
    assert any(f["cwe"] == "CWE-22" for f in _cwes(vuln_open, "c22_vuln.py"))

    vuln_custom_safe_join = """
    from flask import request
    def safe_join(base, rel):
        return base + "/" + rel
    def read_item():
        rel = request.args.get("path")
        return open(safe_join("/srv/data", rel)).read()
    """
    assert any(f["cwe"] == "CWE-22" for f in _cwes(vuln_custom_safe_join, "c22_custom_sj.py"))

    vuln_dotdot_only = """
    from pathlib import Path, PurePosixPath
    from flask import request
    def read_item():
        base = Path("/srv/data")
        rel = request.args.get("path")
        p = PurePosixPath(rel)
        if any(part in ("", ".", "..") for part in p.parts):
            raise ValueError("bad path")
        return open(str(base / p)).read()
    """
    assert any(f["cwe"] == "CWE-22" for f in _cwes(vuln_dotdot_only, "c22_dotdot_only.py"))


# 6. CWE-915 DRF ModelSerializer allowlist + CWE-20 POST flag equality check
def test_cwe915_drf_allowlist_and_cwe20_flag_check_pairs():
    safe_drf = """
    from rest_framework import serializers
    from flask import request

    class ProfileSerializer(serializers.ModelSerializer):
        class Meta:
            fields = ("display_name", "bio")

    def update_user(user):
        ser = ProfileSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        for k, v in ser.validated_data.items():
            setattr(user, k, v)
    """
    assert [f for f in _cwes(safe_drf, "drf_safe.py") if f["cwe"] == "CWE-915"] == []

    vuln_drf = """
    from rest_framework import serializers
    from flask import request

    class ProfileSerializer(serializers.ModelSerializer):
        class Meta:
            fields = ("display_name", "is_superuser")

    def update_user(user):
        ser = ProfileSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        for k, v in ser.validated_data.items():
            setattr(user, k, v)
    """
    assert any(f["cwe"] == "CWE-915" for f in _cwes(vuln_drf, "drf_vuln.py"))

    safe_c20 = """
    def view(request, form):
        if form.is_valid():
            if request.POST.get("flag") == "1":
                return "ok"
    """
    assert [f for f in _cwes(safe_c20, "c20_safe.py") if f["cwe"] == "CWE-20"] == []

    vuln_c20 = """
    def view(request, form):
        if form.is_valid():
            x = request.POST.get("flag")
            return x
    """
    assert any(f["cwe"] == "CWE-20" for f in _cwes(vuln_c20, "c20_vuln.py"))


# 7. CWE-776 lxml.html.fromstring HTML parser exclusion
def test_cwe776_lxml_html_vs_xml_pair():
    safe_html = """
    from lxml.html import fromstring
    def parse_doc(body):
        return fromstring(body)
    """
    assert [f for f in _cwes(safe_html, "xml_safe.py") if f["cwe"] == "CWE-776"] == []

    vuln_xml = """
    import xml.etree.ElementTree as ET
    def parse_doc(body):
        return ET.fromstring(body)
    """
    assert any(f["cwe"] == "CWE-776" for f in _cwes(vuln_xml, "xml_vuln.py"))


# 8. Cross-file DRF self.get_serializer() -> serializer_class -> ModelSerializer
def test_cwe915_cross_file_get_serializer_pair():
    safe_files = {
        "paperless/serialisers.py": textwrap.dedent(
            """
            from rest_framework import serializers
            class ProfileSerializer(serializers.ModelSerializer):
                class Meta:
                    fields = ("email", "first_name", "last_name")
            """
        ).lstrip("\n"),
        "paperless/views.py": textwrap.dedent(
            """
            from rest_framework.generics import GenericAPIView
            from paperless.serialisers import ProfileSerializer
            class ProfileView(GenericAPIView):
                serializer_class = ProfileSerializer
                def patch(self, request):
                    serializer = self.get_serializer(data=request.data)
                    serializer.is_valid(raise_exception=True)
                    user = self.request.user
                    for key, value in serializer.validated_data.items():
                        setattr(user, key, value)
            """
        ).lstrip("\n"),
    }
    tr_safe = ast_scanner.TaintTracker(files=safe_files)
    _, _, e_safe = tr_safe.analyze()
    assert [f for f in cli._findings_for(tr_safe, e_safe) if f["cwe"] == "CWE-915"] == []

    vuln_files = {
        "paperless/serialisers.py": textwrap.dedent(
            """
            from rest_framework import serializers
            class ProfileSerializer(serializers.ModelSerializer):
                class Meta:
                    fields = ("email", "is_staff")
            """
        ).lstrip("\n"),
        "paperless/views.py": safe_files["paperless/views.py"],
    }
    tr_vuln = ast_scanner.TaintTracker(files=vuln_files)
    _, _, e_vuln = tr_vuln.analyze()
    assert any(f["cwe"] == "CWE-915" for f in cli._findings_for(tr_vuln, e_vuln))


# 9. Low-RAM wave-mode regression test (must not crash on call_sites_by_target append)
def test_low_ram_wave_mode_matches_inline_without_crash():
    files = {
        "pkg/helpers.py": textwrap.dedent(
            """
            import sqlite3
            def run_query(q):
                return sqlite3.connect("app.db").execute(q)
            """
        ).lstrip("\n"),
        "pkg/views.py": textwrap.dedent(
            """
            from flask import request
            from pkg.helpers import run_query
            def endpoint():
                uid = request.args.get("id")
                return run_query("SELECT * FROM users WHERE id = " + uid)
            """
        ).lstrip("\n"),
        "pkg/util.py": "def noop(x):\n    return x\n",
        "pkg/extra.py": textwrap.dedent(
            """
            from pkg.util import noop
            def call_noop():
                return noop("ok")
            """
        ).lstrip("\n"),
    }
    tr_inline = ast_scanner.TaintTracker(files=dict(files), max_workers=1)
    _, _, e_inline = tr_inline.analyze()
    f_inline = sorted({(f["file"], f["line"], f["cwe"]) for f in cli._findings_for(tr_inline, e_inline)})

    tr_wave = ast_scanner.TaintTracker(files=dict(files), max_workers=1, low_ram_wave_size=2)
    try:
        _, _, e_wave = tr_wave.analyze()
        f_wave = sorted({(f["file"], f["line"], f["cwe"]) for f in cli._findings_for(tr_wave, e_wave)})
    finally:
        tr_wave._wave_store.close()

    assert f_wave == f_inline
    assert any(cwe == "CWE-89" for _, _, cwe in f_wave)
