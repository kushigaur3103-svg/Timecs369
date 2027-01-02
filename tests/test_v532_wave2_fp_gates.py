import ast
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import cli
from ast_scanner import TaintTracker
from cross_file_engine import CrossFileTaintEngine
from function_summarizer import FunctionSummarizer, FunctionSummary, sanitizer_cwes_for_call
from scanners.secret_scanner import audit_secret_files
from secret_scanner import scan_text
from symbol_indexer import GlobalSymbolIndex
from tcs import fp_gate


def _run_cross_file(file_map: dict[str, str]) -> set[tuple[str, str]]:
    """Return {(file_basename, cwe)} reported by CrossFileTaintEngine on file_map."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, src in file_map.items():
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(src, encoding="utf-8")
        engine = CrossFileTaintEngine(str(root))
        findings = engine.run()
        return {(Path(f.caller_file).name, f.cwe) for f in findings}


class TestV532Wave2FpGates(unittest.TestCase):
    def test_cwe117_debug_stays_potential_while_info_promotes(self):
        src = (
            "import logging\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/a')\n"
            "def dbg():\n"
            "    u = request.args.get('u')\n"
            "    logging.debug('u=%s', u)\n"
            "@app.get('/b')\n"
            "def inf():\n"
            "    u = request.args.get('u')\n"
            "    logging.info('u=%s', u)\n"
        )
        tr = TaintTracker(files={"app.py": src}, audit_all=True)
        _s, _sk, edges = tr.analyze()
        findings = {f["line"]: f for f in cli._findings_for(tr, edges) if f["cwe"] == "CWE-117"}
        self.assertEqual(findings[7]["confidence"], "MEDIUM")
        self.assertEqual(findings[7]["proof_kind"], "POTENTIAL")
        self.assertEqual(findings[11]["confidence"], "HIGH")
        self.assertEqual(findings[11]["proof_kind"], "TAINT_PROOF")

    def test_pem_blank_lines_after_comment_header_stays_loud(self):
        pem_two_blanks = (
            "key: |\n"
            "  -----BEGIN PRIVATE KEY----- # ...\n"
            "\n"
            "\n"
            "  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n"
            "  -----END PRIVATE KEY-----\n"
        )
        self.assertEqual(len(scan_text(pem_two_blanks, "server.py")), 1)
        self.assertEqual(len(audit_secret_files({"config.yaml": pem_two_blanks})), 1)

    def test_fp_gate_single_source_of_truth_and_tier_triage(self):
        self.assertIs(cli.CONFIDENCE_ORDER, fp_gate.CONFIDENCE_ORDER)
        self.assertIs(cli.SEVERITY_ORDER, fp_gate.SEVERITY_ORDER)
        self.assertIs(cli.LOW_CONFIDENCE_SINK_TYPES, fp_gate.LOW_CONFIDENCE_SINK_TYPES)
        self.assertIs(cli.HYGIENE_AUDIT_CWES, fp_gate.HYGIENE_AUDIT_CWES)
        self.assertIs(cli.EXPLOITABLE_MEDIUM_CWES, fp_gate.EXPLOITABLE_MEDIUM_CWES)
        self.assertIs(cli._CONTEXT_FREE_HIGH_SOURCE_IDS, fp_gate.CONTEXT_FREE_HIGH_SOURCE_IDS)

        def cls(source_id, cat="GENERIC"):
            edge = SimpleNamespace(kind="CONFIRMED_DATA_FLOW", source_id=source_id, proof_graph=None)
            sink = SimpleNamespace(metadata={"sink_type": cat, "category": cat})
            return cli._classify_finding_confidence(edge, sink, {})

        for high_id in ("SUBPROCESS_WILDCARD_INJECTION", "HARDCODED_SECRET_KEY", "PERMISSIVE_CORS_POLICY", "SESSION_FIXATION"):
            self.assertEqual(cls(high_id), ("HIGH", "CONTEXT_FREE"), high_id)

        for med_id in (
            "URL_FOR_EXTERNAL_TRUE",
            "DYNAMIC_URLLIB_FETCH",
            "TWIML_XML_INJECTION",
            "INSECURE_UUID1",
            "HARDCODED_CONFIG",
            "HARDCODED_ENV_CONFIG",
            "INSECURE_SOCKET_BINDING",
            "UNBOUNDED_RESOURCE_ALLOCATION",
            "CLEARTEXT_HTTP_TRANSMISSION",
            "DIAGNOSTIC_INFO_EXPOSURE",
        ):
            self.assertEqual(cls(med_id), ("MEDIUM", "SYNTHETIC_PATTERN"), med_id)

        self.assertEqual(cls("NAN_UNVALIDATED_CONVERSION", "TYPE_CONFUSION"), ("LOW", "HEURISTIC_LOW"))
        self.assertEqual(cls("MUTABLE_DEFAULT_ARGUMENT", "INSECURE_DEFAULT_INITIALIZATION"), ("LOW", "HEURISTIC_LOW"))

    def test_hardcoded_config_split_secret_key_vs_env(self):
        src = (
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "app.config['SECRET_KEY'] = 'literal-key'\n"
            "app.config['ENV'] = 'development'\n"
        )
        tr = TaintTracker(files={"cfg.py": src}, audit_all=True)
        _s, _sk, edges = tr.analyze()
        by_line = {f["line"]: f for f in cli._findings_for(tr, edges) if f["cwe"] == "CWE-489"}
        self.assertEqual((by_line[3]["confidence"], by_line[3]["proof_kind"]), ("HIGH", "CONTEXT_FREE"))
        self.assertEqual((by_line[4]["confidence"], by_line[4]["proof_kind"]), ("MEDIUM", "SYNTHETIC_PATTERN"))

    def test_function_summary_from_dict_backwards_compat(self):
        old_payload = {
            "qualname": "clean",
            "file_path": "m.py",
            "lineno": 1,
            "params": ["x"],
            "tainted_returns": [0],
            "param_sinks": [],
            "is_sanitizer": True,
        }
        rebuilt = FunctionSummary.from_dict(old_payload)
        self.assertEqual(rebuilt.sanitized_cwes, frozenset())
        self.assertNotIn("CWE-89", sanitizer_cwes_for_call("html.escape"))
        self.assertIn("CWE-79", sanitizer_cwes_for_call("html.escape"))
        self.assertEqual(sanitizer_cwes_for_call("re.escape"), frozenset({"CWE-1333"}))
        self.assertEqual(sanitizer_cwes_for_call("shlex.quote"), frozenset({"CWE-78"}))
        self.assertEqual(sanitizer_cwes_for_call("quote"), frozenset())
        self.assertNotIn("CWE-328", sanitizer_cwes_for_call("md5"))

    def test_cwe_aware_cross_file_sanitizers_paired(self):
        sinks_py = (
            "import os, sqlite3\n"
            "def run_sql(q):\n"
            "    return sqlite3.connect(':memory:').execute('SELECT * FROM t WHERE a=' + q)\n"
            "def run_cmd(c):\n"
            "    return os.system(c)\n"
        )
        helpers_py = (
            "import html, re, shlex\n"
            "def esc_html(v): return html.escape(v)\n"
            "def esc_sh(v): return shlex.quote(v)\n"
            "def esc_re(v): return re.escape(v)\n"
            "def as_int(v): return int(v)\n"
        )
        # 1. html.escape wrapper keeps CWE-89 and CWE-78
        hits_html = _run_cross_file({
            "sinks.py": sinks_py,
            "helpers.py": helpers_py,
            "views.py": (
                "from helpers import esc_html\n"
                "from sinks import run_sql, run_cmd\n"
                "def v(request):\n"
                "    x = esc_html(request.GET.get('x'))\n"
                "    run_sql(x)\n"
                "    run_cmd(x)\n"
            ),
        })
        self.assertIn(("views.py", "CWE-89"), hits_html)
        self.assertIn(("views.py", "CWE-78"), hits_html)

        # 2. shlex.quote wrapper suppresses CWE-78, keeps CWE-89
        hits_sh = _run_cross_file({
            "sinks.py": sinks_py,
            "helpers.py": helpers_py,
            "views.py": (
                "from helpers import esc_sh\n"
                "from sinks import run_sql, run_cmd\n"
                "def v(request):\n"
                "    x = esc_sh(request.GET.get('x'))\n"
                "    run_sql(x)\n"
                "    run_cmd(x)\n"
            ),
        })
        self.assertNotIn(("views.py", "CWE-78"), hits_sh)
        self.assertIn(("views.py", "CWE-89"), hits_sh)

        # 3. re.escape wrapper keeps CWE-89 and CWE-78
        hits_re = _run_cross_file({
            "sinks.py": sinks_py,
            "helpers.py": helpers_py,
            "views.py": (
                "from helpers import esc_re\n"
                "from sinks import run_sql, run_cmd\n"
                "def v(request):\n"
                "    x = esc_re(request.GET.get('x'))\n"
                "    run_sql(x)\n"
                "    run_cmd(x)\n"
            ),
        })
        self.assertIn(("views.py", "CWE-89"), hits_re)
        self.assertIn(("views.py", "CWE-78"), hits_re)

        # 4. int wrapper suppresses CWE-89 and CWE-78
        hits_int = _run_cross_file({
            "sinks.py": sinks_py,
            "helpers.py": helpers_py,
            "views.py": (
                "from helpers import as_int\n"
                "from sinks import run_sql, run_cmd\n"
                "def v(request):\n"
                "    x = as_int(request.GET.get('x'))\n"
                "    run_sql(x)\n"
                "    run_cmd(x)\n"
            ),
        })
        self.assertEqual(hits_int, set())

        # 5. Summary-level XSS contract check for html.escape vs re.escape vs shlex.quote
        tree = ast.parse(helpers_py)
        with tempfile.TemporaryDirectory() as tmp:
            summ = FunctionSummarizer(GlobalSymbolIndex(tmp))
            summ.summarize_module("helpers", "helpers.py", tree)
        self.assertEqual(summ.summaries[("helpers", "esc_html")].sanitized_cwes, frozenset({"CWE-79", "CWE-1336"}))
        self.assertEqual(summ.summaries[("helpers", "esc_re")].sanitized_cwes, frozenset({"CWE-1333"}))
        self.assertEqual(summ.summaries[("helpers", "esc_sh")].sanitized_cwes, frozenset({"CWE-78"}))

    def test_cwe776_paired_safe_vs_unsafe_and_callee_message(self):
        src = (
            "import xml.etree.ElementTree as ET\n"
            "import lxml.etree as LET\n"
            "def f(data):\n"
            "    ET.fromstring(data)\n"
            "    ET.fromstring('<root><item/></root>')\n"
            "    p = LET.XMLParser(resolve_entities=False, no_network=True)\n"
            "    LET.fromstring(data, parser=p)\n"
        )
        tr = TaintTracker(files={"x.py": src}, audit_all=False)
        _s, _sk, edges = tr.analyze()
        c776 = {f["line"]: f for f in cli._findings_for(tr, edges) if f["cwe"] == "CWE-776"}
        self.assertIn(4, c776)
        self.assertIn("fromstring", c776[4]["message"])
        self.assertNotIn(5, c776)
        self.assertNotIn(7, c776)

        defused = (
            "import defusedxml.ElementTree as DET\n"
            "def g(data):\n"
            "    return DET.fromstring(data)\n"
        )
        tr_d = TaintTracker(files={"d.py": defused}, audit_all=False)
        _s2, _sk2, e2 = tr_d.analyze()
        self.assertEqual([f for f in cli._findings_for(tr_d, e2) if f["cwe"] == "CWE-776"], [])

    def test_cwe22_containment_guards_vs_uncontained_and_prefix_collision(self):
        src = (
            "import os\n"
            "from pathlib import Path\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "BASE = '/app/data'\n"
            "BASE_P = Path('/app/data').resolve()\n"
            "@app.get('/bad_abs')\n"
            "def bad_abs():\n"
            "    p = os.path.abspath(request.args['f'])\n"
            "    return open(p).read()\n"
            "@app.get('/bad_real')\n"
            "def bad_real():\n"
            "    p = os.path.realpath(request.args['f'])\n"
            "    return open(p).read()\n"
            "@app.get('/bad_prefix')\n"
            "def bad_prefix():\n"
            "    p = os.path.realpath(os.path.join(BASE, request.args['f']))\n"
            "    if not p.startswith(BASE):\n"
            "        raise ValueError('bad')\n"
            "    return open(p).read()\n"
            "@app.get('/ok_rel')\n"
            "def ok_rel():\n"
            "    p = (BASE_P / request.args['f']).resolve()\n"
            "    if not p.is_relative_to(BASE_P):\n"
            "        raise ValueError('bad')\n"
            "    return open(p).read()\n"
            "@app.get('/ok_common')\n"
            "def ok_common():\n"
            "    p = os.path.realpath(os.path.join(BASE, request.args['f']))\n"
            "    if os.path.commonpath([BASE, p]) != BASE:\n"
            "        raise ValueError('bad')\n"
            "    return open(p).read()\n"
            "@app.get('/ok_sep')\n"
            "def ok_sep():\n"
            "    p = os.path.realpath(os.path.join(BASE, request.args['f']))\n"
            "    if not p.startswith(BASE + os.sep):\n"
            "        raise ValueError('bad')\n"
            "    return open(p).read()\n"
        )
        tr = TaintTracker(files={"paths.py": src}, audit_all=False)
        _s, _sk, edges = tr.analyze()
        c22_lines = {f["line"] for f in cli._findings_for(tr, edges) if f["cwe"] == "CWE-22"}
        self.assertIn(10, c22_lines)  # bad_abs
        self.assertIn(14, c22_lines)  # bad_real
        self.assertIn(20, c22_lines)  # bad_prefix (bare startswith)
        self.assertNotIn(26, c22_lines)  # ok_rel
        self.assertNotIn(32, c22_lines)  # ok_common
        self.assertNotIn(38, c22_lines)  # ok_sep



class TestWave2Audit60xFixes(unittest.TestCase):
    def test_cwe776_parse_filename_and_fake_parser_stay_loud(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src = "\n".join([
            "import xml.etree.ElementTree as ET",
            "def safe_const_str():",
            "    return ET.fromstring('<root><a/></root>')  # FP_CONST_STR",
            "def tp_parse_file():",
            "    return ET.parse('upload.xml')  # TP_PARSE_FILE",
            "def FakeParser(**kw):",
            "    return kw",
            "def tp_fake_parser(raw):",
            "    p = FakeParser(resolve_entities=False, no_network=True)",
            "    return ET.fromstring(raw, parser=p)  # TP_FAKE_PARSER",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "xml_app.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, _ = tr.analyze()
            c776_lines = {s.location.line_start for s in sinks if s.metadata.get("cwe") == "CWE-776"}
        self.assertNotIn(3, c776_lines)
        self.assertIn(5, c776_lines)
        self.assertIn(10, c776_lines)

    def test_cwe22_inverted_or_bogus_commonpath_stays_loud(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src = "\n".join([
            "import os",
            "from flask import Flask, request",
            "app = Flask(__name__)",
            "BASE = '/app/data'",
            "@app.get('/inv')",
            "def tp_inverted():",
            "    t = os.path.realpath(request.args['p'])",
            "    if os.path.commonpath([BASE, t]) == t:",
            "        return open(t).read()  # TP_INV",
            "@app.get('/bogus')",
            "def tp_bogus_rhs():",
            "    t = os.path.realpath(request.args['p'])",
            "    if os.path.commonpath([BASE, t]) != '/other':",
            "        return ''",
            "    return open(t).read()  # TP_BOGUS",
            "@app.get('/ok')",
            "def fp_valid():",
            "    t = os.path.realpath(request.args['p'])",
            "    if os.path.commonpath([BASE, t]) != BASE:",
            "        return ''",
            "    return open(t).read()  # FP_VALID",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "path_app.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            c22_lines = {
                smap[e.target_id].location.line_start
                for e in edges
                if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == "CWE-22"
            }
        self.assertIn(9, c22_lines)
        self.assertIn(15, c22_lines)
        self.assertNotIn(21, c22_lines)

    def test_function_summarizer_escape_body_replaces_name_heuristic(self):
        import ast
        import tempfile
        from pathlib import Path
        from function_summarizer import FunctionSummarizer
        from symbol_indexer import GlobalSymbolIndex

        src = "\n".join([
            "import shlex",
            "def escape(cmd):",
            "    safe = shlex.quote(cmd)",
            "    return safe",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "m.py"
            fp.write_text(src, encoding="utf-8")
            tree = ast.parse(src)
            sm = FunctionSummarizer(GlobalSymbolIndex(tmp)).summarize_module("m", str(fp), tree)
        fn = next(s for s in sm if s.qualname == "escape" or s.qualname.endswith(".escape"))
        self.assertTrue(fn.is_sanitizer)
        self.assertEqual(fn.sanitized_cwes, frozenset({"CWE-78"}))

    def test_scanners_secret_scanner_placeholder_then_short_real_key(self):
        from scanners.secret_scanner import _is_truncated_pem_doc_example

        line = '{"d":"-----BEGIN PRIVATE KEY-----\n...\n","k":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"}'
        first = line.index("-----BEGIN PRIVATE KEY-----")
        end1 = first + len("-----BEGIN PRIVATE KEY-----")
        second = line.index("-----BEGIN PRIVATE KEY-----", end1)
        end2 = second + len("-----BEGIN PRIVATE KEY-----")
        self.assertTrue(_is_truncated_pem_doc_example(line, first, end1, ()))
        self.assertFalse(_is_truncated_pem_doc_example(line, second, end2, ()))



class TestSaltStackFPBatch1(unittest.TestCase):
    def test_cwe326_getattr_tls12_fallback_vs_direct_tlsv1(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src = "\n".join([
            "import ssl",
            "def safe_fb():",
            "    return getattr(ssl, 'PROTOCOL_TLSv1_2', ssl.PROTOCOL_TLSv1)  # FP",
            "def bad_ctx():",
            "    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # TP",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "tls_app.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            lines = {smap[e.target_id].location.line_start for e in edges if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == "CWE-326"}
        self.assertNotIn(3, lines)
        self.assertIn(5, lines)

    def test_cwe287_auth_plugin_name_vs_password_compare(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src = "\n".join([
            "def pick_plugin(auth_plugin):",
            "    if auth_plugin == 'mysql_native_password':  # FP",
            "        return True",
            "    return False",
            "def bad_login(password):",
            "    if password == 'supersecret':  # TP",
            "        return True",
            "    return False",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "auth_app.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            lines = {smap[e.target_id].location.line_start for e in edges if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == "CWE-287"}
        self.assertNotIn(2, lines)
        self.assertIn(6, lines)

    def test_cli_consolidate_keeps_confidence_and_proof_kind_paired(self):
        import cli

        group = [
            {"cwe": "CWE-611", "file": "a.py", "line": 10, "severity": "HIGH", "confidence": "MEDIUM", "proof_kind": "SYNTHETIC_PATTERN", "message": "x"},
            {"cwe": "CWE-776", "file": "a.py", "line": 10, "severity": "MEDIUM", "confidence": "HIGH", "proof_kind": "CONTEXT_FREE", "message": "y"},
        ]
        out = cli.consolidate_findings(group)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["cwe"], "CWE-611")
        self.assertEqual(out[0]["confidence"], "HIGH")
        self.assertEqual(out[0]["proof_kind"], "CONTEXT_FREE")



class TestSaltStackFPBatch2(unittest.TestCase):
    def _edge_lines(self, src: str, filename: str, cwe: str) -> set[int]:
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / filename
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            return {
                smap[e.target_id].location.line_start
                for e in edges
                if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == cwe
            }

    def test_cwe287_auto_sentinel_vs_password_literal(self):
        src = "\n".join([
            "def wait_win(win_passwd):",
            "    if win_passwd and win_passwd == 'auto':  # FP",
            "        return True",
            "    if win_passwd == 'admin123':  # TP",
            "        return True",
            "    return False",
        ])
        lines = self._edge_lines(src, "ec2_win.py", "CWE-287")
        self.assertNotIn(2, lines)
        self.assertIn(4, lines)

    def test_cwe502_safe_param_default_wrapper_vs_rebind_and_unsafe_caller(self):
        safe_src = "\n".join([
            "import yaml",
            "class SaltYamlSafeLoader(yaml.SafeLoader):",
            "    pass",
            "def load(stream, Loader=SaltYamlSafeLoader):",
            "    return yaml.load(stream, Loader=Loader)  # FP",
            "def safe_load(stream, Loader=SaltYamlSafeLoader):",
            "    return yaml.load(stream, Loader=Loader)  # FP",
        ])
        self.assertEqual(self._edge_lines(safe_src, "safe_yl.py", "CWE-502"), set())

        rebind_src = "\n".join([
            "import yaml",
            "class SaltYamlSafeLoader(yaml.SafeLoader):",
            "    pass",
            "def bad_rebind(stream, Loader=SaltYamlSafeLoader):",
            "    Loader = yaml.UnsafeLoader",
            "    return yaml.load(stream, Loader=Loader)  # TP",
        ])
        self.assertIn(6, self._edge_lines(rebind_src, "rebind_yl.py", "CWE-502"))

        caller_src = "\n".join([
            "import yaml",
            "class SaltYamlSafeLoader(yaml.SafeLoader):",
            "    pass",
            "def wrap_load(stream, Loader=SaltYamlSafeLoader):",
            "    return yaml.load(stream, Loader=Loader)  # TP (unsafe caller)",
            "def run(data):",
            "    return wrap_load(data, Loader=yaml.UnsafeLoader)",
        ])
        self.assertIn(5, self._edge_lines(caller_src, "caller_yl.py", "CWE-502"))

    def test_cwe532_key_filepath_vs_key_bytes_and_secret_format_arg(self):
        src = "\n".join([
            "import logging",
            "log = logging.getLogger(__name__)",
            "def sign_fp(pki_dir, role):",
            "    if role == 'minion':",
            "        private_key = '{0}/minion.pem'.format(pki_dir)",
            "        log.debug('Signing with key %s', private_key)  # FP",
            "    else:",
            "        private_key = '{0}/master.pem'.format(pki_dir)",
            "        log.debug('Signing with key %s', private_key)  # FP",
            "def leak_bytes(path):",
            "    private_key = open(path).read()",
            "    log.debug('Signing with key %s', private_key)  # TP",
            "def leak_fmt(api_token):",
            "    private_key = '{0}/minion.pem'.format(api_token)",
            "    log.debug('Signing with key %s', private_key)  # TP",
        ])
        lines = self._edge_lines(src, "vault_log.py", "CWE-532")
        self.assertNotIn(6, lines)
        self.assertNotIn(9, lines)
        self.assertIn(12, lines)
        self.assertIn(15, lines)



class TestSaltStackFPBatch3(unittest.TestCase):
    def _edge_lines(self, src: str, filename: str, cwe: str) -> set[int]:
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / filename
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            return {
                smap[e.target_id].location.line_start
                for e in edges
                if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == cwe
            }

    def test_cwe611_tostring_reparse_vs_external_and_spoof(self):
        src = "\n".join([
            "import xml.etree.ElementTree as ET",
            "from xml.dom import minidom",
            "def tostring(x):",
            "    return x",
            "def fp_roundtrip(root):",
            "    return minidom.parseString(ET.tostring(root))  # FP",
            "def tp_network(r):",
            "    return minidom.parseString(r.text)  # TP",
            "def tp_spoof(r):",
            "    return minidom.parseString(tostring(r.text))  # TP",
        ])
        c611 = self._edge_lines(src, "xml_rt.py", "CWE-611")
        c776 = self._edge_lines(src, "xml_rt.py", "CWE-776")
        self.assertNotIn(6, c611 | c776)
        self.assertIn(8, c611 | c776)
        self.assertIn(10, c611 | c776)

    def test_cwe295_helper_default_true_vs_kw_and_positional_false(self):
        kw_src = "\n".join([
            "import requests",
            "def _make_post(url, data, verify=True):",
            "    return requests.post(url, data=data, verify=verify)  # FP dup",
            "def caller_kw(u, d):",
            "    return _make_post(u, d, verify=False)  # TP",
        ])
        kw_lines = self._edge_lines(kw_src, "asam_kw.py", "CWE-295")
        self.assertNotIn(3, kw_lines)
        self.assertIn(5, kw_lines)

        pos_src = "\n".join([
            "import requests",
            "def _make_post(url, data, verify=True):",
            "    return requests.post(url, data=data, verify=verify)  # TP (only site)",
            "def caller_pos(u, d):",
            "    return _make_post(u, d, False)",
        ])
        pos_lines = self._edge_lines(pos_src, "asam_pos.py", "CWE-295")
        self.assertIn(3, pos_lines)

    def test_cwe400_comment_line_self_reassign_vs_web_and_redos(self):
        fp_src = "\n".join([
            "import re",
            "def comment_line(path, regex, char='#', cmnt=True, backup='.bak'):",
            "    regex = '{0}({1}){2}'.format('^' if regex.startswith('^') else '', regex.lstrip('^').rstrip('$'), '$' if regex.endswith('$') else '')",
            "    regex = r'^{0}\\s*({1}){2}'.format(char, regex.lstrip('^').rstrip('$'), '$' if regex.endswith('$') else '')",
            "    with open(path) as fh:",
            "        for line in fh:",
            "            if re.match(regex, line):  # FP",
            "                return True",
            "    return False",
        ])
        fp_c400 = self._edge_lines(fp_src, "file_mod.py", "CWE-400")
        fp_c1333 = self._edge_lines(fp_src, "file_mod.py", "CWE-1333")
        self.assertNotIn(7, fp_c400 | fp_c1333)

        tp_web_src = "\n".join([
            "import re",
            "from flask import Flask, request",
            "app = Flask(__name__)",
            "@app.route('/search')",
            "def search():",
            "    pat = request.args['pat']",
            "    return str(bool(re.match(pat, 'abc')))  # TP",
        ])
        tp_web = (
            self._edge_lines(tp_web_src, "web_re.py", "CWE-400")
            | self._edge_lines(tp_web_src, "web_re.py", "CWE-1333")
        )
        self.assertIn(7, tp_web)

        tp_redos_src = "\n".join([
            "import re",
            "def check(s):",
            "    return bool(re.match(r'(a+)+', s))  # TP",
        ])
        tp_redos = (
            self._edge_lines(tp_redos_src, "redos_lit.py", "CWE-400")
            | self._edge_lines(tp_redos_src, "redos_lit.py", "CWE-1333")
        )
        self.assertIn(3, tp_redos)


class TestPhase1HotfixRegressions(unittest.TestCase):
    def test_c117_opaque_id_arg_handles_empty_and_kwonly_calls(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src = "\n".join([
            "import logging",
            "from flask import Flask, request",
            "app = Flask(__name__)",
            "logger = logging.getLogger(__name__)",
            "@app.route('/v')",
            "def view():",
            "    user_val = request.args.get('u')",
            "    logger.info()",
            "    logger.info(msg=user_val)",
            "    logger.info('hi %s', user_val)",
            "    return 'ok'",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "venafiapi.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, _ = tr.analyze()
        c117_lines = {s.location.line_start for s in sinks if s.metadata.get("cwe") == "CWE-117"}
        self.assertIn(9, c117_lines)
        self.assertIn(10, c117_lines)
        self.assertNotIn(8, c117_lines)

    def test_cwe601_referrer_fallback_vs_url_for_and_validated(self):
        from ast_scanner import TaintTracker

        src = "\n".join([
            "from flask import Flask, request, redirect, url_for",
            "app = Flask(__name__)",
            "@app.route('/tp_ref')",
            "def tp_ref():",
            "    return redirect(request.referrer or url_for('index'))",
            "@app.route('/tp_ref1')",
            "def tp_ref1():",
            "    return redirect(request.referer or url_for('index'))",
            "@app.route('/fp_urlfor')",
            "def fp_urlfor():",
            "    return redirect(url_for('index'))",
            "@app.route('/fp_val')",
            "def fp_val():",
            "    target = request.referrer or url_for('index')",
            "    if is_safe_url(target):",
            "        return redirect(target)",
            "    return redirect(url_for('index'))",
        ])
        for audit_all in (False, True):
            tr = TaintTracker(files={"app.py": src}, audit_all=audit_all)
            _, _, edges = tr.analyze()
            c601 = {f["line"]: f for f in cli._findings_for(tr, edges) if f["cwe"] == "CWE-601"}
            self.assertIn(5, c601, f"audit_all={audit_all} missed request.referrer fallback")
            self.assertIn(8, c601, f"audit_all={audit_all} missed request.referer fallback")
            self.assertNotIn(11, c601, f"audit_all={audit_all} falsely flagged url_for('index')")
            self.assertNotIn(16, c601, f"audit_all={audit_all} falsely flagged validated redirect")

    def test_cwe704_self_reassignment_preserves_low_clean_default_policy(self):
        from ast_scanner import TaintTracker

        src = "\n".join([
            "from flask import Flask, request",
            "app = Flask(__name__)",
            "@app.route('/pay')",
            "def pay():",
            "    amount = request.form.get('amount')",
            "    amount = float(amount)",
            "    if amount <= 0:",
            "        return 'bad'",
            "    return 'ok'",
            "@app.route('/safe')",
            "def safe():",
            "    val = float('1.5')",
            "    return str(val)",
        ])
        tr_all = TaintTracker(files={"app.py": src}, audit_all=True)
        _, sinks_all, edges_all = tr_all.analyze()
        self.assertIn(6, {s.location.line_start for s in sinks_all if s.metadata.get("cwe") == "CWE-704"})
        self.assertNotIn(12, {s.location.line_start for s in sinks_all if s.metadata.get("cwe") == "CWE-704"})
        self.assertTrue(any(f["cwe"] == "CWE-704" and f["line"] == 6 for f in cli._findings_for(tr_all, edges_all)))

        tr_clean = TaintTracker(files={"app.py": src}, audit_all=False)
        _, _, edges_clean = tr_clean.analyze()
        f_clean = [f for f in cli._findings_for(tr_clean, edges_clean) if f["cwe"] == "CWE-704"]
        self.assertTrue(f_clean)
        self.assertEqual(f_clean[0]["severity"], "LOW")
        self.assertEqual(f_clean[0]["proof_kind"], "HEURISTIC_LOW")
        kept, held = cli._apply_clean_default(f_clean)
        self.assertEqual(kept, [])
        self.assertEqual(len(held), 1)

    def test_cwe798_sql_format_clause_vs_real_password(self):
        from ast_scanner import TaintTracker

        cases = [
            ('password_sql = ",password=PASSWORD(%s)"\n', False),
            ("password_sql = \" password=PASSWORD('%s')\"\n", False),
            ('password_sql = "ALTER USER %s IDENTIFIED BY %s"\n', False),
            ('password = "real%sSecret123!"\n', True),
            ("password_sql = \",password=PASSWORD('RealSecret123')\"\n", True),
        ]
        for code, expect_loud in cases:
            tr = TaintTracker(files={"mysql.py": code}, audit_all=False)
            _, sinks, _ = tr.analyze()
            has_798 = any(s.metadata.get("cwe") == "CWE-798" for s in sinks)
            self.assertEqual(has_798, expect_loud, f"Unexpected CWE-798 verdict for {code!r}")

    def test_cwe611_tostring_rejects_local_fake_et_alias(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src = "\n".join([
            "import xml.etree.ElementTree as RealET",
            "from xml.dom import minidom",
            "class Fake:",
            "    def tostring(self, x):",
            "        return x",
            "def fp_real(root):",
            "    return minidom.parseString(RealET.tostring(root))",
            "def tp_spoof(r):",
            "    ET = Fake()",
            "    return minidom.parseString(ET.tostring(r.text))",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "xml_spoof.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            lines = {
                smap[e.target_id].location.line_start
                for e in edges
                if e.target_id in smap and smap[e.target_id].metadata.get("cwe") in ("CWE-611", "CWE-776")
            }
        self.assertNotIn(7, lines)
        self.assertIn(10, lines)

    def test_non_ast_emitters_backfill_truthful_proof_kind(self):
        import iac_auditor
        from scanners.sca_scanner import audit_sca_files

        df = "FROM python:3.11\nENTRYPOINT [\"python\", \"app.py\"]\n"
        iac_rows = iac_auditor.audit_dockerfile("Dockerfile", df, audit_all=False)
        self.assertTrue(iac_rows)
        # iac_auditor legacy rows are schema-pinned without proof_kind by container_iac_security_probe.py.
        self.assertTrue(all("proof_kind" not in r for r in iac_rows))

        sca_rows = audit_sca_files({"requirements.txt": "pyyaml==5.3.1\n"})
        self.assertTrue(sca_rows)
        self.assertTrue(all(r.get("proof_kind") == "MANIFEST_MATCH" for r in sca_rows))

        from scanners.sca_scanner import tag_reachability
        tagged = tag_reachability([dict(r) for r in sca_rows], {"yaml": ("app.py", 1)})
        self.assertTrue(all(r.get("reachability") == "REACHABLE" for r in tagged))
        self.assertTrue(all(r.get("proof_kind") == "IMPORT_REACHABILITY" for r in tagged))

        from sca_reachability.engine import refine_sca_findings_with_reachability
        downgraded = refine_sca_findings_with_reachability(
            [{**tagged[0], "file": "requirements-test.txt"}],
            {"requirements-test.txt": "pyyaml==5.3.1\n"},
            {},
            filter_unused_cves=True,
        )
        self.assertEqual(downgraded[0]["reachability"], "UNREACHABLE_MANIFEST_ONLY")
        self.assertEqual(downgraded[0]["proof_kind"], "MANIFEST_MATCH")

        sec_rows = audit_secret_files({"config.env": "API_KEY=ghp_" + "a1B2c3D4" * 5 + "\n"})
        self.assertTrue(sec_rows)
        self.assertTrue(all(r.get("proof_kind") == "SECRET_PATTERN" for r in sec_rows))

        cf = cli.CrossFinding("CWE-89", "a.py", 10, "cross", "HIGH")
        self.assertEqual(cf["proof_kind"], "CROSS_FILE_FLOW")
        self.assertGreater(cli._PROOF_KIND_RANK["TAINT_PROOF"], cli._PROOF_KIND_RANK["IMPORT_REACHABILITY"])
        self.assertGreater(cli._PROOF_KIND_RANK["IMPORT_REACHABILITY"], cli._PROOF_KIND_RANK["MANIFEST_MATCH"])
        self.assertGreaterEqual(cli._PROOF_KIND_RANK["TAINT_PROOF"], cli._PROOF_KIND_RANK["SECRET_PATTERN"])

    def test_cwe798_password_default_self_name_placeholder_vs_real_secret(self):
        from ast_scanner import TaintTracker

        src = "\n".join([
            "class SSHConnection:",
            "    def __init__(self, username='root', password='password', host='127.0.0.1'):",
            "        self.password = password",
            "def connect_bad(username='root', password='Zx9qLm4pK2v!'):",
            "    return username",
            "def assign_bad():",
            "    password = 'Zx9qLm4pK2v!'",
            "    return password",
        ])
        tr = TaintTracker(files={"vt_helper.py": src}, audit_all=False)
        _, sinks, _ = tr.analyze()
        c798_lines = {s.location.line_start for s in sinks if s.metadata.get("cwe") == "CWE-798"}
        self.assertNotIn(2, c798_lines)
        self.assertIn(4, c798_lines)
        self.assertIn(7, c798_lines)



class TestCWE798BarePasswordClause(unittest.TestCase):
    def test_bare_mysql_password_format_clause_vs_real_secret(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        tok = "Zx9qLm4pK2v!"
        src = "\n".join([
            "def build_q(flag):",
            "    if flag:",
            "        password_sql = 'PASSWORD(%(password)s)'  # FP (line 3)",
            "    else:",
            "        password_sql = 'PASSWORD(%s)'  # FP (line 5)",
            f"    password_sql_bad = \"PASSWORD('{tok}')\"  # TP (line 6)",
            f"    password = '{tok}'  # TP (line 7)",
            f"    passwd = 'pre%s{tok}'  # TP (line 8)",
            "    return password_sql, password_sql_bad, password, passwd",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "mysql_clause.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            lines = {
                smap[e.target_id].location.line_start
                for e in edges
                if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == "CWE-798"
            }
        self.assertNotIn(3, lines)
        self.assertNotIn(5, lines)
        self.assertIn(6, lines)
        self.assertIn(7, lines)
        self.assertIn(8, lines)



class TestCWE798ServiceUrlInPython(unittest.TestCase):
    def test_embedded_db_url_password_vs_safe_templates(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        tok = "Zx9qLm4pK2v8"
        src = "\n".join([
            f'db_url = "mysql://admin:{tok}@db.internal/app"  # TP (line 1)',
            f'DATABASE_URL = "postgresql://app:{tok}@db.internal:5432/prod"  # TP (line 2)',
            'broker = "sqla+mysql://airflow:airflow@localhost:3306/airflow"  # FP (line 3)',
            'dsn_fmt = "mysql://admin:%s@db.internal/app"  # FP (line 4)',
            'dsn_env = "postgresql://app:${DB_PASS}@db.internal/app"  # FP (line 5)',
            'dsn_dummy = "mysql://admin:password@localhost/app"  # FP (line 6)',
            'dsn_ex = "postgres://user:example_pass@db.internal/app"  # FP (line 7)',
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "db_cfg.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            lines = {
                smap[e.target_id].location.line_start
                for e in edges
                if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == "CWE-798"
            }
        self.assertIn(1, lines)
        self.assertIn(2, lines)
        for fp_ln in (3, 4, 5, 6, 7):
            self.assertNotIn(fp_ln, lines)



class TestCWE798CleanDefaultConstKeyScope(unittest.TestCase):
    def test_lowercase_kebab_secrets_stay_loud_outside_constants_py(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src_app = "\n".join([
            'API_KEY = "live_token_abc"',
            'print(API_KEY)',
            'password = "admin_password"',
            'connect(password)',
            'API_KEY_ALT = "x-api-key-actual-secret"',
            'connect(API_KEY_ALT)',
            'SECRET_KEY = "my_org_secret"',
            'connect(SECRET_KEY)',
        ])
        src_const = "\n".join([
            'API_KEY_NAME = "x-request-id"',
            'API_KEY_REAL = "Zx9qLm4pK2v!"',
        ])
        with tempfile.TemporaryDirectory() as tmp:
            app_fp = Path(tmp) / "cfg.py"
            con_fp = Path(tmp) / "constants.py"
            app_fp.write_text(src_app, encoding="utf-8")
            con_fp.write_text(src_const, encoding="utf-8")
            tr = TaintTracker(files={str(app_fp): src_app, str(con_fp): src_const}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            by_file = {}
            for e in edges:
                s = smap.get(e.target_id)
                if s and s.metadata.get("cwe") == "CWE-798":
                    name = Path(s.location.file).name
                    by_file.setdefault(name, set()).add(s.location.line_start)
        self.assertEqual(by_file.get("cfg.py", set()), {1, 3, 5, 7})
        self.assertNotIn(1, by_file.get("constants.py", set()))
        self.assertIn(2, by_file.get("constants.py", set()))


class TestCWE798LivePrefixTestFileSeverity(unittest.TestCase):
    def test_jwt_and_glpat_stay_critical_while_dummy_downgrades_low(self):
        import tempfile
        from pathlib import Path
        import cli
        from ast_scanner import TaintTracker

        jwt_tok = "eyJ" + "hbGciOiJIUzI1NiJ9"
        gl_tok = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
        pk_tok = "pk_live_" + "51AbCdEfGhIjKlMnOp"
        dummy_pw = "Zx9qLm4pK2v!"

        src_jwt = f'access_token = "{jwt_tok}"\nprint(access_token)\n'
        src_gl = f'gitlab_token = "{gl_tok}"\nprint(gitlab_token)\n'
        src_pk = f'api_key = "{pk_tok}"\nprint(api_key)\n'
        src_dummy = f'password = "{dummy_pw}"\nprint(password)\n'

        with tempfile.TemporaryDirectory() as tmp:
            files = {}
            for name, content in (
                ("test_jwt.py", src_jwt),
                ("test_gl.py", src_gl),
                ("test_pk.py", src_pk),
                ("test_dummy.py", src_dummy),
            ):
                p = Path(tmp) / name
                p.write_text(content, encoding="utf-8")
                files[str(p)] = content
            tr = TaintTracker(files=files, audit_all=False)
            _, _, edges = tr.analyze()
            sev_by_file = {}
            for row in cli._findings_for(tr, edges):
                if row["cwe"] == "CWE-798":
                    sev_by_file[Path(row["file"]).name] = row["severity"]

        self.assertEqual(sev_by_file.get("test_jwt.py"), "CRITICAL")
        self.assertEqual(sev_by_file.get("test_gl.py"), "CRITICAL")
        self.assertEqual(sev_by_file.get("test_pk.py"), "CRITICAL")
        self.assertEqual(sev_by_file.get("test_dummy.py"), "LOW")


class TestRootSecretScannerDevDefaultDbUri(unittest.TestCase):
    def test_dev_default_local_db_uri_suppressed_while_remote_stays_loud(self):
        import secret_scanner

        local_uri = "sqla+mysql://airflow:airflow@localhost:3306/airflow"
        local_no_slash = "postgres://dev:dev@127.0.0.1:5432"
        remote_uri = "postgres://app:" + "S3cr3tP4ss" + "@db.internal/prod"
        remote_same_user = "postgres://app:app@db.internal/prod"

        local_hits = secret_scanner.scan_text(f'BROKER = "{local_uri}"\n', filename="cfg.py")
        local_ns_hits = secret_scanner.scan_text(f'connect("{local_no_slash}")\n', filename="cfg.py")
        remote_hits = secret_scanner.scan_text(f'DATABASE_URL = "{remote_uri}"\n', filename="cfg.py")
        remote_su_hits = secret_scanner.scan_text(f'DATABASE_URL = "{remote_same_user}"\n', filename="cfg.py")

        self.assertEqual(local_hits, [])
        self.assertEqual(local_ns_hits, [])
        self.assertTrue(any(h.secret_type == "database_connection_string" for h in remote_hits))
        self.assertTrue(any(h.secret_type == "database_connection_string" for h in remote_su_hits))


class TestCWE798DottedConfigKeyPointer(unittest.TestCase):
    def test_dotted_config_key_pointer_quiet_vs_secrets_loud(self):
        import tempfile
        from pathlib import Path
        from ast_scanner import TaintTracker

        src = "\n".join([
            '_password_config_key = "core.trust_password"  # FP (line 1)',
            'def check_cfg(name, user_pw):',
            '    if name == _password_config_key:',
            '        return True',
            '    PASSWORD = "admin_password"  # TP (line 5)',
            '    if user_pw == PASSWORD:',
            '        return True',
            '    return False',
            'def real_cfg_secrets():',
            '    DB_PASSWORD_CONFIG_KEY = "Zx9qLm4pK2v!"  # TP (line 10)',
            '    return DB_PASSWORD_CONFIG_KEY',
            'def plain_word_cfg_secret():',
            '    DB_PASSWORD_CONFIG_KEY = "admin_password"  # TP (line 13)',
            '    connect(DB_PASSWORD_CONFIG_KEY)',
            'def dotted_multi_and_mismatch():',
            '    DB_PASSWORD_CONFIG_KEY = "prod.secret.phrase"  # TP (line 16)',
            '    connect(DB_PASSWORD_CONFIG_KEY)',
            '    API_CONFIG_KEY = "core.pass12"  # TP (line 18)',
            '    connect(API_CONFIG_KEY)',
            '    AUTH_SETTING_KEY = "app.auth.token"  # TP (line 20)',
            '    connect(AUTH_SETTING_KEY)',
            '    USER_PASSWORD = "core.trust_password"  # TP (line 22)',
            '    connect(USER_PASSWORD)',
            '    PROD_SECRET_CONFIG_KEY = "my.secret.p4ss"  # TP (line 24)',
            '    connect(PROD_SECRET_CONFIG_KEY)',
            '    AUTH_SETTING_KEY = "app.token"  # TP (line 26)',
            '    connect(AUTH_SETTING_KEY)',
            '    CONFIG_KEY = "core.password"  # TP (line 28)',
            '    connect(CONFIG_KEY)',
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "lxd_cfg.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, sinks, edges = tr.analyze()
            smap = {s.id: s for s in sinks}
            lines = {
                smap[e.target_id].location.line_start
                for e in edges
                if e.target_id in smap and smap[e.target_id].metadata.get("cwe") == "CWE-798"
            }
        self.assertNotIn(1, lines)
        # End-to-end scan assertions for names matched by CWE-798 target matchers
        for bad_ln in (5, 10, 13, 16, 22, 24):
            self.assertIn(bad_ln, lines)
        # Direct nameplate-predicate assertions for all cases (including names where
        # CWE798_TARGET_RE is False, e.g. API_CONFIG_KEY, AUTH_SETTING_KEY, CONFIG_KEY)
        self.assertTrue(TaintTracker._c798_value_is_identifier_nameplate("core.trust_password", "_password_config_key"))
        for bad_val, bad_name in (
            ("prod.secret.phrase", "DB_PASSWORD_CONFIG_KEY"),
            ("core.pass12", "API_CONFIG_KEY"),
            ("app.auth.token", "AUTH_SETTING_KEY"),
            ("core.trust_password", "USER_PASSWORD"),
            ("my.secret.p4ss", "PROD_SECRET_CONFIG_KEY"),
            ("app.token", "AUTH_SETTING_KEY"),
            ("core.password", "CONFIG_KEY"),
        ):
            self.assertFalse(
                TaintTracker._c798_value_is_identifier_nameplate(bad_val, bad_name),
                f"expected nameplate=False for {bad_name}={bad_val!r}",
            )


class TestCWE601ReferrerFallbackTaintProof(unittest.TestCase):
    def test_referrer_fallback_is_high_taint_proof_and_kept(self):
        import tempfile
        from pathlib import Path
        import cli
        from ast_scanner import TaintTracker

        src = "\n".join([
            'from flask import Flask, request, redirect, url_for, make_response',
            'app = Flask(__name__)',
            '@app.route("/a")',
            'def a():',
            '    return redirect(request.referrer or url_for("index"))',
            '@app.route("/b")',
            'def b():',
            '    return make_response(redirect(request.referrer or "/"))',
            '@app.route("/c")',
            'def c():',
            '    return redirect(url_for("index"))',
            '@app.route("/d")',
            'def d():',
            '    return redirect("/")',
            '@app.route("/e")',
            'def e():',
            '    target = request.referrer or url_for("index")',
            '    if is_safe_url(target):',
            '        return redirect(target)',
            '    return redirect(url_for("index"))',
            '@app.route("/f")',
            'def f():',
            '    target = request.referrer or "/"',
            '    if url_has_allowed_host_and_scheme(target, allowed_hosts={"example.com"}):',
            '        return redirect(target)',
            '    return redirect("/")',
        ])
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "redir_app.py"
            fp.write_text(src, encoding="utf-8")
            tr = TaintTracker(files={str(fp): src}, audit_all=False)
            _, _, edges = tr.analyze()
            by_line = {
                row["line"]: row
                for row in cli._findings_for(tr, edges)
                if row["cwe"] == "CWE-601"
            }
        for bad_ln in (5, 8):
            self.assertIn(bad_ln, by_line)
            row = by_line[bad_ln]
            self.assertEqual(row["confidence"], "HIGH")
            self.assertEqual(row["proof_kind"], "TAINT_PROOF")
            self.assertTrue(cli._clean_default_keep(row))
        for safe_ln in (11, 14, 19, 20, 25, 26):
            self.assertNotIn(safe_ln, by_line)


if __name__ == "__main__":
    unittest.main()
