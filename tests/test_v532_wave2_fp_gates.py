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


if __name__ == "__main__":
    unittest.main()
