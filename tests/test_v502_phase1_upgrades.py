"""Verification tests for TimeCodeSecurity v5.0.2 Phase 1 upgrades (#2, #3, #5, #6, #8, #10)."""
from __future__ import annotations

import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ast_scanner import TaintTracker, NodeType, SecurityNode, SinkRecord, location  # noqa: E402
from cross_file_engine import CrossFileTaintEngine  # noqa: E402
from scan_cache import ScanCache, compute_function_cache_key  # noqa: E402
from symbol_indexer import _MATCH_STATS  # noqa: E402
from tcs.parallel_scanner import parse_files_parallel, _parse_files_sequential  # noqa: E402


class TestPhase1Upgrades(unittest.TestCase):
    def test_02_cluster1_and_cluster2_prefilters_preserve_findings(self):
        files = {
            "c1_vuln.py": (
                "import os\n"
                "from flask import Flask\n"
                "def f():\n"
                "    os.chmod('/tmp/x', 0o777)\n"
                "    opts = {'autoescape': False}\n"
                "    ADMIN_PASSWORD = ''\n"
            ),
            "c2_vuln.py": (
                "import http.client\n"
                "from flask import Flask, request, redirect\n"
                "app = Flask(__name__)\n"
                "@app.get('/go')\n"
                "def go():\n"
                "    c = http.client.HTTPSConnection('example.com')\n"
                "    return redirect(request.args.get('next'))\n"
            ),
            "inert_parse.py": (
                "import ast\n"
                "def parse_it(src):\n"
                "    return ast.parse(src)\n"
            ),
        }
        tracker = TaintTracker(files=files)
        _, sinks, _ = tracker.analyze()
        cwes = {s.metadata.get("cwe") for s in sinks}
        self.assertIn("CWE-116", cwes)
        self.assertIn("CWE-521", cwes)
        self.assertIn("CWE-295", cwes)
        self.assertIn("CWE-601", cwes)
        # Upgrade #3: transient AST gate caches released in Graph cascade finally
        for tree in tracker.modules.values():
            for key in (
                "_cached_reachable_nodes",
                "_cached_gate_facts",
                "_cached_all_nodes",
                "_tcs_c22_mod_untrusted_src",
                "_tcs_module_unparse",
                "_tcs_c862_classes",
            ):
                self.assertNotIn(key, tree.__dict__)

    def test_05_cross_engine_alias_and_class_tables_avoid_repeated_misses(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "db_mod.py").write_text(
                "import os\n"
                "class BaseRunner:\n"
                "    def run_cmd(self, cmd):\n"
                "        os.system(cmd)\n"
                "class ChildRunner(BaseRunner):\n"
                "    pass\n"
                "def exec_shell(cmd):\n"
                "    os.system(cmd)\n",
                encoding="utf-8",
            )
            (root / "views.py").write_text(
                "import logging\n"
                "import db_mod as dm\n"
                "from db_mod import ChildRunner\n"
                "def handler(request):\n"
                "    val = request.GET.get('q')\n"
                "    logging.info(val)\n"
                "    logging.debug(val)\n"
                "    dm.exec_shell(val)\n"
                "    ChildRunner().run_cmd(val)\n",
                encoding="utf-8",
            )
            engine = CrossFileTaintEngine(root)
            findings = engine.run()
            self.assertGreaterEqual(len(findings), 2)
            misses_after_run = _MATCH_STATS["miss"]
            # Repeated lookups hit pre-computed O(1) tables without adding misses
            self.assertEqual(engine._imported_module_of("dm", "views"), "db_mod")
            self.assertEqual(engine._imported_module_of("logging", "views"), None)
            self.assertIsNotNone(engine._class_of_name("ChildRunner", "views"))
            self.assertEqual(_MATCH_STATS["miss"], misses_after_run)
            engine.release_transient_ast_caches()
            self.assertIsNone(engine.ast_trees)
            self.assertEqual(engine.indexer._ast_cache, {})

    def test_06_prune_sink_records_updates_indices_in_place_without_rebuilds(self):
        t = TaintTracker(files={"a.py": "x = 1\ny = 2\n"})
        stmt1 = ast.parse("f(1)").body[0].value
        stmt2 = ast.parse("\ng(2)").body[0].value
        s1 = SecurityNode(
            id="SNK-1", node_type=NodeType.SINK, symbol="f", operation="OP",
            location=location(stmt1, "a.py"), metadata={"cwe": "CWE-78"},
        )
        s2 = SecurityNode(
            id="SNK-2", node_type=NodeType.SINK, symbol="g", operation="OP",
            location=location(stmt2, "a.py"), metadata={"cwe": "CWE-89"},
        )
        r1 = SinkRecord(node=stmt1, security_node=s1, lineno=1, scope_id="a:global")
        r2 = SinkRecord(node=stmt2, security_node=s2, lineno=2, scope_id="a:global")
        t.sinks = [s1, s2]
        t.sink_records = [r1, r2]
        # Warm all sink indices
        self.assertIs(t._sink_index_find("a.py", 1, "CWE-78"), s1)
        self.assertIn(("CWE-78", 1), t._sink_cwe_line_buckets("a.py"))
        self.assertEqual(len(t._sink_line_bucket("a.py", 1)), 1)
        self.assertEqual(len(t._sink_node_records(stmt1)), 1)
        self.assertEqual(len(t._sink_nodes_on_line("a.py", 1)), 1)
        self.assertFalse(t._sink_node_unrecorded(stmt1))
        self.assertFalse(t._has_ssti_record("a:global", 1))
        before_rebuilds = {k: dict(v) for k, v in t._cache_profile.items()}

        t._prune_sink_records([r1])
        self.assertIsNone(t._sink_index_find("a.py", 1, "CWE-78"))
        self.assertIs(t._sink_index_find("a.py", 2, "CWE-89"), s2)
        self.assertNotIn(("CWE-78", 1), t._sink_cwe_line_buckets("a.py"))
        self.assertEqual(t._sink_line_bucket("a.py", 1), [])
        self.assertEqual(t._sink_node_records(stmt1), [])
        self.assertEqual(t._sink_nodes_on_line("a.py", 1), [])
        self.assertTrue(t._sink_node_unrecorded(stmt1))
        self.assertFalse(t._has_ssti_record("a:global", 1))
        # Zero extra rebuilds occurred after pruning!
        self.assertEqual(t._cache_profile, before_rebuilds)

    def test_08_function_level_incremental_cache_reuses_unchanged_functions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cache_db = root / "cache.db"
            mod_file = root / "service.py"
            mod_file.write_text(
                "import os\n"
                "def unchanged_sink(cmd):\n"
                "    os.system(cmd)\n"
                "def changing_fn(x):\n"
                "    return x\n",
                encoding="utf-8",
            )
            cache1 = ScanCache(cache_path=cache_db)
            e1 = CrossFileTaintEngine(root, function_cache=cache1, engine_version="5.0.2")
            e1.run()
            self.assertEqual(e1.summarizer.cache_hits, 0)
            self.assertEqual(e1.summarizer.cache_misses, 2)
            cache1.save()

            # Modify ONLY changing_fn; unchanged_sink must hit function_summary_cache
            mod_file.write_text(
                "import os\n"
                "def unchanged_sink(cmd):\n"
                "    os.system(cmd)\n"
                "def changing_fn(x):\n"
                "    return str(x) + '_v2'\n",
                encoding="utf-8",
            )
            cache2 = ScanCache(cache_path=cache_db)
            e2 = CrossFileTaintEngine(root, function_cache=cache2, engine_version="5.0.2")
            e2.run()
            self.assertEqual(e2.summarizer.cache_hits, 1)
            self.assertEqual(e2.summarizer.cache_misses, 1)
            self.assertEqual(
                len(e2.contracts[("service", "unchanged_sink")].param_sinks),
                len(e1.contracts[("service", "unchanged_sink")].param_sinks),
            )
            cache2.close()

    def test_10_lpt_scheduling_preserves_canonical_module_order(self):
        files = {}
        for i in range(120):
            pad = "\n".join(f"v_{j} = {j}" for j in range((i % 7) * 15 + 1))
            files[f"/repo/m_{i:03d}.py"] = f"def fn_{i}(x):\n    return x\n{pad}\n"
        mods_par, paths_par, skipped_par, _ = parse_files_parallel(files, max_workers=4)
        mods_seq, paths_seq, skipped_seq, _ = _parse_files_sequential(files)
        self.assertEqual(list(mods_par), list(mods_seq))
        self.assertEqual(paths_par, paths_seq)
        self.assertEqual(skipped_par, skipped_seq)


if __name__ == "__main__":
    unittest.main()
