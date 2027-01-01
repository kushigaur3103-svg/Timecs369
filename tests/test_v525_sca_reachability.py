"""Positive and negative tests for v5.2.5 SCA reachability & uv.lock group awareness."""

from __future__ import annotations

from pathlib import Path
import re
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import cli
from sca_reachability.engine import (
    classify_dependency_scope,
    parse_pyproject_dep_groups,
    refine_sca_findings_with_reachability,
)
from scanners.sca_scanner import audit_sca_files, tag_reachability


def _run_sca(manifests: dict[str, str], py_files: dict[str, str], filter_unused: bool = True):
    findings = audit_sca_files(manifests)
    roots = {}
    root_hits = {}
    for fp, src in py_files.items():
        r, h = cli._imported_root_index(None, files={fp: src})
        for k, v in r.items():
            roots.setdefault(k, v)
        for k, vs in h.items():
            root_hits.setdefault(k, []).extend(vs)
    tag_reachability(findings, roots, root_hits=root_hits, include_floor_note=filter_unused)
    refine_sca_findings_with_reachability(
        findings, manifests, py_files, filter_unused_cves=filter_unused
    )
    return findings


class TestSymbolLevelReachability(unittest.TestCase):
    """Unused vulnerable APIs are held back in clean-default; used/fail-safe stay visible."""

    def test_dotenv_cve_2026_28684_unused_vs_used(self):
        manifests = {"requirements.txt": "python-dotenv==1.1.0\n"}
        unused_py = {"app.py": "from dotenv import load_dotenv\nload_dotenv()\n"}
        fs = _run_sca(manifests, unused_py, filter_unused=True)
        self.assertEqual(len(fs), 1)
        self.assertFalse(cli._clean_default_keep(fs[0]))
        self.assertEqual(fs[0].get("sca_hold_reason"), "API_SYMBOL_UNUSED")
        self.assertIn("CVE-2026-28684", fs[0].get("unused_cves", []))

        # --all mode preserves visibility.
        fs_all = _run_sca(manifests, unused_py, filter_unused=False)
        self.assertEqual(fs_all[0]["reachability"], "REACHABLE")
        self.assertEqual(fs_all[0]["cves"], ["CVE-2026-28684"])

        # Actually calling set_key stays REACHABLE.
        used_py = {"app.py": "from dotenv import set_key\nset_key('.env', 'A', '1')\n"}
        fs_used = _run_sca(manifests, used_py, filter_unused=True)
        self.assertTrue(cli._clean_default_keep(fs_used[0]))
        self.assertEqual(fs_used[0]["reachability"], "REACHABLE")

    def test_dotenv_wildcard_and_dynamic_import_fail_safe(self):
        manifests = {"requirements.txt": "python-dotenv==1.1.0\n"}
        star_py = {"app.py": "from dotenv import *\nload_dotenv()\n"}
        fs_star = _run_sca(manifests, star_py, filter_unused=True)
        self.assertTrue(cli._clean_default_keep(fs_star[0]))

        dyn_py = {
            "app.py": (
                "import dotenv\n"
                "fn = getattr(dotenv, 'set_' + 'key')\n"
            )
        }
        fs_dyn = _run_sca(manifests, dyn_py, filter_unused=True)
        self.assertTrue(cli._clean_default_keep(fs_dyn[0]))

    def test_langchain_mixed_cves_filters_pull_prompt_keeps_unmapped(self):
        manifests = {"requirements.txt": "langchain==0.3.24\n"}
        py = {"agent.py": "from langchain.agents import AgentExecutor\n"}
        fs = _run_sca(manifests, py, filter_unused=True)
        self.assertEqual(len(fs), 1)
        self.assertTrue(cli._clean_default_keep(fs[0]))
        self.assertEqual(fs[0]["cves"], ["CVE-2026-55443"])
        self.assertEqual(fs[0]["severity"], "MEDIUM")
        self.assertIn("CVE-2026-45134", fs[0].get("unused_cves", []))

        # Using pull_prompt keeps CVE-2026-45134 active at HIGH.
        py_used = {"agent.py": "from langsmith import Client\nfrom langchain import hub\nhub.pull('x')\n"}
        fs_used = _run_sca(manifests, py_used, filter_unused=True)
        self.assertIn("CVE-2026-45134", fs_used[0]["cves"])
        self.assertEqual(fs_used[0]["severity"], "HIGH")

        # --all preserves both CVEs verbatim.
        fs_all = _run_sca(manifests, py, filter_unused=False)
        self.assertIn("CVE-2026-45134", fs_all[0]["cves"])
        self.assertIn("CVE-2026-55443", fs_all[0]["cves"])

    def test_pydantic_settings_cve_2026_58203_unused_vs_used(self):
        manifests = {"requirements.txt": "pydantic-settings==2.14.0\n"}
        unused = {"settings.py": "from pydantic_settings import BaseSettings\nclass S(BaseSettings): pass\n"}
        fs = _run_sca(manifests, unused, filter_unused=True)
        self.assertFalse(cli._clean_default_keep(fs[0]))
        self.assertEqual(fs[0].get("sca_hold_reason"), "API_SYMBOL_UNUSED")

        used_kw = {
            "settings.py": (
                "from pydantic_settings import BaseSettings, SettingsConfigDict\n"
                "class S(BaseSettings):\n"
                "    model_config = SettingsConfigDict(secrets_dir='/run/secrets')\n"
            )
        }
        fs_used = _run_sca(manifests, used_kw, filter_unused=True)
        self.assertTrue(cli._clean_default_keep(fs_used[0]))

    def test_anyio_cve_2026_63374_unused_vs_used(self):
        manifests = {"requirements.txt": "anyio==4.8.0\n"}
        unused = {"sse.py": "from anyio.streams.memory import MemoryObjectSendStream\n"}
        fs = _run_sca(manifests, unused, filter_unused=True)
        self.assertFalse(cli._clean_default_keep(fs[0]))
        self.assertIn("CVE-2026-63374", fs[0].get("unused_cves", []))

        used = {"tls.py": "from anyio.streams.tls import TLSStream\n"}
        fs_used = _run_sca(manifests, used, filter_unused=True)
        self.assertTrue(cli._clean_default_keep(fs_used[0]))
        self.assertIn("CVE-2026-63374", fs_used[0]["cves"])

        # connect_tcp(..., tls=True) and TLSListener / tls_hostname must stay visible.
        used_connect = {
            "client.py": "import anyio\nasync def f(): await anyio.connect_tcp('example.com', 443, tls=True)\n"
        }
        fs_conn = _run_sca(manifests, used_connect, filter_unused=True)
        self.assertTrue(cli._clean_default_keep(fs_conn[0]))
        self.assertIn("CVE-2026-63374", fs_conn[0]["cves"])

    def test_aliased_getattr_and_hub_pull_stay_visible(self):
        dotenv_fs = _run_sca(
            {"requirements.txt": "python-dotenv==1.1.0\n"},
            {"app.py": "import dotenv as d\nfn = getattr(d, 'set_key')\n"},
            filter_unused=True,
        )
        self.assertTrue(cli._clean_default_keep(dotenv_fs[0]))
        self.assertIn("CVE-2026-28684", dotenv_fs[0]["cves"])

        hub_fs = _run_sca(
            {"requirements.txt": "langchain==0.3.24\n"},
            {"app.py": "from langchain import hub as h\np = h.pull('owner/prompt')\n"},
            filter_unused=True,
        )
        self.assertTrue(cli._clean_default_keep(hub_fs[0]))
        self.assertIn("CVE-2026-45134", hub_fs[0]["cves"])
        self.assertEqual(hub_fs[0]["severity"], "HIGH")

    def test_cryptography_bare_import_pkcs7_unused_vs_used(self):
        manifests = {"requirements.txt": "cryptography==49.0.0\n"}
        bare = {"cli_mod.py": "import cryptography\n"}
        fs = _run_sca(manifests, bare, filter_unused=True)
        self.assertFalse(cli._clean_default_keep(fs[0]))
        self.assertIn("CVE-2026-69247", fs[0].get("unused_cves", []))

        used = {"mail.py": "from cryptography.hazmat.primitives.serialization import pkcs7\n"}
        fs_used = _run_sca(manifests, used, filter_unused=True)
        self.assertTrue(cli._clean_default_keep(fs_used[0]))

    def test_langchain_community_unmapped_and_starlette_form_stay_kept(self):
        lc_fs = _run_sca(
            {"requirements.txt": "langchain-community==0.3.22\n"},
            {"rag.py": "from langchain_community.document_loaders import TextLoader\n"},
            filter_unused=True,
        )
        self.assertTrue(cli._clean_default_keep(lc_fs[0]))
        self.assertIn("CVE-2025-6984", lc_fs[0]["cves"])

        st_fs = _run_sca(
            {"requirements.txt": "starlette==0.46.1\n"},
            {
                "auth.py": (
                    "from starlette.requests import Request\n"
                    "from fastapi import Form\n"
                    "def login(x: str = Form(...)): pass\n"
                )
            },
            filter_unused=True,
        )
        self.assertTrue(cli._clean_default_keep(st_fs[0]))
        self.assertIn("CVE-2026-54283", st_fs[0]["cves"])


class TestUvLockDependencyGroups(unittest.TestCase):
    """[dependency-groups] and [project.optional-dependencies] held back unless in prod."""

    def test_parse_and_classify_groups(self):
        pyproject = (
            "[project]\n"
            "name = 'demo'\n"
            "dependencies = ['werkzeug>=3.1.0']\n"
            "[project.optional-dependencies]\n"
            "full = ['opentelemetry-api>=1.20']\n"
            "[dependency-groups]\n"
            "typing = ['cryptography>=44']\n"
        )
        groups = parse_pyproject_dep_groups(pyproject)
        self.assertEqual(classify_dependency_scope("werkzeug", groups), "production")
        self.assertEqual(classify_dependency_scope("cryptography", groups), "dev_group")
        self.assertEqual(classify_dependency_scope("opentelemetry-api", groups), "optional_extra")

    def test_uv_lock_dev_and_optional_held_back_prod_kept(self):
        pyproject = (
            "[project]\n"
            "name = 'flask-like'\n"
            "dependencies = ['werkzeug>=3.1.0']\n"
            "[project.optional-dependencies]\n"
            "full = ['opentelemetry-api>=1.40.0']\n"
            "[dependency-groups]\n"
            "typing = ['cryptography>=48']\n"
        )
        uv_lock = (
            "version = 1\n"
            "[[package]]\n"
            'name = "werkzeug"\n'
            'version = "3.1.8"\n'
            "[[package]]\n"
            'name = "cryptography"\n'
            'version = "49.0.0"\n'
            "[[package]]\n"
            'name = "opentelemetry-api"\n'
            'version = "1.45.1"\n'
        )
        py_files = {
            "app.py": (
                "import werkzeug\n"
                "import cryptography\n"
                "from opentelemetry import trace\n"
            )
        }
        fs = _run_sca({"pyproject.toml": pyproject, "uv.lock": uv_lock}, py_files, filter_unused=True)
        by_pkg = {f["package"]: f for f in fs}
        self.assertTrue(cli._clean_default_keep(by_pkg["werkzeug"]))
        self.assertEqual(by_pkg["cryptography"].get("sca_hold_reason"), "DEV_GROUP_ONLY")
        self.assertFalse(cli._clean_default_keep(by_pkg["cryptography"]))
        self.assertEqual(by_pkg["opentelemetry-api"].get("sca_hold_reason"), "OPTIONAL_EXTRA_ONLY")
        self.assertFalse(cli._clean_default_keep(by_pkg["opentelemetry-api"]))

        # --all mode surfaces every dependency.
        fs_all = _run_sca({"pyproject.toml": pyproject, "uv.lock": uv_lock}, py_files, filter_unused=False)
        for f in fs_all:
            self.assertEqual(f["reachability"], "REACHABLE")

    def test_hatch_dynamic_deps_and_empty_prod_fail_safe(self):
        pyproject = (
            "[project]\n"
            "name = 'mcp'\n"
            "dynamic = ['dependencies']\n"
            "[tool.hatch.metadata.hooks.uv-dynamic-versioning]\n"
            "dependencies = ['opentelemetry-api>=1.28.0']\n"
            "[dependency-groups]\n"
            "dev = ['opentelemetry-sdk>=1.39.1']\n"
        )
        groups = parse_pyproject_dep_groups(pyproject)
        self.assertEqual(classify_dependency_scope("opentelemetry-api", groups), "production")
        self.assertEqual(classify_dependency_scope("opentelemetry-sdk", groups), "dev_group")

        # Unknown transitive package when prod is empty must fail safe to production.
        empty_prod = {"prod": set(), "dev": {"opentelemetry-sdk"}, "optional": set()}
        self.assertEqual(
            classify_dependency_scope(
                "opentelemetry-api",
                empty_prod,
                lock_graph={"opentelemetry-sdk": {"opentelemetry-api"}},
            ),
            "production",
        )

    def test_dev_or_optional_dep_also_transitive_from_prod_stays_production(self):
        groups = {"prod": {"app-core"}, "dev": {"shared-dev"}, "optional": {"shared-opt"}}
        lock_graph = {
            "app-core": {"shared-dev", "shared-opt"},
            "shared-dev": set(),
            "shared-opt": set(),
        }
        self.assertEqual(classify_dependency_scope("shared-dev", groups, lock_graph), "production")
        self.assertEqual(classify_dependency_scope("shared-opt", groups, lock_graph), "production")
        # Exclusive dev/optional deps remain held back.
        groups2 = {"prod": {"app-core"}, "dev": {"cryptography"}, "optional": {"opentelemetry-api"}}
        lock_graph2 = {"app-core": set(), "cryptography": set(), "opentelemetry-api": set()}
        self.assertEqual(classify_dependency_scope("cryptography", groups2, lock_graph2), "dev_group")
        self.assertEqual(classify_dependency_scope("opentelemetry-api", groups2, lock_graph2), "optional_extra")


class TestVersionBump525(unittest.TestCase):
    def test_pyproject_and_banner_version_525(self):
        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_txt, re.MULTILINE)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "5.3.2")

        banner_txt = (REPO_ROOT / "banner.py").read_text(encoding="utf-8")
        self.assertIn('VERSION = "5.3.2"', banner_txt)


if __name__ == "__main__":
    unittest.main()
