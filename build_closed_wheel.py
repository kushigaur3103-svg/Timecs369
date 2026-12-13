"""Cython closed-source binary wheel builder for TimeCodeSecurity (timecs)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Optional

COMPILER_DIRECTIVES = {
    "language_level": "3",
    "docstrings": False,
}

CORE_MODULES = (
    "ast_scanner.py",
    "cross_file_engine.py",
    "function_summarizer.py",
    "rule_engine.py",
    "scan_cache.py",
    "secret_scanner.py",
    "suppression_resolver.py",
    "symbol_indexer.py",
    "tcs_config.py",
    "diff_scan.py",
    "html_auditor.py",
    "iac_auditor.py",
    "js_scanner.py",
    "master_rules_bank.py",
    "sarif_adapter.py",
    "sarif_exporter.py",
    "ci_reporter.py",
)

CORE_PACKAGES = (
    "remediation",
    "scanners",
    "tcs",
)


def collect_cython_targets(
    root_dir: Optional[Path] = None,
    modules: Iterable[str] = CORE_MODULES,
    packages: Iterable[str] = CORE_PACKAGES,
) -> List[str]:
    """Collect existing Python module and package paths for Cython compilation."""
    base = Path(root_dir) if root_dir is not None else Path(__file__).resolve().parent
    targets: List[str] = []
    for rel in modules:
        path = base / rel
        if path.is_file():
            targets.append(str(path))
    for pkg in packages:
        pkg_dir = base / pkg
        if not pkg_dir.is_dir():
            continue
        for py_file in sorted(pkg_dir.rglob("*.py")):
            if py_file.name == "__init__.py":
                continue
            targets.append(str(py_file))
    return targets


def build_ext_modules(root_dir: Optional[Path] = None, directives: Optional[dict] = None):
    """Build Cython Extension modules using Cython.Build.cythonize."""
    from Cython.Build import cythonize

    targets = collect_cython_targets(root_dir=root_dir)
    merged_directives = dict(COMPILER_DIRECTIVES)
    if directives:
        merged_directives.update(directives)
    return cythonize(
        targets,
        compiler_directives=merged_directives,
        nthreads=1,
    )


def main() -> int:
    from setuptools import setup

    setup(
        name="timecs",
        ext_modules=build_ext_modules(),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
