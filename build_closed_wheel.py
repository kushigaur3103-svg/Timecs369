"""Cython closed-source binary wheel builder for TimeCodeSecurity (timecs)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, List, Optional

COMPILER_DIRECTIVES = {
    "language_level": "3",
    "docstrings": False,
}

_RUNTIME_DIRECTIVES = {
    "binding": True,
    "always_allow_keywords": True,
    "annotation_typing": False,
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


def _resolve_nthreads(nthreads: Optional[int] = None) -> int:
    """Resolve Cython worker count from argument or TCS_CYTHON_NTHREADS env var."""
    if nthreads is not None:
        return max(1, int(nthreads))
    raw = (os.environ.get("TCS_CYTHON_NTHREADS") or "").strip().lower()
    if raw == "auto":
        return min(4, os.cpu_count() or 1)
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    return 1


def build_ext_modules(
    root_dir: Optional[Path] = None,
    directives: Optional[dict] = None,
    modules: Optional[Iterable[str]] = None,
    packages: Optional[Iterable[str]] = None,
    nthreads: Optional[int] = None,
):
    """Build Cython Extension modules using Cython.Build.cythonize."""
    from setuptools import Extension
    from Cython.Build import cythonize
    from Cython.Compiler import Options as _cython_options

    base = Path(root_dir) if root_dir is not None else Path(__file__).resolve().parent
    env_mods = (os.environ.get("TCS_CYTHON_MODULES") or "").strip()
    if modules is None and env_mods:
        modules = [m.strip() for m in env_mods.split(",") if m.strip()]
        if packages is None:
            packages = ()
    targets = collect_cython_targets(
        root_dir=base,
        modules=CORE_MODULES if modules is None else modules,
        packages=CORE_PACKAGES if packages is None else packages,
    )
    merged_directives = dict(COMPILER_DIRECTIVES)
    merged_directives.update(_RUNTIME_DIRECTIVES)
    if directives:
        merged_directives.update(directives)
    docstrings_opt = merged_directives.pop("docstrings", None)
    if docstrings_opt is not None:
        _cython_options.docstrings = bool(docstrings_opt)
    ea_default = ["/O1"] if os.name == "nt" else ["-O1"]
    ea_big = ["/Od"] if os.name == "nt" else ["-O0"]
    extensions = []
    for target_path in targets:
        rel = Path(target_path).resolve().relative_to(base.resolve())
        ext_name = ".".join(rel.with_suffix("").parts)
        extra_args = ea_big if ext_name == "ast_scanner" else ea_default
        extensions.append(Extension(ext_name, [rel.as_posix()], extra_compile_args=extra_args))
    return cythonize(
        extensions,
        compiler_directives=merged_directives,
        nthreads=_resolve_nthreads(nthreads),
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
