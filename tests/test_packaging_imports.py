import ast
import sys
import tomllib
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _is_optional_import_try(node: ast.Try) -> bool:
    for handler in node.handlers:
        if handler.type is None:
            return True
        targets = (
            list(handler.type.elts)
            if isinstance(handler.type, ast.Tuple)
            else [handler.type]
        )
        for item in targets:
            if isinstance(item, ast.Name) and item.id in (
                "ImportError",
                "ModuleNotFoundError",
                "Exception",
            ):
                return True
    return False


def _required_imports(py_file: Path) -> list[tuple[int, str]]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    found: list[tuple[int, str]] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.Try) and _is_optional_import_try(node):
            for stmt in node.orelse + node.finalbody:
                visit(stmt)
            for handler in node.handlers:
                for stmt in handler.body:
                    visit(stmt)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
            return
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.append((node.lineno, node.module))
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
    return found


def test_pyproject_modules_and_packages_are_self_contained() -> None:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    py_modules = list(cfg["tool"]["setuptools"]["py-modules"])
    packages = list(cfg["tool"]["setuptools"]["packages"])
    py_mod_set = set(py_modules)
    pkg_set = set(packages)
    top_pkg_set = {pkg.split(".")[0] for pkg in packages}
    stdlib = sys.stdlib_module_names

    for mod in py_modules:
        assert (ROOT / f"{mod}.py").is_file(), f"Missing py-module file: {mod}.py"
    for pkg in packages:
        pkg_dir = ROOT.joinpath(*pkg.split("."))
        assert (pkg_dir / "__init__.py").is_file(), f"Missing package __init__.py: {pkg}"
    for top in sorted(top_pkg_set):
        for init_py in sorted((ROOT / top).rglob("__init__.py")):
            dotted = ".".join(init_py.parent.relative_to(ROOT).parts)
            assert dotted in pkg_set, f"Missing subpackage in pyproject.toml packages: {dotted}"

    q: deque[tuple[str, Path]] = deque()
    visited: set[str] = set()
    for mod in sorted(py_mod_set):
        visited.add(mod)
        q.append(("mod", ROOT / f"{mod}.py"))
    for pkg in sorted(top_pkg_set):
        visited.add(pkg)
        q.append(("pkg", ROOT / pkg))

    missing: list[str] = []
    while q:
        kind, path = q.popleft()
        files = [path] if kind == "mod" else sorted(path.rglob("*.py"))
        for pyf in files:
            for lineno, target in _required_imports(pyf):
                top = target.split(".")[0]
                if top in stdlib or top in py_mod_set or top in top_pkg_set:
                    continue
                is_local_mod = (ROOT / f"{top}.py").is_file()
                is_local_pkg = (ROOT / top / "__init__.py").is_file()
                if is_local_mod or is_local_pkg:
                    rel = pyf.relative_to(ROOT)
                    missing.append(f"{rel}:{lineno} -> {target} (top={top})")
                    if top not in visited:
                        visited.add(top)
                        q.append(("mod", ROOT / f"{top}.py") if is_local_mod else ("pkg", ROOT / top))

    assert not missing, (
        "Local modules/packages required by packaged code are missing from pyproject.toml:\n"
        + "\n".join(missing)
    )
