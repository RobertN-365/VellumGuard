"""Enforce type-hint coverage for source functions in src/sentinel."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path("src/sentinel")


def _iter_python_files() -> list[Path]:
    return sorted(p for p in SRC_ROOT.rglob("*.py") if p.is_file())


def _all_typed(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, str | None]:
    if node.returns is None:
        return False, f"Missing return annotation on function '{node.name}'"

    args = node.args
    positional = [*args.posonlyargs, *args.args]

    for arg in positional:
        if arg.arg in {"self", "cls"}:
            continue
        if arg.annotation is None:
            return False, (
                f"Missing annotation for parameter '{arg.arg}' on function '{node.name}'"
            )

    for arg in args.kwonlyargs:
        if arg.annotation is None:
            return False, (
                f"Missing annotation for kw-only parameter '{arg.arg}' "
                f"on function '{node.name}'"
            )

    if args.vararg is not None and args.vararg.annotation is None:
        return False, (
            f"Missing annotation for vararg parameter '*{args.vararg.arg}' "
            f"on function '{node.name}'"
        )

    if args.kwarg is not None and args.kwarg.annotation is None:
        return False, (
            f"Missing annotation for kwargs parameter '**{args.kwarg.arg}' "
            f"on function '{node.name}'"
        )

    return True, None


def test_all_source_functions_have_type_hints() -> None:
    failures: list[str] = []

    for py_file in _iter_python_files():
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ok, error = _all_typed(node)
                if not ok and error is not None:
                    failures.append(f"{py_file}: {error}")

    assert not failures, "\n".join(failures)
