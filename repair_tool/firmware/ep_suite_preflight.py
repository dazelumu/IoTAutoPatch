"""Check suite syntax and the worker's invocation contract without running QA code.

Declaration metadata, coverage and partitions belong to ep_suite. Calibration
reports mistakes in client calls and other runtime behavior.
"""
from __future__ import annotations

import ast

MAX_SUITE_BYTES = 128 << 10


def is_case_decorator(decorator: ast.expr) -> bool:
    """Recognize the same plain and qualified case declarations as discovery."""
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    return ((isinstance(target, ast.Name) and target.id == "case")
            or (isinstance(target, ast.Attribute) and target.attr == "case"))


def _has_yield(fn: ast.FunctionDef) -> bool:
    # A nested generator does not make the enclosing case a generator.
    # Defaults, decorators and class bases still run in the enclosing scope.
    pending: list[ast.AST] = list(fn.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.extend(node.args.defaults)
            pending.extend(d for d in node.args.kw_defaults if d is not None)
            if not isinstance(node, ast.Lambda):
                pending.extend(node.decorator_list)
        elif isinstance(node, ast.ClassDef):
            pending.extend(node.decorator_list)
            pending.extend(node.bases)
            pending.extend(node.keywords)
        else:
            pending.extend(ast.iter_child_nodes(node))
    return False


def _case_issue(node: ast.AST, tree: ast.Module) -> str | None:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return None
    decorators = [d for d in node.decorator_list if is_case_decorator(d)]
    if not decorators:
        return None
    if isinstance(node, ast.AsyncFunctionDef):
        return f"Case function {node.name!r} cannot be async"
    if (not isinstance(node, ast.FunctionDef) or node not in tree.body
            or not all(isinstance(d, ast.Call) for d in decorators)):
        return "Expected @case(...) on a top-level synchronous function"
    args = node.args
    if (len(args.posonlyargs) + len(args.args) != 1
            or args.vararg or args.kwarg or args.kwonlyargs):
        return f"Case function {node.name!r} must take one positional TargetClient argument"
    if _has_yield(node):
        return f"Case function {node.name!r} cannot be a generator"
    return None


def validate_suite_code(source: str) -> tuple[bool, tuple[str, ...]]:
    """Check the UTF-8 limit, compilation and synchronous case shape without execution."""
    try:
        if len(source.encode("utf-8")) > MAX_SUITE_BYTES:
            return False, (f"Suite source exceeds {MAX_SUITE_BYTES} UTF-8 bytes",)
        tree = ast.parse(source, filename="ep_suite.py")
        compile(source, "ep_suite.py", "exec", dont_inherit=True)
    except (SyntaxError, ValueError, OverflowError, RecursionError) as exc:
        return False, (f"Invalid suite syntax: {exc}",)

    issues = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
            issues.append("Wildcard import is not allowed in ep_suite.py")
        if issue := _case_issue(node, tree):
            issues.append(issue)
    return not issues, tuple(issues)
