"""Architecture and layering guardrails for repair_tool."""
from __future__ import annotations

from scripts.audit_package import (
    PKG,
    find_cross_module_private_imports,
    find_forbidden_reverse_imports,
    find_import_cycles,
    runtime_import_graph,
)

# Ratchet limit for firmware/loop.py; only tighten as Phase 3 extracts modules.
LOOP_MAX_LINES = 1850
KNOWN_LARGE_FILES: frozenset[str] = frozenset()


def test_no_runtime_import_cycles() -> None:
    graph = runtime_import_graph(PKG)
    cycles = find_import_cycles(graph)
    assert cycles == [], f"Runtime import cycles detected: {cycles}"


def test_no_cross_module_private_imports() -> None:
    privates = find_cross_module_private_imports(PKG)
    assert privates == [], f"Cross-module private imports detected: {privates}"


def test_no_forbidden_reverse_dependencies() -> None:
    graph = runtime_import_graph(PKG)
    reverse = find_forbidden_reverse_imports(graph)
    assert reverse == [], f"Forbidden reverse dependencies detected: {reverse}"


def test_loop_size_ratchet() -> None:
    loop_path = PKG / "firmware" / "loop.py"
    lines = len(loop_path.read_text(encoding="utf-8").splitlines())
    assert lines <= LOOP_MAX_LINES, (
        f"firmware/loop.py grew to {lines} lines (ratchet max {LOOP_MAX_LINES})"
    )


def test_no_new_god_files() -> None:
    oversized = []
    for path in sorted(PKG.rglob("*.py")):
        rel = path.relative_to(PKG.parent).as_posix()
        if rel in KNOWN_LARGE_FILES:
            continue
        lines = len(path.read_text(encoding="utf-8").splitlines())
        if lines > 2000:
            oversized.append((rel, lines))
    assert oversized == [], f"New oversized modules (>2000 lines): {oversized}"
