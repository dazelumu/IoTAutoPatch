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
        if lines >= 2000:
            oversized.append((rel, lines))
    assert oversized == [], f"New oversized modules (>=2000 lines): {oversized}"


def test_no_device_vendor_or_cve_literals() -> None:
    """Keep built-in device identities in profile data and case identifiers in tests."""
    import ast
    import re

    pattern = re.compile(
        r"\b(?:CVE-\d{4}-\d+|(?:DIR|DCS|DAP)-?\d+[a-z]*|GO-?RT(?:-AC\d+)?|D-?Link|purenetworks)\b",
        re.IGNORECASE)
    matches = []
    for path in sorted(PKG.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, (str, bytes)):
                continue
            literal = node.value if isinstance(node.value, str) else node.value.decode("latin1")
            if pattern.search(literal):
                matches.append((path.relative_to(PKG), node.lineno))
    assert not matches, f"Device, vendor or CVE identifiers in production literals: {matches}"


def test_v3_import_boundary() -> None:
    """Neither V3 entry point may reach legacy orchestration, even transitively."""
    graph = runtime_import_graph(PKG)
    forbidden = {"loop", "coverage", "coverage_gates", "repair_stage", "localize_stage",
                 "equivalence", "equivalence_cases", "plan", "rehost", "reproduce",
                 "verify", "model", "config", "profiles", "text_patcher"}
    for entry in ("cli_patch_pipeline", "iotpatch_mcp"):
        pending = [f"repair_tool.firmware.{entry}"]
        seen = set()
        while pending:
            module = pending.pop()
            if module in seen:
                continue
            seen.add(module)
            pending.extend(graph[module])
        leaked = sorted(name for name in seen if forbidden.intersection(name.split(".")))
        assert not leaked, f"{entry} reaches legacy modules: {leaked}"
