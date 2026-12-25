"""Static audit of the repair_tool package: sizes, hotspots, iteration smells.

With --write, updates docs/audit/package-audit.json. Always prints a summary.
usage: python audit_package.py [--write] [--check-docs] [--check-arch]
"""
from __future__ import annotations
import argparse
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "repair_tool"
OUT = ROOT / "docs" / "audit"
DOC_ALLOWLIST = OUT / "undocumented-public.txt"

_LOWER_FIRMWARE_PREFIXES = (
    "repair_tool.arch.",
    "repair_tool.firmware.session.",
    "repair_tool.firmware.profiles.",
    "repair_tool.firmware.runtimes.",
    "repair_tool.firmware.triage_adapters.",
)
_LOWER_FIRMWARE_MODULES = frozenset({
    "repair_tool.firmware.aci_tools",
    "repair_tool.firmware.agent_runtime",
    "repair_tool.firmware.baseline_checks",
    "repair_tool.firmware.binary_decompiler",
    "repair_tool.firmware.capabilities",
    "repair_tool.firmware.case",
    "repair_tool.firmware.cve_attribution",
    "repair_tool.firmware.deployment",
    "repair_tool.firmware.diagnostics_intake",
    "repair_tool.firmware.diagnostics_ledger",
    "repair_tool.firmware.dynamic_debugger",
    "repair_tool.firmware.equivalence",
    "repair_tool.firmware.equivalence_cases",
    "repair_tool.firmware.evidence",
    "repair_tool.firmware.format_string",
    "repair_tool.firmware.http",
    "repair_tool.firmware.http_multi_step",
    "repair_tool.firmware.impact_scope",
    "repair_tool.firmware.implant",
    "repair_tool.firmware.intake",
    "repair_tool.firmware.klaus_fuzz",
    "repair_tool.firmware.managed_skills",
    "repair_tool.firmware.manifest",
    "repair_tool.firmware.plan",
    "repair_tool.firmware.propose",
    "repair_tool.firmware.protocol",
    "repair_tool.firmware.query",
    "repair_tool.firmware.rehost",
    "repair_tool.firmware.reporting",
    "repair_tool.firmware.reproduce",
    "repair_tool.firmware.runtime",
    "repair_tool.firmware.site_probe",
    "repair_tool.firmware.symbolic_diff",
    "repair_tool.firmware.tests",
    "repair_tool.firmware.triage",
    "repair_tool.firmware.verify",
    "repair_tool.firmware.version_impact",
    "repair_tool.firmware.vuln_signature",
})

def signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    result = f"{node.name}({ast.unparse(node.args)})"
    return f"{result} -> {ast.unparse(node.returns)}" if node.returns else result

def analyze(path: Path) -> dict:
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    classes, funcs = [], []
    undocumented = []
    for n in tree.body:
        if isinstance(n, ast.ClassDef):
            methods = [m for m in n.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
            if not n.name.startswith("_"):
                if not ast.get_docstring(n):
                    undocumented.append(n.name)
                undocumented.extend(f"{n.name}.{m.name}" for m in methods
                                    if not m.name.startswith("_") and not ast.get_docstring(m))
            classes.append({
                "name": n.name, "line": n.lineno,
                "len": n.end_lineno - n.lineno + 1, "nodoc": not bool(ast.get_docstring(n)),
                "methods": len(methods),
                "biggest": sorted(((m.end_lineno - m.lineno + 1, m.name) for m in methods), reverse=True)[:3],
                "public_methods": [signature(m) for m in methods
                                   if m.name == "__init__" or not m.name.startswith("_")],
                "method_docs": {m.name: {"len": m.end_lineno - m.lineno + 1,
                                         "doc": ast.get_docstring(m),
                                         "nodoc": not bool(ast.get_docstring(m))}
                                for m in methods if not m.name.startswith("_")},
                "class_attrs": [t.id for a in n.body if isinstance(a, ast.Assign) for t in a.targets if isinstance(t, ast.Name)],
            })
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            entry = {"name": n.name, "line": n.lineno, "len": n.end_lineno - n.lineno + 1}
            if not n.name.startswith("_"):
                entry["signature"] = signature(n)
                entry["doc"] = ast.get_docstring(n)
                entry["nodoc"] = not bool(ast.get_docstring(n))
                if entry["nodoc"]:
                    undocumented.append(n.name)
            funcs.append(entry)
    imports = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.level == 0 and n.module and n.module.startswith("repair_tool"):
            imports.add(n.module)
        elif isinstance(n, ast.ImportFrom) and n.level and n.module:
            imports.add("." * n.level + n.module)
    return {
        "path": str(path.relative_to(ROOT)).replace("\\", "/"),
        "lines": len(src.splitlines()), "classes": classes, "functions": funcs,
        "undocumented_public": sorted(undocumented),
        "public_functions": [f["name"] for f in funcs if not f["name"].startswith("_")],
        "imports": sorted(imports),
        "broad_except": len(re.findall(r"^\s*except (Exception|BaseException)\b|^\s*except\s*:", src, re.M)),
        "hnap_literals": len(re.findall(r'"/HNAP1', src)),
        "cve_or_device_mentions": len(re.findall(r"\b(CVE-\d{4}-\d+|DIR-\d{3,4}[A-Z]?|DCS-\d+L|DAP-\d+|GO-RT)\b", src)),
    }

def missing_docs(rows: list[dict]) -> set[str]:
    """Return qualified names of public definitions missing docstrings."""
    return {f'{row["path"]}:{name}' for row in rows for name in row["undocumented_public"]}


def _is_type_checking_guard(node: ast.If) -> bool:
    """Return whether an ``if`` statement guards a ``TYPE_CHECKING`` block."""
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _iter_runtime_nodes(node: ast.AST):
    """Yield AST nodes outside ``if TYPE_CHECKING:`` blocks."""
    yield node
    if isinstance(node, ast.If) and _is_type_checking_guard(node):
        for child in node.orelse:
            yield from _iter_runtime_nodes(child)
        return
    for child in ast.iter_child_nodes(node):
        yield from _iter_runtime_nodes(child)


def _module_name_for_path(pkg_root: Path, path: Path) -> tuple[str, str]:
    """Return ``(canonical_module, effective_module_for_relative_resolution)``."""
    raw = ".".join(path.relative_to(pkg_root.parent).with_suffix("").parts)
    if raw.endswith(".__init__"):
        canonical = raw[:-9]
        return canonical, raw
    return raw, raw


def _resolve_import_from(eff_mod: str, node: ast.ImportFrom,
                         known_modules: set[str]) -> set[str]:
    """Resolve an ``ast.ImportFrom`` to target ``repair_tool`` module names."""
    if node.level == 0:
        base = node.module or ""
    else:
        parts = eff_mod.split(".")
        prefix = parts[:-node.level] if len(parts) >= node.level else []
        base = ".".join(prefix + (node.module.split(".") if node.module else []))
    targets: set[str] = set()
    if base.startswith("repair_tool") and base in known_modules:
        targets.add(base)
    for alias in node.names:
        if alias.name == "*":
            continue
        sub = f"{base}.{alias.name}" if base else alias.name
        if sub.startswith("repair_tool") and sub in known_modules:
            targets.add(sub)
    if not targets and base.startswith("repair_tool"):
        targets.add(base)
    return targets


def runtime_import_graph(pkg_root: Path = PKG) -> dict[str, set[str]]:
    """Build the runtime internal import graph, excluding ``TYPE_CHECKING`` blocks."""
    files = sorted(pkg_root.rglob("*.py"))
    mod_info = [_module_name_for_path(pkg_root, p) for p in files]
    known_modules = {canonical for canonical, _ in mod_info}
    graph: dict[str, set[str]] = {canonical: set() for canonical, _ in mod_info}
    for path, (canonical, eff_mod) in zip(files, mod_info):
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"),
                         filename=str(path))
        for node in _iter_runtime_nodes(tree):
            if isinstance(node, ast.ImportFrom):
                for target in _resolve_import_from(eff_mod, node, known_modules):
                    if target != canonical:
                        graph[canonical].add(target)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name
                    if name.startswith("repair_tool") and name != canonical:
                        if name in known_modules:
                            graph[canonical].add(name)
    return graph


def find_import_cycles(graph: dict[str, set[str]]) -> list[tuple[str, ...]]:
    """Return strongly connected components representing runtime import cycles."""
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[tuple[str, ...]] = []

    def strongconnect(node: str) -> None:
        nonlocal index
        indices[node] = index
        lowlink[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for neighbor in sorted(graph.get(node, ())):
            if neighbor not in indices:
                strongconnect(neighbor)
                lowlink[node] = min(lowlink[node], lowlink[neighbor])
            elif neighbor in on_stack:
                lowlink[node] = min(lowlink[node], indices[neighbor])
        if lowlink[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            if len(component) > 1 or node in graph.get(node, ()):
                cycles.append(tuple(sorted(component)))

    for mod in sorted(graph):
        if mod not in indices:
            strongconnect(mod)
    return sorted(cycles)


def find_cross_module_private_imports(
        pkg_root: Path = PKG) -> list[tuple[str, int, str, str]]:
    """Return ``(source_mod, line, target_mod, symbol)`` for cross-module ``_xxx`` imports."""
    files = sorted(pkg_root.rglob("*.py"))
    mod_info = [_module_name_for_path(pkg_root, p) for p in files]
    known_modules = {canonical for canonical, _ in mod_info}
    violations: list[tuple[str, int, str, str]] = []
    for path, (canonical, eff_mod) in zip(files, mod_info):
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"),
                         filename=str(path))
        for node in _iter_runtime_nodes(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            targets = _resolve_import_from(eff_mod, node, known_modules)
            for target in sorted(targets):
                if target == canonical or not target.startswith("repair_tool"):
                    continue
                for alias in node.names:
                    name = alias.name
                    if name.startswith("_") and not (
                            name.startswith("__") and name.endswith("__")):
                        # ``from . import _process`` imports a private submodule,
                        # not a private attribute inside another module.
                        if f"{target}.{name}" in known_modules:
                            continue
                        violations.append((canonical, node.lineno, target, name))
    return sorted(violations)


def find_forbidden_reverse_imports(
        graph: dict[str, set[str]]) -> list[tuple[str, str]]:
    """Return forbidden reverse edges into ``firmware.loop`` or ``workflow``."""
    violations: list[tuple[str, str]] = []
    for src, targets in sorted(graph.items()):
        if src == "repair_tool.workflow" and "repair_tool.firmware.loop" in targets:
            violations.append((src, "repair_tool.firmware.loop"))
        if src == "repair_tool.firmware.loop" and "repair_tool.workflow" in targets:
            violations.append((src, "repair_tool.workflow"))
        is_lower = (
            src in _LOWER_FIRMWARE_MODULES
            or any(src.startswith(prefix) for prefix in _LOWER_FIRMWARE_PREFIXES)
        )
        if is_lower and "repair_tool.firmware.loop" in targets:
            violations.append((src, "repair_tool.firmware.loop"))
    return sorted(violations)


def cross_file_names(rows: list[dict], *, include_public_methods: bool = True) -> list[str]:
    """Count each name once per file, including private module functions and public methods."""
    files_by_name: dict[str, set[str]] = {}
    for row in rows:
        names = {func["name"] for func in row["functions"]}
        if include_public_methods:
            for cls in row["classes"]:
                names.update(cls["method_docs"])
        for name in names:
            files_by_name.setdefault(name, set()).add(row["path"])
    return sorted(name for name, paths in files_by_name.items() if len(paths) > 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh the JSON audit")
    parser.add_argument("--check-docs", action="store_true", help="check public API documentation debt")
    parser.add_argument("--check-arch", action="store_true", help="check runtime import cycles and layering guards")
    args = parser.parse_args()
    files = sorted(PKG.rglob("*.py"))
    rows = [analyze(p) for p in files]
    rows.sort(key=lambda r: -r["lines"])
    if args.write:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "package-audit.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"{'lines':>6}  {'cls':>3} {'fn':>3}  {'broad':>5} {'HNAP':>4} {'dev':>3}  path")
    for r in rows:
        print(f"{r['lines']:6d}  {len(r['classes']):3d} {len(r['functions']):3d}  {r['broad_except']:5d} {r['hnap_literals']:4d} {r['cve_or_device_mentions']:3d}  {r['path']}")
    print(f"TOTAL lines: {sum(r['lines'] for r in rows)}  files: {len(rows)}")
    print(f"Files over 2000 lines: {sum(r['lines'] > 2000 for r in rows)}")
    names = cross_file_names(rows)
    print(f"Cross-file names (module functions and public methods): {len(names)}")
    print(f"Cross-file names (module functions only): {len(cross_file_names(rows, include_public_methods=False))}")
    missing = missing_docs(rows)
    print(f"Undocumented public definitions: {len(missing)}")
    exit_status = 0
    if args.check_docs:
        allowed = set(DOC_ALLOWLIST.read_text(encoding="utf-8").splitlines())
        for symbol in sorted(missing - allowed):
            print(f"Missing docstring: {symbol}")
        for symbol in sorted(allowed - missing):
            print(f"Remove resolved documentation exception: {symbol}")
        if missing != allowed:
            exit_status = 1
    if args.check_arch:
        graph = runtime_import_graph(PKG)
        cycles = find_import_cycles(graph)
        privates = find_cross_module_private_imports(PKG)
        reverse = find_forbidden_reverse_imports(graph)
        print(f"Runtime import cycles: {len(cycles)}")
        for comp in cycles:
            print(f"  Cycle: {' <-> '.join(comp)}")
        print(f"Cross-module private imports: {len(privates)}")
        for src, line, dst, sym in privates:
            print(f"  Private import: {src}:{line} -> {dst}.{sym}")
        print(f"Forbidden reverse dependencies: {len(reverse)}")
        for src, dst in reverse:
            print(f"  Reverse import: {src} -> {dst}")
        if cycles or privates or reverse:
            exit_status = 1
    return exit_status

if __name__ == "__main__":
    raise SystemExit(main())
