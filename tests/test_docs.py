"""Guard public API documentation by qualified name."""
import re

from repair_tool.cli import _EXIT_CODES, exit_code
from scripts.audit_package import DOC_ALLOWLIST, PKG, analyze, missing_docs


def test_public_documentation_debt():
    missing = missing_docs([analyze(path) for path in PKG.rglob("*.py")])
    allowed = set(DOC_ALLOWLIST.read_text(encoding="utf-8").splitlines())
    assert not missing - allowed, f"Missing public docstrings: {sorted(missing - allowed)}"
    assert not allowed - missing, f"Remove resolved exceptions: {sorted(allowed - missing)}"


def test_documented_exit_codes_match_dispatcher():
    modules = (PKG.parent / "docs" / "MODULES.md").read_text(encoding="utf-8")
    section = modules.split("## 10.", 1)[1].split("\n## ", 1)[0]
    documented = {}
    for code, cell in re.findall(r"^\| (\d+) \| ([^|]+) \|$", section, re.MULTILINE):
        for name in re.findall(r"`([a-z_]+)`", cell):
            assert name not in documented
            documented[name] = int(code)
    for name, code in _EXIT_CODES.items():
        assert documented[name] == code
    for name, code in documented.items():
        assert exit_code(name) == code
    assert {name: _EXIT_CODES[name] for name in
            ("backend_disabled", "needs_build_change", "adaptation_required")} == {
        "backend_disabled": 2, "needs_build_change": 2, "adaptation_required": 3,
    }
