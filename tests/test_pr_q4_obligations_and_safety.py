"""Exercise handler coverage, script deltas and advisory wrapper diagnostics."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from repair_tool.firmware.ep_suite import (
    FrozenSuiteRecord, SuiteInventory, discover_suite_source, freeze_suite, validate_inventory,
    verify_append_only_dev_extension,
)
from repair_tool.firmware.handler_obligations import (
    CallingContextObligation, HandlerObligations, ParameterObligation, parse_handler_obligations,
    validate_handler_obligations,
)
from repair_tool.firmware.iotpatch_mcp import RepairTools
from repair_tool.firmware.local_preservation import verify_text_preservation
from repair_tool.firmware.script_safety import (
    ScriptSafetyResult, analyze_php_safety, analyze_shell_safety, check_php_ast_syntax,
)
from repair_tool.firmware.wrapper_sanity import analyze_wrapper_c_source
from test_pr4_endpoint_coverage import A, call_elf

_CASES = """
from repair_tool.firmware.ep_suite import case
@case("valid_typical", case_id="ok")
def save(c): c.http("POST", "/save")
@case("valid_sibling", holdout=True)
def edit(c): c.http("POST", "/edit")
@case("valid_boundary")
def edge(c): c.http("POST", "/edge")
@case("invalid_repro")
def bad(c): c.http("POST", "/bad")
@case("invalid_variant")
def other(c): c.http("POST", "/other")
"""
_RAW = {
    "parameters": {
        "name": {"valid_cases": ["ok", "edge"], "invalid_cases": ["bad"]},
        "label": {"valid_cases": ["edit"], "invalid_cases": ["other"]},
        "note": {"valid_cases": ["edit"], "invalid_inapplicable_reason": "Any value is legal"},
    },
    "calling_contexts": {"update": {"valid_cases": ["edit"]}},
}
_SUITE = _CASES + f"HANDLER_OBLIGATIONS: dict = {_RAW!r}\n"
_EMPTY = ScriptSafetyResult((), ())


def _tools(directory: Path, mode: str) -> RepairTools:
    target = directory / ("target" if mode == "repair" else "target.php")
    target.write_bytes(call_elf() if mode == "repair" else b"<?php echo 1;")
    web = directory / "web"
    web.mkdir()
    return RepairTools(directory / "state", target, web, mode=mode)


def test_obligation_discovery_and_legacy_inventory(tmp_path: Path) -> None:
    """Read both legacy and nested manifests and seal the declaration during extension."""
    legacy = discover_suite_source(_CASES)
    data = legacy.to_dict()
    del data["handler_obligations"]
    assert SuiteInventory.from_dict(data) == legacy
    assert validate_inventory(legacy) == (True, ())
    assert validate_inventory(legacy, require_handler_obligations=True) == (
        False, ("Missing HANDLER_OBLIGATIONS declaration",))
    path = tmp_path / "cases.py"
    path.write_text(_SUITE)
    frozen = freeze_suite(path, tmp_path)
    assert FrozenSuiteRecord.from_dict(json.loads((tmp_path / "frozen_suite.json").read_text())) == frozen
    declared = parse_handler_obligations(_RAW)
    assert declared == frozen.inventory.handler_obligations
    assert declared.parameters[0] == ParameterObligation("name", ("ok", "edge"), ("bad",))
    assert declared.calling_contexts == (CallingContextObligation("update", ("edit",)),)
    assert validate_inventory(frozen.inventory, require_handler_obligations=True) == (True, ())
    extended = _SUITE + '@case("valid_typical")\ndef extra(c): c.http("GET", "/extra")\n'
    inventory, added = verify_append_only_dev_extension(frozen, extended)
    assert added == ("extra",) and inventory.handler_obligations == declared
    with pytest.raises(ValueError, match="changed"):
        verify_append_only_dev_extension(frozen, extended.replace("update", "create"))


@pytest.mark.parametrize("literal", [
    "{}", "{'parameters': {}}", "{'other': {}}", "dict()", "{'parameters': []}",
    "{'parameters': {' ': {}}}", "{'parameters': {'x': {'unknown': []}}}",
    "{'parameters': {'x': {'valid_cases': 'ok'}}}",
    "{'parameters': {'x': {'valid_cases': ['ok', 'ok']}}}",
    "{'calling_contexts': {'a': {'invalid_cases': []}}}",
    "{'parameters': {'x': {}, 'x': {}}}",
    "{'parameters': {'x': {'valid_cases': [], 'valid_cases': ['ok']}}}",
    "{'parameters': {}, 'parameters': {'x': {}}}",
    "{'parameters': {'x': {'valid_cases': compute()}}}",
    f"{_RAW!r}\nHANDLER_OBLIGATIONS = {_RAW!r}",
])
def test_bad_literals(literal: str) -> None:
    """Reject duplicate, dynamic, empty and malformed dictionaries at discovery."""
    with pytest.raises(ValueError):
        discover_suite_source(_CASES + "HANDLER_OBLIGATIONS = " + literal)


@pytest.mark.parametrize("group, entry, issue", [
    ("parameters", {"invalid_cases": ["bad"]}, "valid_cases"),
    ("parameters", {"valid_cases": ["ok"]}, "invalid_cases"),
    ("parameters", {"valid_cases": ["ok"], "invalid_inapplicable_reason": " "}, "invalid_cases"),
    ("parameters", {"valid_cases": ["ok"], "invalid_cases": ["bad"],
                    "invalid_inapplicable_reason": "waived"}, "invalid_inapplicable_reason"),
    ("parameters", {"valid_cases": ["bad"], "invalid_cases": ["ok"]}, "wrong role"),
    ("parameters", {"valid_cases": ["ok"], "invalid_cases": ["bad", "missing"]}, "unknown case_id"),
    ("calling_contexts", {"valid_cases": []}, "valid_cases"),
    ("calling_contexts", {"valid_cases": ["ok", "bad"]}, "wrong role"),
    ("calling_contexts", {"valid_cases": ["save"]}, "unknown case_id"),
])
def test_coverage_errors(group: str, entry: dict, issue: str) -> None:
    """Validate every ID, including later IDs in a partially correct list."""
    raw = {group: {"field": entry}}
    inventory = discover_suite_source(_CASES + f"HANDLER_OBLIGATIONS = {raw!r}")
    ok, issues = validate_handler_obligations(parse_handler_obligations(raw), inventory.cases)
    assert not ok and any(issue in problem for problem in issues)
    assert validate_inventory(inventory) == (False, issues)


def test_qa_submission(tmp_path: Path) -> None:
    """Publish accepted obligations in both outputs and preserve a prior valid submission."""
    server = _tools(tmp_path, "qa")
    result = server.submit_ep_suite(_SUITE, "Cover inputs")
    assert result["submitted"]
    obligations = result["handler_obligations"]
    assert HandlerObligations.from_dict(obligations) == parse_handler_obligations(_RAW)
    assert not server.submit_ep_suite(_SUITE.replace("['edit']", "['absent']"), "Bad")["submitted"]
    assert json.loads((server.state / "qa_submission.json").read_text())["handler_obligations"] == obligations
    assert "handler_obligations" not in server.submit_ep_suite(_CASES, "Legacy")


@pytest.mark.parametrize("source", [b"<? echo 1; ?>", b"<?php echo '}';", b"<p><?= 1 ?></p>"])
def test_php_tags(source: bytes) -> None:
    """Recognize all supported tag styles and ignore braces in string literals."""
    assert check_php_ast_syntax(source) == (True, "")


@pytest.mark.parametrize("source", [b"echo 1;", b"<?php $x = ;", b"<? if ( { ?>"])
def test_php_bad_syntax(source: bytes) -> None:
    """Reject tagless text and malformed expressions even when brace counts match."""
    ok, reason = check_php_ast_syntax(source)
    assert not ok and reason


def test_php_missing_parser(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep syntax_checked false when neither the CLI nor the grammar is present."""
    original, candidate = tmp_path / "target.php", tmp_path / "candidate"
    original.write_text("<?php echo 1;")
    candidate.write_text("<?php echo 2;")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setitem(sys.modules, "tree_sitter_php", None)
    result = verify_text_preservation(baseline_file=original, candidate_file=candidate)
    assert not result.passed and not result.per_site[0]["syntax_checked"]
    assert "unavailable" in result.violations[0]


@pytest.mark.parametrize("expression", [
    "ereg('x', $x)", "EREGI('x', $x)", "in_array($x, $a)", "in_array($x,$a,1)",
    "array_search($x,$a)", "array_search($x,$a,$strict)", "array_search($x,$a,true) != false",
    "false == (array_search($x,$a,true))", "!array_search($x,$a,true)",
    r"!(\array_search($x, $a, TRUE))", "if (array_search($x, $a, true)) echo 1",
    "$r = array_search($x, $a, true) ? 1 : 0",
])
def test_php_delta(expression: str) -> None:
    """Keep legacy violations neutral and catch a single additional occurrence."""
    before = f"<?php {expression};"
    assert analyze_php_safety(before, before + " echo 1;") == _EMPTY
    result = analyze_php_safety(before, before + f" {expression};")
    assert len(result.violations) == 1 and not result.warnings


def test_php_safe_forms_and_scope() -> None:
    """Distinguish functions from methods, quoted text, comments and unrelated guards."""
    safe = """<?php
    // ereg('x', $x);
    echo 'in_array($x, $a)';
    $obj->ereg();
    is_string($x) && in_array($x, $arr, /* strict */ true);
    array_search($x, $arr, true) !== false;
    if (is_string($_POST['x'])) preg_match('/x/', $_POST['x']);
    """
    assert analyze_php_safety("", safe) == _EMPTY
    extra = "function other() { preg_match('/x/', $_POST['x']); }"
    result = analyze_php_safety(safe, safe + extra)
    assert not result.violations and "preg_match" in result.warnings[0]
    assert analyze_php_safety(safe + extra, safe + extra + " echo 2;") == _EMPTY


@pytest.mark.parametrize("function, superglobal", [
    ("strcmp", "$_GET"), ("strncmp", "$_POST"), ("strpos", "$_REQUEST"), ("stripos", "$_COOKIE"),
])
def test_request_arguments(function: str, superglobal: str) -> None:
    """Match guards to the particular request value in the current scope."""
    value = f"{superglobal}['field']"
    args = f"{value}, 'a'" + (", 1" if function == "strncmp" else "")
    call = f"{function}({args});"
    assert analyze_php_safety("", f"<?php is_string({value}) && {call}") == _EMPTY
    result = analyze_php_safety("", f"<?php is_string($other) && {call}")
    assert not result.violations and function in result.warnings[0]


def test_php_mcp_check3(tmp_path: Path) -> None:
    """Surface warnings in MCP and saved evidence for semantic findings."""
    server = _tools(tmp_path, "text_repair")
    result = server.propose_text_patch([dict(old="echo 1", new="preg_match('/x/', $_POST['x'])")])
    assert result["check3_passed"] and "is_string" in result["warnings"][0]
    saved = server.state / "candidates" / result["candidate_id"] / "check3.json"
    assert json.loads(saved.read_text())["per_site"][0]["safety_warnings"] == result["warnings"]
    result = server.propose_text_patch([dict(old="echo 1", new="in_array($x, $a)")])
    assert result["check3_passed"] and "in_array" in result["safety_warnings"][0]


@pytest.mark.parametrize("line", ['eval "$cmd"', '"eval" "$cmd"', "'eval' \"$cmd\"",
                                  '. $file', '. "$file"', ". '/dir/'$file", 'source $file',
                                  'true && eval "$cmd"', 'if true; then . "$file"; fi'])
def test_shell_dynamic_commands(line: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject newly introduced commands even on a host without ShellCheck."""
    monkeypatch.setattr(shutil, "which", lambda name: None)
    old = f"#!/bin/sh\n{line}\n"
    safe = "# eval x\necho \"eval $x\"\n. /etc/profile\n. '/dir/$literal'\ncat <<'EOF'\neval ignored\nEOF\n"
    assert analyze_shell_safety(old, old + safe) == _EMPTY
    assert len(analyze_shell_safety(old, old + line).violations) == 1


def test_obligations_mutation_rejected() -> None:
    """Reject top-level in-place mutations to HANDLER_OBLIGATIONS after declaration."""
    for suffix in ('HANDLER_OBLIGATIONS |= {"parameters": {}}\n', 'HANDLER_OBLIGATIONS["parameters"] = {}\n'):
        with pytest.raises(ValueError, match="Cannot mutate"):
            discover_suite_source(_SUITE + suffix)


def test_shellcheck_delta() -> None:
    """Count repeated code and line pairs independently of line number and whitespace."""
    before = "echo $a\n"
    after = "# moved\n  echo   $a\necho $a\nbad\n"
    prior = dict(code=2086, level="info", line=1, message="Quote expansion")
    diagnostics = [[prior], [dict(prior, line=2), dict(prior, line=3),
                             dict(code=1000, level="error", line=4, message="Broken"),
                             dict(code=9999, level="warning", line=4, message="Check"),
                             dict(code=9998, level="info", line=4, message="Ignore")]]
    with patch.object(subprocess, "run", side_effect=[
            subprocess.CompletedProcess([], 1, json.dumps(rows)) for rows in diagnostics]) as run:
        result = analyze_shell_safety(before, after, shellcheck_bin="custom")
    assert [call.kwargs["input"] for call in run.call_args_list] == [before, after]
    assert run.call_args.args[0] == ["custom", "-s", "sh", "-f", "json", "-"]
    assert result.violations == ("SC1000: Broken",)
    assert result.warnings == ("SC2086: Quote expansion", "SC9999: Check")


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="requires ShellCheck")
def test_real_shellcheck() -> None:
    """Check real parser errors and quoting feedback against the host executable."""
    before = "#!/bin/sh\necho $x\n"
    assert analyze_shell_safety(before, before + "echo ok\n") == _EMPTY
    result = analyze_shell_safety(before, before + "echo $x\n")
    assert sum("SC2086" in warning for warning in result.warnings) == 1
    assert analyze_shell_safety(before, before + "if then\n").violations
    assert analyze_shell_safety("echo one\r\n", "echo two\r\n") == _EMPTY
    added = analyze_shell_safety("echo one\n", "echo one\r\n")
    assert any("SC1017" in violation for violation in added.violations)


def test_shell_check3(tmp_path: Path) -> None:
    """Bind new shell violations to the preservation verdict."""
    original, candidate = tmp_path / "target.sh", tmp_path / "candidate"
    original.write_text("echo ok\n")
    candidate.write_text('eval "$cmd"\n')
    result = verify_text_preservation(baseline_file=original, candidate_file=candidate)
    assert result.passed and any("eval" in issue for issue in result.safety_warnings)


def test_stack_reads() -> None:
    """Limit stack slot diagnostics to actual wrapper reads without a format scan."""
    head = "int repair_entry(char *fmt,int b,int c,int d,int a4,int a5){"
    source = head + "/* '%' */ (void)a4; return a5; }"
    warnings = analyze_wrapper_c_source(source)
    assert len(warnings) == 1 and "a5" in warnings[0] and "format" in warnings[0]
    assert not analyze_wrapper_c_source(source, mode="leaf")
    assert not analyze_wrapper_c_source(head + """
        if (!fmt) return 1;
        int count = 0;
        while (*fmt) if (*fmt++ == '%') count++;
        return count >= 5 && a5;
    }""")
    assert not analyze_wrapper_c_source("int repair_entry(")
    assert not analyze_wrapper_c_source("int helper(char *p) { return *p; }")


@pytest.mark.parametrize("loop, test", [
    ("while (p[i]=='a' || p[i]=='.') ++i;", "p[i]!='.'"),
    ("for (; *p=='a' || *p=='/'; ++p) {}", "*p=='/'"),
])
def test_delimiter(loop: str, test: str) -> None:
    """Match the advancing cursor and delimiter and exclude loops stopping at it."""
    source = f"int repair_entry(char *p,int i){{ if(!p)return 1; {loop} if({test})return 1; return 0; }}"
    assert "delimiter" in analyze_wrapper_c_source(source)[0]
    assert not analyze_wrapper_c_source(source.replace("=='a' || p[i]==", "!='a' && p[i]!=")
                                      .replace("=='a' || *p==", "!='a' && *p!="))
    assert not analyze_wrapper_c_source(source.replace(test, "p[i]==':'"))


def test_delimiter_after_intermediate_statement() -> None:
    """Follow the same cursor through a length check and stop after a reset."""
    body = """int repair_entry(char *p, int i) {
        if (!p) return 1;
        while (p[i] == ':' || p[i] == 'a') ++i;
        if (i < 2) return 1;
        return p[i] != ':';
    }"""
    assert "delimiter" in analyze_wrapper_c_source(body)[0]
    assert not analyze_wrapper_c_source(body.replace("return p[i]", "i = 0; return p[i]"))


@pytest.mark.parametrize("read", ["p[0]", "*p", "p->field"])
def test_pointer_checks(read: str) -> None:
    """Only earlier tests of the pointer itself count as guards."""
    head = "int repair_entry(char *p){"
    assert "NULL" in analyze_wrapper_c_source(head + f"return {read};}}")[0]
    for statement in (f"if(!p) return 1; return {read};", f"return p && {read};",
                      f"return !p || {read};", f"return p != NULL ? {read} : 1;",
                      f"if (enabled && p) return {read}; return 1;"):
        assert not analyze_wrapper_c_source(head + statement + "}")


def test_mcp_wrapper_advisory(tmp_path: Path) -> None:
    """Build a real fixture and ensure advisory output cannot change Check 3."""
    server = _tools(tmp_path, "repair")
    result = server.compile_and_implant([dict(site=hex(A), mode="wrapper",
                                              source="int repair_entry(char *p){return !p[0];}")])
    assert result["built_ok"] and result["check3_passed"], result
    assert not result["check3_violations"] and result["warnings"][0].startswith(hex(A))
    saved = server.state / "candidates" / result["candidate_id"] / "check3.json"
    assert json.loads(saved.read_text())["passed"] is True
    assert json.loads(saved.read_text())["safety_warnings"] == result["warnings"]
