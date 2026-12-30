from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware import ep_runner, script_safety, template_seed
from repair_tool.firmware.ep_runner import CaseExecution, calibrate_baseline
from repair_tool.firmware.ep_suite import CaseSpec, FrozenSuiteRecord, SuiteInventory
from repair_tool.firmware.managed_primitives import (
    count_sprintf_fixed_literal_bytes, emit_managed_primitive, managed_primitive_schema,
    normalize_primitive_params,
)
from repair_tool.firmware.runtime_observations import (
    HttpObservation, ProtocolObservation, ServiceLivenessObservation,
)
from repair_tool.firmware.runtimes import firmae_live
from repair_tool.firmware.script_safety import analyze_php_safety
from repair_tool.firmware.webroots import WEBROOT_DIRS


def test_format_string_byte_count_schema_and_canonical_source():
    fmt = "pré %% %s "
    count = len("pré".encode()) + 1 + 1 + 1 + 1
    assert count_sprintf_fixed_literal_bytes(fmt) == count
    schema = managed_primitive_schema("bof_sprintf_str_guard")
    assert "fixed_literal_bytes" in schema["required"]
    assert schema["input_alternatives"] == [["n_obj", "fixed_literal_bytes"],
                                             ["n_obj", "format_string"]]
    from_format = normalize_primitive_params("bof_sprintf_str_guard", {"n_obj": 64, "format_string": fmt})
    from_count = normalize_primitive_params(
        "bof_sprintf_str_guard", {"n_obj": 64, "fixed_literal_bytes": count})
    assert from_format["fixed_literal_bytes"] == count
    assert "format_string" not in from_format
    assert emit_managed_primitive("bof_sprintf_str_guard", {"n_obj": 64, "format_string": fmt}).source == \
        emit_managed_primitive("bof_sprintf_str_guard", from_count).source
    assert normalize_primitive_params("bof_sprintf_str_guard", {
        "n_obj": 64, "format_string": fmt, "fixed_literal_bytes": count,
    })["fixed_literal_bytes"] == count


@pytest.mark.parametrize("value", [
    "prefix", "%s%s", "%d%s", "%03s", "%.*s", "%1$s", "dangling %",
    "%s and %s", "\x00%s", "\ud800%s", 123,
])
def test_format_string_rejects_unsupported_or_invalid_input(value):
    with pytest.raises(ValueError):
        count_sprintf_fixed_literal_bytes(value)


def test_format_string_requires_substitution_and_cross_checks_count():
    for value in ("plain text", "prefix %%"):
        with pytest.raises(ValueError, match="exactly one"):
            count_sprintf_fixed_literal_bytes(value)
    with pytest.raises(ValueError, match="does not match"):
        normalize_primitive_params("bof_sprintf_str_guard", {
            "n_obj": 64, "format_string": "x%s", "fixed_literal_bytes": 2,
        })
    assert normalize_primitive_params("bof_sprintf_str_guard", {
        "n_obj": 64, "format_string": "x%s ",
    })["fixed_literal_bytes"] == 2


def test_mcp_primitive_error_includes_format_alternatives():
    from repair_tool.firmware.iotpatch_mcp import RepairTools

    tools = object.__new__(RepairTools)
    with pytest.raises(ValueError, match="accepted input alternatives"):
        tools.emit_reference_primitive("bof_sprintf_str_guard", {"n_obj": 64})


def test_webroot_order_and_safe_sorted_discovery(tmp_path: Path):
    assert WEBROOT_DIRS == (
        "www", "www.eng", "htdocs", "web", "var/www", "usr/www", "usr/share/www",
        "home/www", "etc_ro/web", "etc_ro/www", "webroot_ro", "usr/local/www", "rom/www",
        "boaroot",
    )
    root = tmp_path / "root"
    (root / "www" / "z").mkdir(parents=True)
    (root / "www" / "a").mkdir()
    (root / "www" / "z" / "route.cgi").write_text("z")
    (root / "www" / "a" / "route.cgi").write_text("a")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.cgi").write_text("secret")
    (root / "www" / "escape.cgi").symlink_to(outside / "secret.cgi")
    matches = template_seed._find_template_files(root.resolve(), ["route.cgi", "secret.cgi"])
    assert [path.relative_to(root).as_posix() for path in matches] == [
        "www/a/route.cgi", "www/z/route.cgi",
    ]


def test_runtime_webroot_extraction_rejects_unsafe_targets_and_output(tmp_path: Path):
    root = tmp_path / "root"
    (root / "www").mkdir(parents=True)
    (root / "bin").mkdir()
    (root / "bin" / "target").write_bytes(b"target")
    (root / "www" / "page.html").write_text("page")
    output = tmp_path / "out"
    result = firmae_live._extract(root, "bin/target", output, 10, 100, False)
    assert result["web_files"] == ["www/page.html"]
    assert (output / "www/page.html").read_text() == "page"
    with pytest.raises(RepairError):
        firmae_live._extract(root, "../outside", tmp_path / "bad", 10, 100, False)
    with pytest.raises(ValueError):
        firmae_live._extract(root, "bin/target", root / "inside", 10, 100, False)


def test_template_root_fallback_skips_symlink_assets(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "route.cgi").write_text("safe")
    outside = tmp_path / "outside.cgi"
    outside.write_text("unsafe")
    (root / "escape.cgi").symlink_to(outside)
    assert template_seed._find_template_files(root.resolve(), ["escape.cgi"]) == []
    assert [p.name for p in template_seed._find_template_files(root.resolve(), ["route.cgi"])] == ["route.cgi"]


def test_php_findings_are_source_positioned_and_condition_edits_count():
    baseline = '<?php in_array($value, $choices);'
    appended = '<?php in_array($value, $choices); echo "unrelated";'
    assert analyze_php_safety(baseline, appended).violations == ()
    changed = '<?php if (array_search($value, $choices) == 0) { echo "x"; }'
    result = analyze_php_safety("<?php if (true) { echo \"x\"; }", changed)
    assert any("requires literal true" in item for item in result.violations)
    assert any("Loose array_search comparison" in item for item in result.violations)
    assert analyze_php_safety("<?php echo 0;", '<?php \\in_array($v, $a, (true));').violations == ()


def test_php_deleted_type_guard_exposes_string_call_warning():
    baseline = "<?php if (is_string($_GET['x']) && strpos($_GET['x'], 'a')) { echo 'ok'; }"
    candidate = "<?php if (strpos($_GET['x'], 'a')) { echo 'ok'; }"
    result = analyze_php_safety(baseline, candidate)
    assert result.warnings == ("Guard request input with is_string before calling strpos",)


@pytest.mark.parametrize("literal, expected", [
    (r"/x$/D", ""),
    (r"/x$/", "newline-permissive $"),
    (r"/(?m)x$/D", "newline-permissive $"),
    (r"/x$/Dm", "newline-permissive $"),
    (r"/foo\$/", ""),
    (r"/[$]/", ""),
    (r"/(?# $)x/", ""),
    ("/x # $\n /x", ""),
    (r"/(?:x\Z|y\z)/", "newline-permissive \\Z"),
    (r"/(?:x$|y\z)/", "newline-permissive $"),
    (r"{(?:x$)}D", ""),
])
def test_pcre_trailing_newline_rules(literal, expected):
    problem = script_safety._pcre_trailing_newline_problem(literal)
    assert expected in problem if expected else not problem


def test_php_dynamic_pattern_is_a_review_warning():
    result = analyze_php_safety("<?php echo 0;", "<?php preg_match($pattern, $value);")
    assert result.warnings == ("Dynamic preg_match pattern requires trailing-newline review",)


def test_php_single_quoted_pattern_escaping_is_decoded():
    candidate = r"<?php preg_match('/foo\\$/', $value);"
    assert analyze_php_safety("<?php echo 0;", candidate).violations == ()


class _CalibrationGuest:
    def __init__(self, number, closed):
        self.number = number
        self.closed = closed
        self.last_path = ""
        self.close_count = 0

    def snapshot_nvram(self):
        from repair_tool.firmware.runtime_observations import NvramSnapshot
        return NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})

    def deliver_protocol(self, *, scheme, port, method, path, headers, body, timeout_seconds):
        self.last_path = path
        return ProtocolObservation(
            "http", method or "GET", path, port, 200, "eA==", 1, "x", {},
            "complete", True, False, 1.0,
        )

    def check_service_alive(self, *, serial_offset):
        crash = self.last_path == "/crash"
        return ServiceLivenessObservation(
            True, True, not crash, ("SIGSEGV",) if crash else (), not crash,
            "http", True, True,
        )

    def close(self):
        self.close_count += 1


def _frozen_suite(tmp_path: Path, source: str, cases: tuple[CaseSpec, ...]) -> FrozenSuiteRecord:
    path = tmp_path / "suite.py"
    path.write_text(source)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    inventory = SuiteInventory(cases, {}, tuple(case.case_id for case in cases), ())
    return FrozenSuiteRecord(str(path), digest, inventory, "unit fixture")


def test_partition_calibration_recovers_after_invalid_crash_without_extra_boots(tmp_path):
    source = '''
from repair_tool.firmware.ep_suite import case
@case("valid_typical")
def normal(client):
    client.http("GET", "/normal")
    client.expect_body_contains("x")
@case("invalid_repro")
def crash(client):
    client.http("GET", "/crash")
@case("invalid_variant")
def follow(client):
    client.http("GET", "/follow")
'''
    cases = (CaseSpec("normal", "valid_typical"), CaseSpec("crash", "invalid_repro"),
             CaseSpec("follow", "invalid_variant"))
    frozen = _frozen_suite(tmp_path, source, cases)
    acquired = []

    def factory():
        guest = _CalibrationGuest(len(acquired), [])
        acquired.append(guest)
        return guest

    baseline = calibrate_baseline(
        frozen, baseline_sha256="a" * 64, vuln_class="buffer_overflow", session_factory=factory,
        dest_dir=tmp_path / "evidence", require_persistent_nvram_check=False)
    assert baseline.usable, baseline.issues
    assert baseline.reproduced_case_ids == ("crash",)
    assert len(acquired) == 4
    assert all(guest.close_count == 1 for guest in acquired)


def test_failed_valid_pass_diagnostic_is_safe_and_deterministic():
    from repair_tool.firmware.runtime_observations import NvramSnapshot, nvram_semantic_delta

    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
    liveness = ServiceLivenessObservation(
        True, False, None, ("SIGSEGV", "SIGSEGV"), False, "tcp", False, None)
    obs = ProtocolObservation(
        "http", "GET", "/secret", 80, 500, "c2VjcmV0", 6, "secret", {},
        "complete", True, False, 1.0,
    )
    run = ep_runner._CaseRun(CaseExecution((obs,), ()), snapshot, snapshot,
                   nvram_semantic_delta(snapshot, snapshot), liveness, None, False,
                   "unsafe case", ("d",))
    diagnostic = ep_runner._valid_pass_diagnostic("case", 2, run)
    assert diagnostic == (
        "case: pass=2 status_code=500 receive=complete http_alive=false process_alive=null "
        "service_alive_after=false serial_crash_signals=[\"SIGSEGV\"] "
        "probe_protocol=tcp probe_ok=false"
    )
    assert "secret" not in diagnostic
    unsafe_receive = ProtocolObservation(
        "http", "GET", "/secret", 80, 500, "", 0, "", {}, "token-value", True, False, 1.0,
    )
    unsafe_run = replace(run, execution=CaseExecution((unsafe_receive,), ()))
    safe_diagnostic = ep_runner._valid_pass_diagnostic("case", 2, unsafe_run)
    assert "receive=unknown" in safe_diagnostic
    assert "token-value" not in safe_diagnostic


@pytest.mark.parametrize("budget", [1, 2])
def test_shared_template_scan_budget_and_path_dedup(tmp_path, monkeypatch, budget):
    (tmp_path / "www").mkdir()
    (tmp_path / "www" / "ignore").write_text("x")
    (tmp_path / "zzz").mkdir()
    page = tmp_path / "zzz" / "page.php"
    page.write_text("ok")
    monkeypatch.setattr(template_seed, "_MAX_SCAN_FILES", budget)
    matches = template_seed._find_template_files(tmp_path, ["page.php"])
    assert matches == ([] if budget == 1 else [page])


def test_oversize_files_do_not_consume_template_slots(tmp_path, monkeypatch):
    monkeypatch.setattr(template_seed, "_MAX_TEMPLATE_BYTES", 3)
    for name in "abcde":
        directory = tmp_path / "www" / name
        directory.mkdir(parents=True)
        (directory / "page.php").write_bytes(b"abc" if name == "e" else b"abcd")
    assert template_seed._find_template_files(tmp_path, ["page.php"]) == [tmp_path / "www/e/page.php"]


@pytest.mark.parametrize("pattern,unsafe", [
    (r"/foo\$/", True), (r"/foo\x24/", True), (r"/foo\044/", True),
    (r"/foo\u{24}/", True), (r"/foo\\$/", False), (r"/foo\n$/", True),
    (r"/(?x)a # comment\nx\$/", True), (r"/foo\\z/", False),
])
def test_php_static_encapsed_patterns_decode_escapes(pattern, unsafe):
    result = analyze_php_safety("", f'<?php preg_match("{pattern}", $s);')
    assert not result.warnings
    assert bool(result.violations) is unsafe


def test_php_interpolation_remains_dynamic():
    result = analyze_php_safety("", r'<?php preg_match("/$name\$/", $s);')
    assert result.warnings == ("Dynamic preg_match pattern requires trailing-newline review",)


@pytest.mark.parametrize("pattern,unsafe", [
    ("/(?x:a)#z$/", True), ("/(?m:a)b$/D", False),
    ("/(?m)(?-m)b$/D", False), ("/(?x)(?-x)#b$/", True),
    ("/(?m)(?-m:a$)b$/D", True), ("/(?m)(?-m:a$)b/D", False),
    ("/(?x)(?-x:#a$)/", True), ("/((?x)a)#x$/", True), ("/((?m)a)b$/D", False),
    ("/(?x:# hidden $\nx)/", False), ("/(?m:x$)/D", True),
    ("/[]$]/", False), ("/[^]$]/", False), ("/[[:alpha:]$]/", False),
    (r"/[\]$]/", False), ("/[[:alpha:]$]$/", True), ("/[]$]$/", True),
])
def test_pcre_modifier_scopes_and_character_classes(pattern, unsafe):
    assert bool(script_safety._pcre_trailing_newline_problem(pattern)) is unsafe


def test_php_comparison_span_outside_control_flow():
    source = "<?php $result = array_search($v, $a, true) == 0;"
    assert analyze_php_safety(source, source + " echo 0;").violations == ()
    issues = analyze_php_safety(source, source.replace("==", "!=")).violations
    assert len(issues) == 1 and "Loose array_search" in issues[0]


@pytest.mark.parametrize("prefix,suffix", [
    ("", " // unrelated"), ("", " log_event();"), ("echo 'pré'; ", ""),
    ("echo 'pré'; ", " echo 1;"),
])
@pytest.mark.parametrize("expression", [
    "array_search(\n    $v,\n    $choices\n)",
    "array_search(\n    $v, $choices, true\n) == 0",
])
def test_php_multiline_finding_ignores_edits_outside_its_bytes(expression, prefix, suffix):
    source = f"<?php\n$result = {expression};\n"
    edited = f"<?php\n{prefix}$result = {expression};{suffix}\n"
    assert analyze_php_safety(source, edited).violations == ()
    assert analyze_php_safety(edited, source).violations == ()
    changed = edited.replace("== 0", "!= 0") if "==" in expression else edited.replace("$v,", "$other,")
    assert len(analyze_php_safety(source, changed).violations) == 1


@pytest.mark.parametrize("sibling", [" log_event(\n    $r\n);", " $n = count(\n $choices\n);"])
def test_php_multiline_sibling_preserves_the_original_closing_line(sibling):
    call = "array_search(\n    $v,\n    $choices\n)"
    source = f"<?php\n$r = {call};\n"
    edited = f"<?php\n$r = {call};{sibling}\n"
    assert not analyze_php_safety(source, edited).violations
    assert not analyze_php_safety(edited, source).violations
    changed = edited.replace("$v,", "$x,")
    assert len(analyze_php_safety(source, changed).violations) == 1
    compared = source.replace(");", ", true) == 0;")
    changed = edited.replace(");", ", true) != 0;", 1)
    issues = analyze_php_safety(compared, changed).violations
    assert len(issues) == 1 and "Loose array_search" in issues[0]


@pytest.mark.parametrize("separator", [" ", "\n"])
def test_php_unchanged_locations_survive_insertion_and_deletion(separator):
    prefix = "<?php " + separator
    other = "echo 'pré';" + separator
    call = "in_array($v, $choices);"
    source = prefix + call
    assert not analyze_php_safety(prefix + other + call, source).violations
    for inserted in (call, "in_array($new, $choices);"):
        assert len(analyze_php_safety(source, prefix + inserted + separator + call).violations) == 1
    moved = prefix + call.replace("$v", "$changed")
    assert len(analyze_php_safety(source, moved).violations) == 1


@pytest.mark.parametrize("expression,guarded", [
    ("is_string(V) && CALL", True), ("(is_string(V) && $a) && CALL", True),
    ("if (is_string(V)) { CALL; }", True), ("is_string(V) || CALL", False),
    ("!is_string(V) && CALL", False), ("if (!is_string(V)) { CALL; }", False),
    ("if (is_string(V) || $a) { CALL; }", False), ("is_string(V); CALL", False),
    ("if (is_string(V)) { echo 0; } else { CALL; }", False),
    ("if (is_string(V)) { echo 0; } CALL", False),
])
def test_request_guard_scope_is_path_sensitive(expression, guarded):
    source = expression.replace("CALL", "strpos(V, 'x')").replace("V", "$_GET['x']")
    result = analyze_php_safety("", "<?php " + source + ";")
    assert bool(result.warnings) is not guarded


@pytest.mark.parametrize("args", [
    "subject: $_POST['x'], pattern: '/x$/'", "pattern: '/x$/', subject: $_POST['x']",
    "'/x$/', subject: $_POST['x']",
])
def test_preg_match_named_arguments(args):
    result = analyze_php_safety("", f"<?php preg_match({args});")
    assert len(result.violations) == 1 and "newline-permissive" in result.violations[0]
    assert result.warnings == ("Guard request input with is_string before calling preg_match",)


def _two_cases(tmp_path):
    return _frozen_suite(tmp_path, '''
@case("invalid_repro")
def crash(client):
    client.http("GET", "/crash")
@case("invalid_variant")
def follow(client):
    client.http("GET", "/follow")
''', (CaseSpec("crash", "invalid_repro"), CaseSpec("follow", "invalid_variant")))


def test_failed_replacement_after_one_good_idle_sample_degrades(tmp_path, monkeypatch):
    acquired = []

    def factory():
        if acquired:
            raise RuntimeError("secret startup message")
        acquired.append(_CalibrationGuest(0, []))
        return acquired[0]

    monkeypatch.setattr(ep_runner, "_idle_drift", lambda *args: ("uptime",))
    record = calibrate_baseline(
        _two_cases(tmp_path), session_factory=factory, baseline_sha256="a" * 64,
        idle_nvram_sample_seconds=0, vuln_class="buffer_overflow")
    assert not record.usable and record.idle_nvram_sample_status == "degraded"
    assert record.idle_nvram_drift_samples == () and record.nvram_volatility_policy.changed_keys == ()
    assert "guest_start_failed" in str(record.issues) and "secret" not in str(record.issues)
    assert acquired[0].close_count == 1


@pytest.mark.parametrize("origin", ["reset", "suite", "configuration"])
def test_calibration_never_translates_caller_exceptions(tmp_path, monkeypatch, origin):
    guest = _CalibrationGuest(0, [])
    kwargs = {}
    error = ValueError("caller failure")

    def fail(*args, **kwargs):
        raise error

    if origin == "reset":
        kwargs["reset_state_fn"] = fail
    elif origin == "suite":
        monkeypatch.setattr(ep_runner, "_run_suite", fail)
    else:
        kwargs["case_timeout_seconds"] = -1
    with pytest.raises(ValueError) as caught:
        calibrate_baseline(_two_cases(tmp_path), session_factory=lambda: guest, baseline_sha256="a" * 64,
                           vuln_class="buffer_overflow", **kwargs)
    if origin != "configuration":
        assert caught.value is error
    assert guest.close_count == 1


@pytest.mark.parametrize("origin", ["enter", "exit", "close"])
def test_only_factory_owned_session_failures_are_published(tmp_path, origin):
    class Guest(_CalibrationGuest):
        def close(self):
            if origin == "close":
                raise OSError("sensitive detail")

    class Manager:
        def __enter__(self):
            if origin == "enter":
                raise RuntimeError("sensitive detail")
            return Guest(0, [])

        def __exit__(self, *args):
            raise OSError("sensitive detail")

    record = calibrate_baseline(
        _two_cases(tmp_path), session_factory=lambda: Guest(0, []) if origin == "close" else Manager(),
        baseline_sha256="a" * 64, vuln_class="buffer_overflow")
    assert not record.usable and "sensitive" not in str(record.issues)
    assert "Calibration infrastructure failure" in str(record.issues)


def test_worker_stderr_and_serial_diagnostics_stay_out_of_public_issues(tmp_path):
    class Guest(_CalibrationGuest):
        def check_service_alive(self, *, serial_offset):
            return ServiceLivenessObservation(True, False, False, ("SIGSEGV", "secret-serial"), False)

    frozen = _frozen_suite(tmp_path, '''
@case("valid_typical")
def normal(client):
    client.http("GET", "/normal")
    raise RuntimeError("secret-valid")
@case("invalid_repro")
def invalid(client):
    client.http("GET", "/invalid")
    raise RuntimeError("secret-invalid")
''', (CaseSpec("normal", "valid_typical"), CaseSpec("invalid", "invalid_repro")))
    record = calibrate_baseline(frozen, Guest(0, []), baseline_sha256="a" * 64,
                                vuln_class="buffer_overflow", require_persistent_nvram_check=False)
    assert not record.usable
    assert "secret-valid" in record.valid_baselines["normal"].runs[0].execution.error
    assert "secret" not in str(record.issues)
    assert "SIGSEGV" in str(record.issues)
    assert {"normal: worker_failed", "invalid: worker_failed"}.issubset(record.issues)


def test_qa_documents_zero_based_policy_selection_and_priority():
    docs = (Path(__file__).resolve().parents[1] / "skills/iot-patch-qa/SKILL.md").read_text()
    assert "policy_observation_index=None" in docs and "zero-based" in docs
    assert "expect_policy_denied()" in docs and "take precedence" in docs
