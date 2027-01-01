"""Exercise the EP contract across calibration, verification, review and replay."""
import json
from dataclasses import replace

import pytest

from repair_tool.firmware import ep_runner as ep
from repair_tool.firmware.ep_suite import CaseSpec, freeze_suite, validate_inventory
from repair_tool.firmware.iotpatch_mcp import RepairTools
from repair_tool.firmware.pipeline_inputs import combine_markers
from repair_tool.firmware.review_artifacts import build_dev_summary_markdown, read_dev_summary_markdown
from repair_tool.firmware.runtime_observations import (
    NvramEntry, ReadinessSpec, nvram_deltas_match, nvram_semantic_delta,
    readiness_probe_healthy, usable_response,
)
from repair_tool.firmware.v3_verifier import (
    BinaryVerdict, CheckResult, ExpectedTestInventory, NormalTrialRecord, SafetyTrialRecord,
    evaluate_check1_safety_and_state as check1, evaluate_check2_functional_equivalence as check2,
)
from repair_tool.storage import sha
from test_pr8b_ep_suite_and_runner import _EMPTY, _INVALID, _LIVE, _Session, _WRITES, _freeze, _obs
from test_pr_q7_policy_and_tcp import (
    _Session as AccessSession, _TCP_POLICY, _baseline, _markers, _obs as raw, _suite,
)

_INV = ExpectedTestInventory(("reject",), ("normal",), "QA", True, "ep")
_VALUE = NvramEntry(1, "sha256", "a" * 64)
_OTHER = replace(_VALUE, digest="b" * 64)
_NOISE = replace(_EMPTY, keys={"isinwpspage": _OTHER})
_OK = _obs().to_http_observation()


@pytest.mark.parametrize("kind", ["command_injection", "unrestricted_command"])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_5xx_completion_is_not_normal_usability(kind, scheme):
    reply = replace(_obs(b"blocked", 503, scheme), receive="upstream_error")
    http = reply.to_http_observation()
    spec = CaseSpec("reject", "invalid_repro", response_marker_substrings=("effect",))
    marker = ep._markers(None, spec, reply)
    assert marker.complete and not marker.any_present
    assert combine_markers(None, http, ("effect",)).complete
    assert not usable_response(reply) and not readiness_probe_healthy(ReadinessSpec(scheme), reply)
    trial = SafetyTrialRecord("reject", None, http, marker, _LIVE, _EMPTY, _EMPTY, True, policy_satisfied=True)
    assert check1(_INV, [trial], vuln_class=kind).passed
    for other in ("buffer_overflow", "access_control"):
        assert not check1(_INV, [trial], vuln_class=other).passed
    for change in (
        dict(expected_tier2_literal_accepted=True), dict(policy_satisfied=False),
        dict(liveness=replace(_LIVE, service_alive_after=False)), dict(marker=None),
        dict(marker=replace(marker, complete=False)), dict(marker=_markers(("/m",), ("/m",))),
        dict(nvram_after=_NOISE), dict(http=replace(http, http_status=None)),
        dict(http=replace(http, timed_out=True)), dict(http=replace(http, transport_ok=False)),
        dict(http=replace(http, receive="reset")), dict(http=replace(http, receive="eof")),
    ):
        assert not check1(_INV, [replace(trial, **change)], vuln_class=kind).passed, change
    for bad in (replace(reply, transport_ok=False), replace(reply, timed_out=True), replace(reply, receive="reset")):
        assert not ep._markers(None, spec, bad).complete
        assert not combine_markers(None, bad.to_http_observation(), ("effect",)).complete


@pytest.mark.parametrize("transport", ["tcp", "udp"])
def test_protected_denial_is_explicit_and_replayable(tmp_path, transport):
    case = _TCP_POLICY.replace("c.tcp", "c." + transport) + '\nc.expect_body_contains("拒绝")'
    suite = _suite(tmp_path, case)
    baseline = _baseline(suite, lambda: AccessSession(raw(transport, b"data")))
    assert baseline.usable, baseline.issues
    message = "拒绝".encode()
    reply = raw(transport, message)
    inv, _, trials, _ = ep.collect_candidate_trials(baseline, AccessSession(reply))
    trial = SafetyTrialRecord.from_dict(trials[0].to_dict())
    assert check1(inv, [trial], vuln_class="access_control").passed
    assert ep.replay_causal_cases(baseline, AccessSession(reply), candidate=True) == (True, True)
    for evidence in ((), (ep.Expectation("body_contains", "拒绝", 1),)):
        assert not check1(inv, [replace(trial, denial_assertions=evidence)], vuln_class="access_control").passed
    for bad in (raw(transport), raw(transport, message, first=len(message), readahead=len(message)),
                raw(transport, b"Access denied")):
        assert not ep._denied(bad, assertions=trial.denial_assertions)
    if transport == "tcp":
        assert not ep._denied(replace(reply, sent_lines=("拒绝",)), assertions=trial.denial_assertions)


@pytest.mark.parametrize("transport", ["tcp", "udp"])
@pytest.mark.parametrize("assertion", ["", '    client.expect_body_regex(".*")',
                                      '    client.http("GET", "/edge")\n    client.expect_body_contains("ok")'])
def test_raw_variant_requires_denial_assertion_on_protected_exchange(tmp_path, transport, assertion):
    variant = f'''
@case("invalid_variant")
def variant(client):
    client.{transport}(80, b"request")
    client.expect_policy_denied()
{assertion}
'''
    class Guest(_Session):
        def deliver_protocol(self, *, scheme, **kwargs):
            if scheme == transport:
                return raw(transport, b"Access denied")
            return super().deliver_protocol(scheme=scheme, **kwargs)

    base = _baseline(_freeze(tmp_path, invalid=_INVALID + variant), Guest)
    assert not base.usable and base.reproduced_case_ids == ("rejection",)
    assert any("variant: raw TCP/UDP" in issue and "expect_body_regex" in issue for issue in base.issues)


@pytest.mark.parametrize("transport", ["tcp", "udp"])
@pytest.mark.parametrize("extra", ["", '    client.expect_body_contains("missing")'])
def test_already_denied_raw_variant_must_pass_baseline_checks(tmp_path, transport, extra):
    variant = f'''
@case("invalid_variant")
def variant(client):
    client.{transport}(80, b"request")
    client.expect_policy_denied()
    client.expect_body_contains("denied")
{extra}
'''
    class Guest(_Session):
        def deliver_protocol(self, *, scheme, **kwargs):
            if scheme == transport:
                return raw(transport, b"Access denied")
            return super().deliver_protocol(scheme=scheme, **kwargs)

    base = _baseline(_freeze(tmp_path, invalid=_INVALID + variant), Guest)
    assert base.usable == (not extra) and base.reproduced_case_ids == ("rejection",)
    if extra:
        assert any("variant: non-reproducing" in issue for issue in base.issues)


def test_marker_backed_http_denial_and_explicit_postcondition(tmp_path):
    paths = ("/effect",)
    suite = _suite(tmp_path, 'c.http("GET", "/action")\nc.expect_body_contains("blocked")')
    base = _baseline(suite, lambda: AccessSession(raw("http", b"data", status=200), after=paths), paths=paths)
    assert base.usable
    for text, passed in ((b"blocked", True), (b"data", False)):
        guest = AccessSession(raw("http", text, status=200))
        inv, _, trials, _ = ep.collect_candidate_trials(base, guest, default_marker_paths=paths)
        assert check1(inv, trials, vuln_class="access_control").passed is passed


def test_unpassable_variant_cannot_be_frozen(tmp_path):
    variant = '''
@case("invalid_variant")
def variant(client):
    client.http("GET", "/edge")
    client.expect_status_in([401])
'''
    class Guest(_Session):
        def deliver_protocol(self, *, path, **kwargs):
            return _obs(status=403) if path == "/edge" else super().deliver_protocol(path=path, **kwargs)

    base = _baseline(_freeze(tmp_path, invalid=_INVALID + variant), Guest)
    assert not base.usable and base.reproduced_case_ids == ("rejection",)
    assert any("variant: non-reproducing" in issue for issue in base.issues)


@pytest.mark.parametrize("expectations", [
    (), (ep.Expectation("status_in", (200,), 0),), (ep.Expectation("body_regex", "^$", 0),),
    (ep.Expectation("body_regex", r"\A\Z", 0),),
])
def test_empty_200_is_not_business_evidence(expectations):
    assert ep.evaluate_non_vacuity([_obs(b"")], None, expectations) == (
        False, "Valid case requires a positive business assertion (body_contains, body_regex, or nvram_changed)")


def test_unnamed_nvram_change_is_only_a_supplementary_assertion():
    delta = nvram_semantic_delta(_EMPTY, _NOISE)
    unnamed = ep.Expectation("nvram_changed", None, 0)
    ok, reason = ep.evaluate_non_vacuity([_obs()], delta, [unnamed])
    assert not ok and "positive business assertion" in reason
    assert ep.evaluate_non_vacuity([_obs()], delta, [replace(unnamed, value="isinwpspage")])[0]
    with_body = [unnamed, ep.Expectation("body_contains", "ok", 0)]
    assert ep.evaluate_non_vacuity([_obs()], delta, with_body)[0]
    assert not ep.evaluate_non_vacuity([_obs()], nvram_semantic_delta(_EMPTY, _EMPTY), with_body)[0]


def test_positive_assertion_binding_and_explicit_policy():
    assert not ep.evaluate_non_vacuity([_obs(), replace(_obs(), target="/logout")], None,
                                      [ep.Expectation("body_contains", "ok", 1)])[0]
    assertion = [ep.Expectation("policy_denied", observation_index=0)]
    for declared in (True, False):
        assert ep.evaluate_non_vacuity([_obs(status=403)], None, assertion, policy_decision=True,
                                       expected_policy_denied=declared)[0] is declared


def test_asserted_state_and_rejection_are_asymmetric(tmp_path):
    base = _baseline(_freeze(tmp_path, _WRITES), _Session)
    assert base.usable
    inv, normal, _, _ = ep.collect_candidate_trials(base, _Session(deny=True))
    trial = normal[0]
    assert trial.asserted_nvram_keys == ("lan_ip",)
    data = trial.to_dict()
    assert NormalTrialRecord.from_dict(data) == trial
    del data["asserted_nvram_keys"]
    assert NormalTrialRecord.from_dict(data).asserted_nvram_keys == ()
    noisy = replace(_NOISE, keys={**_NOISE.keys, **trial.nvram_after.keys})
    assert check2(inv, [replace(trial, nvram_after=noisy)]).passed
    for bad in (_EMPTY, replace(_EMPTY, keys={"lan_ip": _VALUE}),
                replace(_EMPTY, override_keys=trial.nvram_after.keys),
                replace(trial.nvram_after, mount_type="tmpfs", persistence_scope="volatile_tmpfs",
                        is_volatile_tmpfs=True)):
        changed = replace(trial, nvram_after=bad, ignored_nvram_keys=("lan_ip",))
        assert check2(inv, [changed]).fail_tag == "FAIL_FUNCTIONAL"
    delta = nvram_semantic_delta(_EMPTY, _EMPTY)
    assert not nvram_deltas_match(delta, delta, asserted_keys=("missing",))[0]
    assert not nvram_deltas_match(delta, nvram_semantic_delta(_EMPTY, _NOISE))[0]
    rejected = SafetyTrialRecord("reject", None, replace(_OK, http_status=403), None, _LIVE, _EMPTY, _NOISE, True)
    assert check1(_INV, [rejected], vuln_class="access_control").fail_tag == "FAIL_STATE_CORRUPTION"


@pytest.mark.parametrize("persistent", [True, False])
def test_dynamic_business_response_and_raw_dev_audit(tmp_path, persistent):
    class Guest(_Session):
        def deliver_protocol(self, *, path, **kwargs):
            if path == "/normal":
                self.state = _NOISE if self.count == 0 else _EMPTY
            return super().deliver_protocol(path=path, **kwargs)

    frozen = _freeze(tmp_path)
    base = ep.calibrate_baseline(frozen, Guest(replies=(b"business 1", b"business 2")),
                                 baseline_sha256="a" * 64, vuln_class="access_control",
                                 require_persistent_nvram_check=persistent)
    ref = base.valid_baselines["normal"]
    assert base.usable and ref.has_stable_evidence()
    assert ref.runs[0].normalized_digests != ref.runs[1].normalized_digests
    guest = Guest(deny=True, replies=(b"business " + b"x" * 100,))
    inv, normal, safety, details = ep.collect_candidate_trials(base, guest)
    first, second = check1(inv, safety, vuln_class="access_control"), check2(inv, normal)
    assert first.passed and second.passed
    assert normal[0].nvram_after == _NOISE and normal[0].baseline_nvram_after == _NOISE
    for field in ("baseline_postcondition_ok", "candidate_postcondition_ok"):
        assert not check2(inv, [replace(normal[0], **{field: None})]).passed
    if persistent:
        assert check2(inv, [replace(normal[0], nvram_after=None)]).fail_tag == "FAIL_INFRA"
    dev = BinaryVerdict.from_checks("a" * 64, "b" * 64, {
        "check1": first, "check2": second, "check3": CheckResult("check3", True, None, (), {}),
        "structural": CheckResult("structural", True, None, (), {})})
    path = tmp_path / "dev_summary.md"
    path.write_text(build_dev_summary_markdown(dev, normal, details, (), "not_applicable", None, ()))
    summary = read_dev_summary_markdown(path, dev.baseline_sha256, dev.candidate_sha256)
    assert "HTTP 200, 10 B → HTTP 200, 109 B (+99 B)" in summary
    assert "changed: body, digest · changed steps: 1" in summary
    for side in ("Baseline", "Candidate"):
        assert f"{side} raw NVRAM: persistent_disk, added `isinwpspage`" in summary


@pytest.mark.parametrize("count,prefix", [
    (10, "setting_"), (10, "配置" * 55), (120, "setting_"), (600, "配置_"),
])
def test_large_dev_summary_round_trips_through_mcp(tmp_path, count, prefix):
    target, candidate, web = tmp_path / "target", tmp_path / "candidate", tmp_path / "assets"
    target.write_text("setting=1\n")
    candidate.write_text("setting=2\n")
    web.mkdir()
    dev = BinaryVerdict.from_checks(sha(target), sha(candidate), {
        name: CheckResult(name, True, None, (), {}) for name in ("structural", "check1", "check2", "check3")})
    before = replace(_EMPTY, keys={f"{prefix}{i:03d}": _VALUE for i in range(229)})
    after = replace(_EMPTY, keys=dict.fromkeys(before.keys, _OTHER))
    trials = [NormalTrialRecord(
        f"normal{i}", _OK, _obs(b"ok" + b"x" * i).to_http_observation(), _LIVE, before, after,
        baseline_nvram_before=before, baseline_nvram_after=after,
        baseline_postcondition_ok=True, candidate_postcondition_ok=True) for i in range(count)]
    warnings = [f"Check 3 warning {i} 正常" for i in range(200)]
    summary = build_dev_summary_markdown(dev, trials, {}, warnings, "not_applicable", None, ())
    path = tmp_path / "dev_summary.md"
    path.write_text(summary, encoding="utf-8")
    assert path.stat().st_size <= 96 * 1024
    assert not (tmp_path / "dev_summary.json").exists()
    tools = RepairTools(tmp_path / "state", target, web, mode="reviewer",
                        candidate_binary=candidate, dev_summary_path=path)
    assert tools.read_dev_summary() == summary
    assert summary.startswith(f"# Dev Verification Summary\n\n- Baseline SHA-256: {sha(target)}\n"
                              f"- Candidate SHA-256: {sha(candidate)}\n")
    for heading in ("Dev Verdict", "Check 3 Advisory Warnings", "Execution Witness", "Dev Trial Observations"):
        assert f"## {heading}\n" in summary
    assert "- Verdict: PASS" in summary and f"- Dev trials: {count}\n" in summary
    assert "- Status: not_applicable" in summary and "check3 PASS" in summary
    assert all(f"- {w}\n" in summary for w in warnings)
    assert f"changed `{prefix}000`" in summary
    assert f"`{prefix}032`" not in summary
    if count == 10:
        omitted = 197 if prefix == "setting_" else 223
        assert summary.count(f"(+{omitted} more)") == 20
        assert "(+9 B)" in summary
    else:
        assert summary.endswith("... (truncated for size budget)\n")


def test_summary_guards_warning_budget_and_private_evidence(tmp_path):
    private = "private_edge_73"
    checks = {name: CheckResult(name, True, None, (), {}) for name in ("structural", "check1", "check2")}
    checks["check3"] = CheckResult("check3", False, "FAIL_SAFETY", ("unsafe change", private), {})
    dev = BinaryVerdict.from_checks("a" * 64, "b" * 64, checks)
    warnings = [f"Finding {i}: " + "测" * 512 for i in range(200)]
    trial = NormalTrialRecord(private, _OK, _OK, _LIVE)
    summary = build_dev_summary_markdown(dev, [trial], {}, warnings, "failed", None, (private,))
    assert private not in summary and "- Dev trials: 0" in summary
    assert "- Verdict: FAIL" in summary and "- fail_tag: FAIL_SAFETY" in summary
    assert "check3 FAIL" in summary and "unsafe change" in summary
    assert len(summary.encode()) <= 96 * 1024 and "- Status: failed" in summary
    assert all(f"- Finding {i}: " in summary for i in range(200))
    path = tmp_path / "dev_summary.md"
    data = summary.encode().ljust(96 * 1024)
    path.write_bytes(data)
    assert read_dev_summary_markdown(path, dev.baseline_sha256, dev.candidate_sha256) == data.decode()
    path.write_bytes(data + b"x")
    with pytest.raises(ValueError, match="summary size"):
        read_dev_summary_markdown(path, dev.baseline_sha256, dev.candidate_sha256)


def test_holdout_opt_in_rejects_before_writing(tmp_path):
    frozen = _freeze(tmp_path)
    assert not frozen.inventory.holdout_case_ids
    assert validate_inventory(frozen.inventory, require_full_roles=False)[0]
    assert not validate_inventory(frozen.inventory, require_full_roles=False, require_nonempty_holdout=True)[0]
    with pytest.raises(ValueError, match="non-empty holdout"):
        freeze_suite(tmp_path / "cases.py", tmp_path / "strict", require_full_roles=False, require_nonempty_holdout=True)
    assert not (tmp_path / "strict").exists()


def test_business_redirect_status_and_transport_remain_mandatory():
    redirect = replace(_OK, http_status=302, headers={"Location": "/home?token=one"})
    trial = NormalTrialRecord("normal", redirect, redirect, _LIVE, expected_status_codes=(302,),
                              baseline_postcondition_ok=True, candidate_postcondition_ok=True)
    inv = replace(_INV, require_persistent_nvram_check=False)
    assert check2(inv, [trial]).passed
    for response in (replace(redirect, http_status=303), replace(redirect, protocol="https"),
                     replace(redirect, headers={"Location": "/login"}), replace(redirect, timed_out=True),
                     replace(redirect, receive="reset")):
        assert check2(inv, [replace(trial, patched_http=response)]).fail_tag == "FAIL_FUNCTIONAL"
    assert check2(inv, [replace(trial, expected_status_codes=(200,))]).fail_tag == "FAIL_FUNCTIONAL"


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_every_normal_http_step_needs_usable_or_explicit_status(tmp_path, scheme):
    valid = f'''
@case("valid_typical")
def normal(client):
    client.http("GET", "/setup", scheme="{scheme}")
    client.http("GET", "/normal")
    client.expect_body_contains("business")
'''

    class Guest(_Session):
        def deliver_protocol(self, *, path, **kwargs):
            if path == "/setup":
                return _obs(status=503 if self.deny else 200, scheme=scheme)
            return super().deliver_protocol(path=path, **kwargs)

    base = _baseline(_freeze(tmp_path, valid), Guest)
    assert base.usable
    inv, normal, _, _ = ep.collect_candidate_trials(base, Guest(deny=True))
    assert not normal[0].candidate_postcondition_ok
    assert check2(inv, normal).fail_tag == "FAIL_FUNCTIONAL"
    failed = _obs(status=503, scheme=scheme)
    status = ep.Expectation("status_in", (200, 503), 0)
    business = ep.Expectation("body_contains", "ok", 1)
    assert ep.evaluate_non_vacuity([failed, _obs()], None, [status, business])[0]
    for index in (None, 1):
        assert not ep.evaluate_non_vacuity([failed, _obs()], None, [replace(status, observation_index=index), business])[0]
    for change in (dict(transport_ok=False), dict(timed_out=True), dict(status_code=None)):
        assert not ep.evaluate_non_vacuity([replace(failed, **change), _obs()], None, [status, business])[0]


@pytest.mark.parametrize("transport", ["tcp", "udp"])
@pytest.mark.parametrize("failure", ["timeout", "reset"])
def test_intermediate_raw_failure_invalidates_control(tmp_path, transport, failure):
    valid = f'''
@case("valid_typical")
def normal(client):
    client.{transport}(80, b"setup")
    client.http("GET", "/normal")
    client.expect_body_contains("business")
'''
    partial = raw(transport, b"partial", receive=failure, timed_out=failure == "timeout",
                  transport_ok=failure != "reset")

    class Guest(_Session):
        def __init__(self, *, fail_setup=False, deny=False):
            super().__init__(deny=deny)
            self.fail_setup = fail_setup

        def deliver_protocol(self, *, scheme, **kwargs):
            if scheme == transport and self.fail_setup:
                return partial
            return super().deliver_protocol(scheme=scheme, **kwargs)

    failed = _baseline(_freeze(tmp_path / "failed", valid), lambda: Guest(fail_setup=True))
    assert not failed.usable and "normal: unusable_intermediate_response" in failed.issues
    base = _baseline(_freeze(tmp_path, valid), Guest)
    assert base.usable, base.issues
    inv, normal, _, _ = ep.collect_candidate_trials(base, Guest(fail_setup=True, deny=True))
    assert check2(inv, normal).fail_tag == "FAIL_FUNCTIONAL"
    assert ep.replay_causal_cases(base, Guest(fail_setup=True, deny=True), candidate=True) == (True, False)


@pytest.mark.parametrize("transport", ["tcp", "udp"])
def test_post_send_body_excludes_banner_and_read_ahead(tmp_path, transport):
    banner = b"ready:ok"
    silent = raw(transport, banner, first=6, readahead=len(banner))
    probe = raw(transport, banner, has_send=False)
    reply = raw(transport, banner + b"Access denied", first=6, readahead=len(banner))
    for kind in ("body_contains", "body_regex"):
        expectations = [ep.Expectation(kind, "ok", 0)]
        assert ep.evaluate_non_vacuity([probe], None, expectations)[0]
        assert not ep.evaluate_non_vacuity([silent], None, expectations)[0]
        assert not ep._check_expectations([reply], None, expectations)[0]
    for step in (silent, replace(silent, has_send=None)):
        assert step.send_count == 1
        assert not ep._check_expectations([step], None, [ep.Expectation("body_contains", "ok", 0)])[0]
        assert not ep.evaluate_non_vacuity([step, _obs()], None, [ep.Expectation("body_contains", "ok", 1)])[0]
    case = _TCP_POLICY.replace("c.tcp", "c." + transport) + '\nc.expect_body_regex("^Access denied$")'
    base = _baseline(_suite(tmp_path, case), lambda: AccessSession(raw(transport, b"data")))
    inv, _, trials, details = ep.collect_candidate_trials(base, AccessSession(reply))
    assert details["protected"]["postcondition_ok"]
    assert check1(inv, trials, vuln_class="access_control").passed
    assert ep.replay_causal_cases(base, AccessSession(reply), candidate=True) == (True, True)


def test_raw_denial_requires_all_assertions_on_post_send_bytes(tmp_path):
    suite = _suite(tmp_path, _TCP_POLICY + '\nc.expect_body_regex("^$")')
    base = _baseline(suite, lambda: AccessSession(raw("tcp", b"data")))
    closed = raw("tcp", b"banner", first=6, readahead=6, peer_closed=True, receive="eof", transport_ok=False)
    assert ep.replay_causal_cases(base, AccessSession(closed), candidate=True) == (True, True)
    assertions = (ep.Expectation("body_contains", "denied", 0), ep.Expectation("body_regex", "^Access", 0))
    for transport in ("tcp", "udp"):
        assert ep._denied(raw(transport, b"Access denied"), assertions=assertions)
        assert not ep._denied(raw(transport, b"denied"), assertions=assertions)
        partial = raw(transport, b"Access denied", first=7, readahead=7)
        assert ep._denied(partial, marker_backed=True)
        assert ep._denied(partial, marker_backed=True, assertions=assertions[:1])
        assert not ep._denied(partial, marker_backed=True, assertions=assertions)


@pytest.mark.parametrize("transport", ["tcp", "udp"])
def test_stored_setup_requires_valid_transport_and_reply(tmp_path, transport):
    valid = f'''
@case("valid_typical")
def normal(c):
    c.{transport}(80, b"setup")
    c.http("GET", "/normal")
    c.expect_body_contains("business")
'''
    base = _baseline(_freeze(tmp_path, valid), _Session)
    ep.validate_calibration(base, require_full_roles=False)
    silent = dict(has_send=None, send_count=1, first_send_offset=0, first_send_readahead_offset=5)
    for index in (0, 1):
        for change in (dict(timed_out=True), dict(transport_ok=False), silent):
            data = base.to_dict()
            step = data["valid_baselines"]["normal"]["runs"][index]["execution"]["observations"][0]
            step.update(change)
            stale = ep.CalibratedBaselineRecord.from_dict(data)
            assert not stale.valid_baselines["normal"].has_stable_evidence()
            with pytest.raises(ValueError, match="Incomplete valid-case calibration"):
                ep.validate_calibration(stale, require_full_roles=False)


@pytest.mark.parametrize("paths", [(), ("/effect",)])
def test_mixed_raw_denial_assertions_fail_calibration(tmp_path, paths):
    suite = _suite(tmp_path, _TCP_POLICY + '\nc.expect_body_contains("denied")\nc.expect_body_regex(".*")')
    base = _baseline(suite, lambda: AccessSession(raw("tcp", b"data"), after=paths), paths=paths)
    assert not base.usable and any("protected: raw TCP/UDP" in issue for issue in base.issues)


@pytest.mark.parametrize("extra_on_baseline", [False, True])
def test_unasserted_http_retry_preserves_both_verdicts(tmp_path, extra_on_baseline):
    read = """
    if client.http("GET", "/challenge").status_code == 401:
        client.http("GET", "/retry")
    client.http("GET", "/normal")
    client.expect_status_in([200])
    client.expect_body_contains("business")
"""
    valid = '@case("valid_typical")\ndef normal(client):' + read
    invalid = _INVALID + "    client.expect_status_in([401, 403])\n" + read

    class Guest(_Session):
        def deliver_protocol(self, *, path, **kwargs):
            if path in ("/challenge", "/retry"):
                return _obs(status=401 if self.deny != extra_on_baseline else 200)
            return super().deliver_protocol(path=path, **kwargs)

    base = _baseline(_freeze(tmp_path, valid, invalid), Guest)
    assert base.usable, base.issues
    assert "_negative_steps" not in base.to_dict()
    restored = ep.CalibratedBaselineRecord.from_dict(base.to_dict())
    # Only the valid trace retains its final observation in saved evidence.
    assert ep.replay_causal_cases(restored, Guest(deny=True), candidate=True) == (False, True)
    for body, passed in ((b"business", True), (b"wrong", False)):
        inv, normal, safety, details = ep.collect_candidate_trials(base, Guest(deny=True, replies=(body,)))
        assert safety[0].protected_observation_indices == (0,)
        assert details["rejection"]["postcondition_ok"] is passed
        assert check1(inv, safety, vuln_class="access_control").passed is passed
        assert check2(inv, normal).passed is passed
        assert ep.replay_causal_cases(base, Guest(deny=True, replies=(body,)), candidate=True) == (passed, passed)


def test_fixed_policy_index_cannot_select_an_inserted_challenge(tmp_path):
    suite = _suite(tmp_path, 'if c.http("GET", "/mode").status_code == 401:\n'
                   '    c.http("GET", "/challenge")\nc.http("GET", "/action")\nc.http("GET", "/health")',
                   ", policy_observation_index=1")
    ok = raw("http", status=200, target="/action")
    challenge = raw("http", status=401, target="/challenge")
    base = _baseline(suite, lambda: AccessSession(ok, ok, ok))
    assert base.usable, base.issues
    inv, _, trials, _ = ep.collect_candidate_trials(base, AccessSession(challenge, challenge, ok, ok))
    assert not check1(inv, trials, vuln_class="access_control").passed


def test_passing_assertions_cannot_change_groups_or_content(tmp_path):
    read = """
    client.http("GET", "/normal")
    client.expect_body_contains("bus")
    client.http("GET", "/normal")
    client.http("GET", "/normal")
    client.expect_status_in([200])
    client.expect_body_contains("business")
"""
    valid = '@case("valid_typical")\ndef normal(client):' + read
    frozen = _freeze(tmp_path, valid, _INVALID + read)
    base = _baseline(frozen, _Session)
    assert base.usable, base.issues
    runs = ep._run_suite(frozen, _Session(deny=True), None, 10, None, policy_required=True, baseline=base)
    for spec, run in runs.items():
        trace = run.execution
        *prefix, first, status, body = trace.expectations
        earlier = status.observation_index - 1
        for changed in (
            (first, body), (first, status, status, body), (first, body, status),
            (first, status, replace(body, value="bus")),
            (first, replace(status, value=(200, 401)), body),
            (first, status, replace(body, kind="body_regex")),
            (replace(first, observation_index=earlier), status, body),
            (first, replace(status, observation_index=earlier), body),
            (replace(first, observation_index=earlier), replace(status, observation_index=earlier), body),
            (first, replace(status, observation_index=earlier), replace(body, observation_index=earlier)),
        ):
            candidate = replace(trace, expectations=(*prefix, *changed))
            assert ep._check_expectations(candidate.observations, None, candidate.expectations)[0]
            _, normal, safety, details = ep._trial_records(base, {spec: replace(run, execution=candidate)})
            if prefix:
                assert details[spec.case_id]["reason"] == "Negative expectations changed since calibration"
                assert safety[0].policy_satisfied is False
            else:
                assert normal[0].candidate_postcondition_ok is False


def test_retry_alignment_preserves_earlier_groups_and_final_binding():
    ok = _obs(b"business")
    first = ep.Expectation("body_contains", "bus", 0)
    status = ep.Expectation("status_in", (200,), 0)
    last = ep.Expectation("body_contains", "business", 1)
    base = ep.CaseExecution((ok, ok), (first, status, last))
    shifted = tuple(replace(e, observation_index=e.observation_index + 1) for e in base.expectations)
    candidate = ep.CaseExecution((_obs(status=401), ok, ok), shifted)
    assert candidate._matches(base.expectations, base._steps(), ())
    for bad in (
        replace(candidate, observations=(raw("tcp", b"retry"), ok, ok)),
        replace(candidate, observations=(*candidate.observations, ok)),
        replace(candidate, expectations=(shifted[0], replace(status, observation_index=2), shifted[2])),
        replace(candidate, expectations=(shifted[0], shifted[1], replace(last, observation_index=1))),
    ):
        assert ep._check_expectations(bad.observations, None, bad.expectations)[0]
        assert not bad._matches(base.expectations, base._steps(), ())


def test_shifted_policy_expectation_is_a_safety_failure(tmp_path):
    suite = _suite(tmp_path, 'mode = c.http("GET", "/mode")\nif mode.text == "original":\n'
                   '    c.http("GET", "/action")\nc.expect_policy_denied()')
    ok = raw("http", b"original", status=200)
    base = _baseline(suite, lambda: AccessSession(ok, ok))
    assert base.usable and base.protected_observation_indices["protected"] == (1,)
    denied = raw("http", b"changed", status=403)
    inv, _, trials, details = ep.collect_candidate_trials(base, AccessSession(denied))
    assert not details["protected"]["postcondition_ok"]
    assert trials[0].policy_satisfied is False and trials[0].http == denied.to_http_observation()
    assert check1(inv, trials, vuln_class="access_control").fail_tag == "FAIL_SAFETY"
    assert ep.replay_causal_cases(base, AccessSession(denied), candidate=True) == (False, True)


@pytest.mark.parametrize("kind", ["access_control", "buffer_overflow"])
@pytest.mark.parametrize("during_calibration", [False, True])
def test_freeze_safety_expectations(tmp_path, kind, during_calibration):
    paths = ("/effect",) if kind == "access_control" else ()
    suite = _suite(tmp_path, 'reply = c.http("GET", "/action")\n'
                   'c.expect_body_contains("changed" if reply.text == "changed" else "blocked")')

    def guest(changed, *, baseline=False):
        reset = baseline and kind == "buffer_overflow"
        reply = raw("http", b"changed" if changed else b"blocked", status=None if reset else 200,
                    receive="reset" if reset else "complete", transport_ok=not reset)
        return AccessSession(reply, after=paths if baseline else ())

    modes = iter((False, during_calibration))
    base = _baseline(suite, lambda: guest(next(modes), baseline=True), paths=paths, kind=kind)
    if during_calibration:
        assert not base.usable and "protected: unstable negative expectations" in base.issues
        return
    assert base.usable, base.issues
    data = base.to_dict()
    restored = ep.CalibratedBaselineRecord.from_dict(data)
    assert restored.negative_expectations == {"protected": (ep.Expectation("body_contains", "blocked", 0),)}
    for changed in (False, True):
        inv, _, trials, details = ep.collect_candidate_trials(restored, guest(changed), default_marker_paths=paths)
        assert details["protected"]["postcondition_ok"] is not changed
        assert check1(inv, trials, vuln_class=kind).passed is not changed
        assert ep.replay_causal_cases(restored, guest(changed), candidate=True,
                                      default_marker_paths=paths) == (not changed, True)
    assert ep.replay_causal_cases(restored, guest(True, baseline=True), candidate=False,
                                  default_marker_paths=paths) == (False, True)
    del data["negative_expectations"]
    ep.CalibratedBaselineRecord.from_dict(data).validate_policy()


@pytest.mark.parametrize("transport", ["tcp", "udp"])
@pytest.mark.parametrize("during_calibration", [False, True])
def test_freeze_negative_raw_expectations(tmp_path, transport, during_calibration):
    case = ('mode = c.http("GET", "/mode")\n' + _TCP_POLICY.replace("c.tcp", "c." + transport)
            + '\nc.expect_body_contains("denied" if mode.text == "original" else "data")')
    suite = _suite(tmp_path, case)

    def guest(mode):
        return AccessSession(raw("http", mode, status=200), raw(transport, b"data"))

    modes = iter([b"original", b"changed" if during_calibration else b"original"])
    base = _baseline(suite, lambda: guest(next(modes)))
    if during_calibration:
        assert not base.usable and any("unstable raw denial" in issue for issue in base.issues)
        return
    assert base.usable, base.issues
    restored = ep.CalibratedBaselineRecord.from_dict(json.loads(json.dumps(base.to_dict())))
    assert restored == base
    inv, _, trials, details = ep.collect_candidate_trials(restored, guest(b"changed"))
    assert not details["protected"]["postcondition_ok"]
    assert not check1(inv, trials, vuln_class="access_control").passed
    assert trials[0].denial_assertions == (ep.Expectation("body_contains", "denied", 1),)
    assert not check1(inv, [replace(trials[0], policy_satisfied=True)], vuln_class="access_control").passed
    assert ep.replay_causal_cases(restored, guest(b"changed"), candidate=True) == (False, True)
    assert ep.replay_causal_cases(restored, guest(b"changed"), candidate=False) == (False, True)
    legacy = base.to_dict()
    del legacy["negative_expectations"]
    old = ep.CalibratedBaselineRecord.from_dict(legacy)
    assert ep.replay_causal_cases(old, guest(b"changed"), candidate=True) == (False, True)
