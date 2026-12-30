"""Regression contracts for runtime evidence, state comparisons and frozen suites."""
import json
from dataclasses import replace

import pytest

from repair_tool.firmware.ep_suite import (
    DevExtensionProvenance, FrozenSuiteRecord, SuiteInventory, freeze_suite,
    split_dev_holdout, validate_inventory, verify_append_only_dev_extension,
)
from repair_tool.firmware.runtime_observations import (
    HttpObservation, MarkerObservation, NvramEntry, NvramSnapshot, NvramVolatilityPolicy,
    ProtocolObservation, ReadinessSpec, ServiceLivenessObservation, diff_nvram,
    effective_nvram_delta, effective_nvram_diff, is_eligible_volatile_nvram_key,
    nvram_semantic_delta, parse_nvram_dump, parse_serial_crash_signals, readiness_probe_healthy,
)
from repair_tool.firmware.v3_verifier import (
    ExpectedTestInventory, NormalTrialRecord, SafetyTrialRecord,
    evaluate_check1_safety_and_state, evaluate_check2_functional_equivalence,
)

_HTTP = HttpObservation("GET", "/", 80, 200, 2, "ok", {}, "complete", True, False, 1, "http")
_LIVE = ServiceLivenessObservation(True, True, True, (), True)
_EMPTY = NvramSnapshot(True, True, "ext4", "persistent_disk", False, {}, {})
_A = NvramEntry(1, "sha256", "a" * 64)
_B = NvramEntry(1, "sha256", "b" * 64)
_BEFORE = replace(_EMPTY, keys={"uptime": _A})
_AFTER = replace(_EMPTY, keys={"uptime": _B})
_POLICY = NvramVolatilityPolicy(("uptime",))
_INVENTORY = ExpectedTestInventory(("s",), ("n",), "independent", True)
_SAFETY = SafetyTrialRecord("s", None, _HTTP, None, _LIVE, _BEFORE, _BEFORE, True)
_NORMAL = NormalTrialRecord("n", _HTTP, _HTTP, _LIVE, baseline_postcondition_ok=True, candidate_postcondition_ok=True)


@pytest.mark.parametrize("protocol", ["http", "https"])
def test_http_status_required(protocol):
    spec = ReadinessSpec(protocol)
    obs = ProtocolObservation.from_http_observation(replace(_HTTP, protocol=protocol))
    for code, expected in [(None, False), (499, True), (500, False)]:
        assert readiness_probe_healthy(spec, replace(obs, status_code=code)) is expected


def test_all_fatal_signals_on_one_line():
    signals = parse_serial_crash_signals("old\nKernel panic SIGSEGV Segmentation fault\n", start_offset=4)
    assert [(s["signal_name"], s["offset"]) for s in signals] == [("SIGSEGV", 4), ("Kernel panic", 4)]


def test_policy_and_inventory_round_trip():
    allowed = ("link_uptime", "link_up_time", "upLinkTimes", "uptime", "sys_uptime", "wan_uptime", "link_time", "uptime_sec",
               "ticks", "SYS_TIMER", "timestamp", "counter")
    assert all(map(is_eligible_volatile_nvram_key, allowed))
    for key in ("timerss", "link_timesms", "wan_ipaddr", "isWizardstart", "Password", "lan_ipaddr", "DNSServer",
                "session_timer", "admin_counter", "auth_timestamp", "arbitrary", "uptime\n"):
        assert not is_eligible_volatile_nvram_key(key)
    for keys in ("uptime", [1], [""], [" "], ["uptime", "uptime"], ["user_timer"]):
        with pytest.raises((ValueError, TypeError)):
            NvramVolatilityPolicy.from_dict({"changed_keys": keys})
    policy = NvramVolatilityPolicy(allowed)
    assert policy.changed_keys == tuple(sorted(allowed))
    inventory = replace(_INVENTORY, evidence_mode="ep", nvram_volatility_policy=policy)
    data = json.loads(json.dumps(inventory.to_dict()))
    assert ExpectedTestInventory.from_dict(data) == inventory
    del data["evidence_mode"], data["nvram_volatility_policy"]
    assert ExpectedTestInventory.from_dict(data) == _INVENTORY
    for field, value in [("evidence_mode", "unknown"), ("nvram_volatility_policy", None)]:
        with pytest.raises((TypeError, ValueError)):
            ExpectedTestInventory.from_dict({**data, field: value})


def test_volatility_only_discounts_ordinary_changes():
    before = replace(_BEFORE, keys={"uptime": _A, "timer": _A, "setting": _A, "stable": _A},
                     override_keys={"uptime": _A, "timer": _A})
    after = replace(_AFTER, keys={"uptime": _B, "ticks": _B, "setting": _B, "stable": _A},
                    override_keys={"uptime": _B, "ticks": _B})
    policy = NvramVolatilityPolicy(("uptime", "timer", "ticks"))
    for compare, apply in [(diff_nvram, effective_nvram_diff), (nvram_semantic_delta, effective_nvram_delta)]:
        raw = compare(before, after)
        effective = apply(raw, policy)
        assert apply(raw, None) == raw
        assert "uptime" in raw.changed and tuple(effective.changed) == ("setting",)
        for group in ("added", "removed", "override_added", "override_removed", "override_changed"):
            assert getattr(effective, group) == getattr(raw, group)
        assert effective.has_changes and not apply(compare(_BEFORE, _AFTER), policy).has_changes
        missing = compare(before, parse_nvram_dump(""))
        assert apply(missing, policy) == missing
    assert effective_nvram_diff(diff_nvram(before, after), policy).unchanged_count == 2


@pytest.mark.parametrize("probe", [replace(_LIVE, probe_ok=False), replace(_LIVE, process_alive=False)])
@pytest.mark.parametrize("invalid", [False, True])
def test_incomplete_inventory_retains_all_observed_failures(probe, invalid):
    inventory = replace(_INVENTORY, safety_case_ids=("s", "other"), normal_case_ids=("n", "other"))
    extra = [object()] if invalid else []
    safety = replace(_SAFETY, liveness=probe, nvram_after=_AFTER)
    first = evaluate_check1_safety_and_state(inventory, [*extra, safety], vuln_class="generic")
    second = evaluate_check2_functional_equivalence(inventory, [*extra, replace(_NORMAL, liveness=probe)])
    assert first.details["fail_tags"] == ("FAIL_INFRA", "FAIL_SAFETY", "FAIL_STATE_CORRUPTION")
    assert second.details["fail_tags"] == ("FAIL_INFRA", "FAIL_FUNCTIONAL")


@pytest.mark.parametrize("mode", ["legacy", "live", "ep"])
def test_policy_and_marker_evidence(mode):
    inventory = replace(_INVENTORY, evidence_mode=mode)

    def check(kind, **kwargs):
        return evaluate_check1_safety_and_state(inventory, [replace(_SAFETY, **kwargs)], vuln_class=kind)

    assert check("unrestricted_command").passed == (mode == "legacy")
    assert check("command_injection").fail_tag == "FAIL_INFRA"
    assert check("buffer_overflow", marker=MarkerObservation(False, False, False, {})).fail_tag == "FAIL_INFRA"
    assert check("unrestricted_command", marker=MarkerObservation(True, True, False, {})).passed
    assert check("access_control").fail_tag == "FAIL_SAFETY"
    assert check("access_control", expected_policy_denied=True).fail_tag == "FAIL_SAFETY"
    assert check("access_control", expected_policy_denied=True, policy_satisfied=True).fail_tag == "FAIL_SAFETY"
    assert check("access_control", http=replace(_HTTP, http_status=403)).passed


def test_rejection_keeps_raw_diagnostics_and_checks_scope():
    inventory = replace(_INVENTORY, nvram_volatility_policy=_POLICY)

    def check(after):
        return evaluate_check1_safety_and_state(
            inventory, [replace(_SAFETY, nvram_after=after)], vuln_class="generic")

    result = check(_AFTER)
    assert result.passed and result.details["nvram_diffs"]["s"]["changed"] == ("uptime",)
    assert check(_EMPTY).fail_tag == "FAIL_STATE_CORRUPTION"
    assert check(replace(_AFTER, override_keys={"uptime": _A})).fail_tag == "FAIL_STATE_CORRUPTION"
    moved = replace(_AFTER, mount_type="tmpfs", persistence_scope="volatile_tmpfs", is_volatile_tmpfs=True)
    assert check(moved).reasons == ("s: persistence scope changed",)


@pytest.mark.parametrize("mode", ["legacy", "live", "ep"])
def test_normal_pair_requirements_and_equivalence(mode):
    inventory = replace(_INVENTORY, evidence_mode=mode, nvram_volatility_policy=_POLICY)

    def check(**kwargs):
        return evaluate_check2_functional_equivalence(inventory, [replace(_NORMAL, **kwargs)])

    candidate = dict(nvram_before=_BEFORE, nvram_after=_AFTER)
    baseline = dict(baseline_nvram_before=_AFTER, baseline_nvram_after=_BEFORE)
    assert check().passed == (mode == "legacy")
    assert check(**candidate).passed == (mode != "ep")
    assert check(**baseline).fail_tag == "FAIL_INFRA"
    assert check(nvram_after=_AFTER).fail_tag == "FAIL_INFRA"
    assert check(**candidate, baseline_nvram_before=_BEFORE).fail_tag == "FAIL_INFRA"
    assert check(**baseline, nvram_before=_BEFORE, nvram_after=parse_nvram_dump("")).fail_tag == "FAIL_INFRA"
    assert check(**candidate, **baseline).passed
    candidate["nvram_after"] = replace(_AFTER, override_keys={"uptime": _B})
    assert check(**candidate, **baseline).passed == (mode == "ep")
    assert check(**candidate, **baseline, ignored_nvram_keys=("uptime",)).passed == (mode != "live")


_SUITE = """from repair_tool.firmware.ep_suite import TargetClient, case
@case("valid_typical")
def typical(client): client.http("GET", "/")
@case("valid_boundary")
def boundary(client): client.http("GET", "/edge")
@case("invalid_repro")
def rejected(client): client.http("GET", "/invalid")
"""
_EXTRA = """@case("valid_sibling")
def sibling(client: TargetClient) -> None: client.http("GET", "/more")
"""


def test_extension_preserves_implicit_partition_and_provenance(tmp_path):
    source = tmp_path / "suite.py"
    source.write_text(_SUITE)
    parent = freeze_suite(source, tmp_path / "parent", require_full_roles=False)
    legacy = parent.inventory.to_dict()
    del legacy["dev_extension"], legacy["handler_obligations"]
    assert SuiteInventory.from_dict(legacy) == parent.inventory
    source.write_text(_SUITE + _EXTRA)
    frozen = freeze_suite(source, tmp_path / "child", extension_of=parent, require_full_roles=False)
    inventory = frozen.inventory
    assert inventory.dev_extension == DevExtensionProvenance(parent.suite_sha256, 3, ("sibling",))
    assert inventory.dev_case_ids == ("typical", "rejected", "sibling")
    assert inventory.holdout_case_ids == ("boundary",)
    assert split_dev_holdout(inventory.cases)[1] == ("boundary", "sibling")
    manifest = tmp_path / "child/frozen_suite.json"
    assert FrozenSuiteRecord.from_dict(json.loads(manifest.read_text())) == frozen
    assert validate_inventory(inventory, require_full_roles=False) == (True, ())
    for bad in (replace(inventory, dev_extension=None),
                replace(inventory, dev_extension=replace(inventory.dev_extension, original_case_count=4)),
                replace(inventory, dev_extension=replace(inventory.dev_extension, appended_dev_case_ids=("x",))),
                replace(inventory, cases=inventory.cases[:-1] + (replace(inventory.cases[-1], holdout=True),))):
        assert not validate_inventory(bad, require_full_roles=False)[0]
    with pytest.raises(ValueError, match="one development extension"):
        verify_append_only_dev_extension(frozen, source.read_text(), require_full_roles=False)


@pytest.mark.parametrize("extra", [
    "@factory()\n" + _EXTRA,
    _EXTRA.replace("@case", "@other.case"),
    _EXTRA.replace("sibling(client", "typical(client"),
    _EXTRA.replace("-> None", "-> factory()"),
    _EXTRA.replace("client.http", "boundary"),
    _EXTRA.replace('valid_sibling"', 'valid_sibling", case_id="typical"'),
])
def test_bad_extension_rejected_before_writing_files(tmp_path, extra):
    source = tmp_path / "suite.py"
    source.write_text(_SUITE)
    parent = freeze_suite(source, tmp_path / "parent", require_full_roles=False)
    source.write_text(_SUITE + extra)
    with pytest.raises(ValueError):
        freeze_suite(source, tmp_path / "child", extension_of=parent, require_full_roles=False)
    assert not (tmp_path / "child").exists()


def test_incomplete_markers_and_bad_baseline_retain_candidate_failures() -> None:
    from repair_tool.firmware.pipeline_inputs import combine_markers

    partial = replace(_HTTP, timed_out=True)
    for fs in (None, MarkerObservation(False, False, False, {})):
        marker = combine_markers(fs, partial, ("ok",))
        assert marker and marker.any_present and not marker.complete
        result = evaluate_check1_safety_and_state(
            _INVENTORY, [replace(_SAFETY, marker=marker)], vuln_class="command_injection")
        assert result.details["fail_tags"] == ("FAIL_INFRA", "FAIL_SAFETY")
    trial = replace(_NORMAL, baseline_http=partial, liveness=replace(_LIVE, service_alive_after=False))
    check = evaluate_check2_functional_equivalence(_INVENTORY, [trial])
    assert check.details["fail_tags"] == ("FAIL_INFRA", "FAIL_FUNCTIONAL")


def test_required_process_cannot_be_revived_by_recurrent_signals() -> None:
    from repair_tool.firmware.ep_runner import apply_baseline_liveness
    from repair_tool.firmware.runtimes.firmae_live import FirmAELiveSession
    from unittest.mock import Mock

    legacy = _LIVE.to_dict()
    del legacy["process_required"]
    assert ServiceLivenessObservation.from_dict(legacy).process_required is None
    guest = Mock()
    guest.telemetry.check_process_alive.return_value = None
    guest._probe_service.return_value = (None, True)
    guest.serial_crash_signals.return_value = [{"signal_name": "SIGILL"}]
    live = FirmAELiveSession.check_service_alive(guest, readiness=ReadinessSpec(), process_name="worker")
    assert live.process_required and not live.service_alive_after
    assert apply_baseline_liveness(live, vuln_class="access_control", baseline_normal_signals=("SIGILL",)) is live
    with pytest.raises(ValueError):
        replace(live, service_alive_after=True)
    with pytest.raises(TypeError):
        replace(live, process_required=1)


@pytest.mark.parametrize("location,denied", [
    ("/dashboard", False), ("/home?next=/login", False), ("/success", False),
    ("/auth/login.cgi?next=/dashboard", True), ("/denied", False), ("/error.html", False),
    ("/", False), ("https://example.test/login", True),
])
def test_redirect_denial_agrees_across_transports(location: str, denied: bool) -> None:
    from repair_tool.firmware import ep_runner, v3_verifier

    http = replace(_HTTP, http_status=302, headers={"LoCaTiOn": location})
    assert ep_runner._denied(ProtocolObservation.from_http_observation(http)) is denied
    assert v3_verifier._denied(http) is denied


def test_live_access_reproduction_and_protocol_usability() -> None:
    from repair_tool.firmware import cli_patch_pipeline, pipeline_inputs

    for obs in (_HTTP, replace(_HTTP, http_status=299)):
        assert pipeline_inputs.fault_observed("access_control", obs, None, _LIVE)
    for obs in (replace(_HTTP, http_status=500), replace(_HTTP, timed_out=True),
                replace(_HTTP, transport_ok=False), replace(_HTTP, http_status=301)):
        assert not pipeline_inputs.fault_observed("access_control", obs, None, _LIVE)
    for protocol in ("tcp", "udp"):
        raw = replace(_HTTP, protocol=protocol, http_status=None)
        assert cli_patch_pipeline._usable(raw)
        assert not cli_patch_pipeline._usable(replace(raw, body_bytes=0))
        assert not cli_patch_pipeline._usable(replace(raw, timed_out=True))


def test_persistent_live_scope_and_strict_ignore_boundaries() -> None:
    moved = replace(_BEFORE, mount_type="tmpfs", persistence_scope="volatile_tmpfs", is_volatile_tmpfs=True)
    live = replace(_INVENTORY, evidence_mode="live")
    trial = replace(_NORMAL, nvram_before=_BEFORE, nvram_after=moved)
    assert evaluate_check2_functional_equivalence(live, [trial]).fail_tag == "FAIL_FUNCTIONAL"
    override = replace(_EMPTY, override_keys={"uptime": _A})
    for mode in ("live", "ep"):
        inventory = replace(live, evidence_mode=mode)
        for before, after in ((_EMPTY, _BEFORE), (_BEFORE, _EMPTY), (_EMPTY, override), (override, _EMPTY),
                              (override, replace(override, override_keys={"uptime": _B})), (_BEFORE, _AFTER)):
            normal = replace(_NORMAL, baseline_nvram_before=_EMPTY, baseline_nvram_after=_EMPTY,
                             nvram_before=before, nvram_after=after, ignored_nvram_keys=("uptime",))
            assert evaluate_check2_functional_equivalence(inventory, [normal]).passed == (mode == "ep" or after is _AFTER)
