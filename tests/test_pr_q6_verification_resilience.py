"""PR-Q6 regressions for evidence binding, clean boots and incremental verification."""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal, NoReturn
from unittest.mock import Mock

import pytest

from repair_tool.firmware import cli_patch_pipeline as pipeline
from repair_tool.firmware import ep_runner as ep
from repair_tool.firmware import iotpatch_mcp as mcp
from repair_tool.firmware import phase2_verification as phase2
from repair_tool.firmware.ep_suite import (
    DevExtensionProvenance, FrozenSuiteRecord, freeze_suite, verify_append_only_dev_extension,
)
from repair_tool.firmware.execution_witness import (
    ExecutionWitnessReport, adjudicate_execution_witness, combine_execution_witness_reports as combine,
    run_execution_witness_session,
)
from repair_tool.firmware.pipeline_inputs import PipelineCaseSpec, SubmissionRecord, combine_markers
from repair_tool.firmware.runtime_observations import (
    HttpObservation, MarkerObservation, NvramEntry, NvramSnapshot, NvramVolatilityPolicy,
    ReadinessSpec, ServiceLivenessObservation, parse_serial_crash_signals, readiness_probe_healthy,
)
from repair_tool.firmware.v3_verifier import (
    evaluate_check1_safety_and_state as check1, evaluate_check2_functional_equivalence as check2,
)
from repair_tool.storage import sha
from test_pr6_cli_pipeline import baseline_case, valid_submission
from test_pr8b_ep_suite_and_runner import (
    _BOUNDARY, _EMPTY, _IMPORT, _INVALID, _LIVE, _SHA, _Session, _VALID, _freeze, _obs,
)
from test_pr_q3a_execution_witness import A, B, HASHES, judge, observation
from test_pr_q3b_phase2_state_machine import (
    _DEV, _EXTRA_PATH, _Harness, _SUITE, _TrackedGuest, _json, _trials, spec,
)

_TYPICAL = _IMPORT + _VALID
_SECOND = _VALID.replace('case_id="normal"', 'case_id="second"').replace("def business", "def another")
_EXTRA = '''
@case("valid_sibling")
def test_extra(client: TargetClient) -> None:
    client.http("GET", "/edge")
    client.expect_body_contains("ok")
'''


def _frozen(root: Path, source: str, parent: FrozenSuiteRecord | None = None) -> FrozenSuiteRecord:
    path = root / "source.py"
    path.write_text(source)
    return freeze_suite(path, root / ("child" if parent else "parent"),
                        extension_of=parent, require_full_roles=False)


@pytest.mark.parametrize(("valid", "extra", "held"), [
    (_TYPICAL + _BOUNDARY.replace("holdout=True, ", ""), _EXTRA, ("edge",)),
    (_TYPICAL, _SECOND, ()),
    (_TYPICAL + _SECOND, _EXTRA, ("second",)),
    (_TYPICAL, _EXTRA, ()),
])
def test_implicit_extension_keeps_partition(
    tmp_path: Path, valid: str, extra: str, held: tuple[str, ...],
) -> None:
    source = valid + _INVALID
    parent = _frozen(tmp_path, source)
    canonical, added = verify_append_only_dev_extension(parent, source + extra, require_full_roles=False)
    child = _frozen(tmp_path, source + extra, parent)
    assert child.inventory == canonical
    assert added == (("second",) if extra == _SECOND else ("test_extra",))
    assert canonical.holdout_case_ids == parent.inventory.holdout_case_ids == held
    assert canonical.dev_case_ids == parent.inventory.dev_case_ids + added
    assert canonical.dev_extension == DevExtensionProvenance(parent.suite_sha256, len(parent.inventory.cases), added)
    assert FrozenSuiteRecord.from_dict(_json(tmp_path / "child/frozen_suite.json")) == child


def test_extension_order_and_legacy_explicit_split(tmp_path: Path) -> None:
    source = _TYPICAL + _BOUNDARY + _INVALID
    parent = _frozen(tmp_path, source)
    baseline = ep.calibrate_baseline(parent, _Session(), baseline_sha256=_SHA, vuln_class="access_control")
    child = _frozen(tmp_path, source + _EXTRA + _SECOND, parent)
    legacy = replace(child, inventory=replace(child.inventory, dev_extension=None))
    ids = ("test_extra", "second")
    boot = Mock(side_effect=AssertionError("unexpected boot"))
    changed = replace(legacy.inventory, inapplicable_roles={"invalid_variant": "missing"})
    for frozen, selected in [(child, ids[::-1]), (replace(legacy, inventory=changed), ids)]:
        with pytest.raises(ValueError):
            ep.calibrate_appended_dev_cases(baseline, frozen, selected, session_factory=boot, dest_dir=tmp_path)
    extended = ep.calibrate_appended_dev_cases(baseline, legacy, ids, session_factory=_Session, dest_dir=tmp_path)
    assert extended.usable and phase2._extension_ids(baseline, extended, False) == ids
    assert extended.frozen_suite == child
    assert extended.effective_baseline_path == str((tmp_path / "baseline_evidence.json").resolve())
    for changes in ({"runs": ()}, {"observation": None}, {"stable": False}):
        reference = replace(extended.valid_baselines[ids[0]], **changes)
        with pytest.raises(ValueError):
            phase2._extension_ids(baseline, replace(
                extended, valid_baselines={**extended.valid_baselines, ids[0]: reference}), False)
    with pytest.raises(ValueError, match="provenance"):
        replace(extended, dev_extension_case_ids=())
    with pytest.raises(ValueError, match="provenance"):
        replace(extended, frozen_suite=legacy)
    for altered in (replace(extended, execution_isolation="partition_isolated"),
                    replace(extended, frozen_suite=replace(child, provenance="changed"))):
        with pytest.raises(ValueError):
            phase2._extension_ids(baseline, altered, False)
    manifest = Path(child.suite_path).with_name("parent_frozen_suite.json")
    manifest.chmod(0o600)
    manifest.write_text(json.dumps(replace(parent, suite_sha256=_SHA).to_dict()))
    with pytest.raises(ValueError):
        ep.validate_calibration(extended, require_full_roles=False)


def test_witness_union_and_legacy_reports() -> None:
    left = judge({"first": observation(A.hit_marker, A.allow_marker), "common": observation()}, (A, B))
    right = judge({"common": observation(), "second": observation(B.hit_marker, B.allow_marker)}, (A, B))
    merged = combine(left, right)
    assert merged.passed and not merged.reasons and not merged.unexercised_sites
    assert merged.executed_case_ids == ("first", "common", "second")
    assert merged.sites[0] == left.sites[0] and merged.sites[1] == right.sites[1]
    assert merged.sites[0].hit_path == A.hit_marker and merged.sites[1].allow_path == B.allow_marker
    data = json.loads(json.dumps(merged.to_dict()))
    assert ExecutionWitnessReport.from_dict(data) == merged
    del data["executed_case_ids"]
    for site in data["sites"]:
        del site["marker_prefix"], site["hit_path"], site["allow_path"]
    assert ExecutionWitnessReport.from_dict(data).executed_case_ids == ()
    for invalid in (None, data, replace(right, sites=tuple(reversed(merged.sites)), unexercised_sites=()),
                    replace(right, baseline_sha256=_SHA), replace(right, candidate_sha256=_SHA),
                    replace(right, twin_sha256=_SHA)):
        with pytest.raises(ValueError):
            combine(left, invalid)
    for digest in ("", None, "not-a-digest", "z" * 64):
        bad = replace(left, twin_sha256=digest)
        with pytest.raises(ValueError):
            combine(bad, bad)


def test_witness_terminal_failures_are_sticky_in_either_order() -> None:
    good = judge({"ok": observation(A.hit_marker, A.allow_marker)})
    missing = judge({"miss": observation()})
    rejected = judge({"deny": observation(A.hit_marker)})
    offline = judge({"offline": MarkerObservation(False, False, False, {})})
    crash = judge({"bad": observation()}, signals=("SIGBUS",))
    evidence = replace(missing, reasons=missing.reasons + ("Unexpected trace",))
    for bad in (rejected, offline, crash, evidence):
        for result in (combine(bad, good), combine(good, bad)):
            assert not result.passed and result.fail_tag == bad.fail_tag
            assert all(r in result.reasons for r in bad.reasons if not r.endswith(" unexercised"))
            assert not any(r.endswith(" unexercised") for r in result.reasons)
    assert combine(rejected, offline).fail_tags == ("FAIL_INFRA", "FAIL_FUNCTIONAL")
    assert combine(rejected, good).rejected_sites == combine(good, rejected).rejected_sites == (A.site_vaddr,)
    assert combine(offline, good).sites[0].status == "witnessed"
    assert combine(offline, missing).unexercised_sites == (A.site_vaddr,)
    assert set(combine(missing, crash).fail_tags) == {"FAIL_FUNCTIONAL", "FAIL_EVIDENCE"}
    assert combine(missing, rejected).rejected_sites == (A.site_vaddr,)


@pytest.mark.parametrize("failure", ["returned", "raised", "calibration", "validation"])
def test_extension_diagnostics_survive_rejection(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    if failure == "validation":
        monkeypatch.setattr(phase2, "_extension_ids", Mock(side_effect=ValueError("bad partition")))
    else:
        callback = Mock(return_value=(None, "QA rejected"))
        if failure == "raised":
            callback.side_effect = RuntimeError("QA unavailable")
        if failure == "calibration":
            callback.side_effect = RuntimeError("Calibration interrupted")
        monkeypatch.setattr(pipeline, "run_phase0b_witness_extension", callback)
    result = _Harness("missing").run(spec, tmp_path)
    assert result.fail_tag == "FAIL_EVIDENCE"
    trials = _trials(tmp_path)
    info = trials["qa_extension"]
    assert info["attempted"] and info["status"] == ("validation_failed" if failure == "validation" else "failed")
    assert info["stage"] == {"validation": "validate", "calibration": "calibration"}.get(failure, "extend")
    assert info["error_type"] and info["error"] in {
        "bad partition", "QA rejected", "QA unavailable", "Calibration interrupted"}
    assert info["added_case_ids"] == []
    assert info["parent_suite_sha256"] == sha(result.phase0b.suite_path)
    assert not trials["holdout_started"]
    assert _json(tmp_path / "round_01/phase2/execution_witness_initial.json") == trials["execution_witness"]


def test_promoted_baseline_uses_clean_batches_and_one_build_per_round(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    build = Mock(wraps=phase2.build_execution_witness_twin)
    monkeypatch.setattr(phase2, "build_execution_witness_twin", build)
    agents = _Harness("missing", "reject", "missing", "pass")
    result = agents.run(spec, tmp_path, rounds=2)
    assert result.verdict == "PASS" and result.rounds_used == build.call_count == 2
    assert result.rounds[0].verdict.fail_tag == "FAIL_FUNCTIONAL"
    info = _trials(tmp_path)["qa_extension"]
    assert (info["stage"], info["status"]) == ("extended_witness", "extended_witness_failed")
    assert agents.paths("sandbox_witness") == _DEV * 2
    assert agents.paths("sandbox_witness_extended") == agents.paths("sandbox_dev_extended") == [_EXTRA_PATH] * 2
    assert _EXTRA_PATH not in agents.paths("sandbox_phase2")
    qa = tmp_path / "round_01/phase2/qa_extension"
    args = _json(qa / "mcp_config.json")["mcpServers"]["iotpatch"]["args"]
    parent = Path(args[args.index("--extension-parent-suite") + 1])
    assert not parent.stat().st_mode & 0o222 and _json(parent)["suite_sha256"] == sha(result.phase0b.suite_path)
    evidence = qa / "frozen/baseline_evidence.json"
    for number, row in enumerate(_json(tmp_path / "pipeline_result.json")["rounds"], 1):
        assert row["effective_baseline_path"] == str(evidence)
        assert row["effective_suite_sha256"] == _json(evidence)["frozen_suite"]["suite_sha256"]
        directory = tmp_path / f"round_{number:02d}/phase2"
        guests = [g for g in agents.guests if g.sandbox.parent == directory and "witness" in g.name]
        assert len(guests) == 2 and guests[0].deployments == guests[1].deployments
        first = _json(directory / "execution_witness_initial.json")
        assert first["twin_sha256"] == row["execution_witness"]["twin_sha256"] == sha(guests[0].deployments[0])
        assert row["execution_witness"]["executed_case_ids"] == ["typical", "sibling", "extra"]


def test_witness_requires_check2_even_with_complete_markers(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    deliver = _TrackedGuest.deliver_http

    def regress(guest: _TrackedGuest, method: str, path: str, **kwargs: Any) -> HttpObservation:
        response = deliver(guest, method, path, **kwargs)
        if guest.name == "sandbox_witness" and path == "/normal":
            return replace(response, body_text="changed", body_bytes=7)
        return response

    monkeypatch.setattr(_TrackedGuest, "deliver_http", regress)
    result = _Harness("pass").run(spec, tmp_path)
    assert result.fail_tag == "FAIL_FUNCTIONAL"
    assert "failed functional equivalence" in str(result.rounds[0].execution_witness.reasons)
    assert not _trials(tmp_path)["holdout_started"]


_ZERO = NvramEntry(1, "sha256", "0" * 64)
_ONE = NvramEntry(1, "sha256", "1" * 64)
_TWO = NvramEntry(1, "sha256", "2" * 64)


@pytest.mark.parametrize("mode", ["witness", "text", "general_elf"])
def test_fp051_holdout_starts_with_k_zero(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    from repair_tool.firmware.custom_elf_patch import build_custom_elf_candidate
    from test_pr4_endpoint_coverage import A as site, freeze

    spec = replace(spec, enable_causal_redeploy=False, idle_nvram_sample_seconds=0)
    target = spec.firmae_config.image_path
    if mode == "text":
        target.write_text("policy=allow\n")
        spec = replace(spec, target_rel="etc/policy.conf", frozen_manifest=None)
    if mode == "general_elf":
        spec = replace(spec, frozen_manifest=freeze(target, site))
        built = build_custom_elf_candidate(target, tmp_path / "general", byte_edits=[dict(
            vaddr=site, expected_hex=target.read_bytes()[0x200:0x204].hex(), replacement_hex="0000a0e1")])
        patch = tmp_path / "record.json"
        patch.write_text(json.dumps(built["record"]))
        sub = SubmissionRecord("general", built["candidate"], sha(built["candidate"]), patch, None, (site,), "")
        original = pipeline.run_phase1_repair_round

        def submit(*args: Any, **kwargs: Any) -> pipeline.Phase1RoundArtifacts:
            return replace(original(*args, **kwargs), submission=sub)

        monkeypatch.setattr(pipeline, "run_phase1_repair_round", submit)

    state: dict[_TrackedGuest, NvramEntry] = {}
    observed: list[tuple[str, NvramEntry]] = []
    deliver = _TrackedGuest.deliver_http

    def snapshot(guest: _TrackedGuest) -> NvramSnapshot:
        return replace(_EMPTY, keys={"K": state.get(guest, _ZERO)})

    def request(guest: _TrackedGuest, method: str, path: str, **kwargs: Any) -> HttpObservation:
        if path == "/normal":
            state[guest] = _ONE
        if path == "/private":
            observed.append((guest.name, snapshot(guest).keys["K"]))
            state[guest] = _ZERO
        return deliver(guest, method, path, **kwargs)

    monkeypatch.setattr(_TrackedGuest, "snapshot_nvram", snapshot)
    monkeypatch.setattr(_TrackedGuest, "deliver_http", request)
    agents = _Harness("pass")
    result = agents.run(spec, tmp_path)
    assert result.verdict == "PASS", result.fail_tags
    assert observed == [(name, _ZERO) for name in ("sandbox_2", "sandbox_4", "sandbox_holdout")]
    baseline = _json(result.phase0b.calibrated_baseline_path)
    assert baseline["execution_isolation"] == "partition_isolated"
    assert baseline["idle_nvram_drift_samples"] == [[], []]
    assert (result.rounds[0].execution_witness is not None) == (mode == "witness")
    trials = _trials(tmp_path)
    assert trials["holdout_started"]
    for item in trials["normal_trials"]:
        for key in ("nvram_before", "nvram_after"):
            assert item[key] == item["baseline_" + key]


class _Drift(_Session):
    """The first two snapshots are idle. Subsequent pairs cover individual requests."""

    def __init__(self, value: NvramEntry, *, idle: bool = True, recurring: bool = True,
                 key: str = "uptime", wall: bool = False) -> None:
        super().__init__(deny=not idle, replies=(b'<input type="password">' if wall else b"ok",))
        self.calls = 0
        self.value, self.idle, self.recurring, self.key = value, idle, recurring, key

    def snapshot_nvram(self) -> NvramSnapshot:
        self.calls += 1
        idle = self.idle and self.calls <= 2
        change = self.calls % 2 == 0 and (not idle or self.recurring)
        values = {self.key: self.value if change else _ZERO}
        if idle:
            values["auth_timer"] = self.value if change else _ZERO
            values["ticks"] = replace(_ZERO, size=0) if change else _ONE
            values["counter"] = NvramEntry(1, "md5", "b" * 32) if change else _ONE
        return replace(_EMPTY, keys=values)


def _sample(frozen: FrozenSuiteRecord, **options: Any) -> ep.CalibratedBaselineRecord:
    guests = iter([_Drift(_ONE, **options), _Drift(_TWO, **options)])
    return ep.calibrate_baseline(frozen, session_factory=lambda: next(guests), baseline_sha256=_SHA,
                                 vuln_class="access_control", idle_nvram_sample_seconds=0)


def test_idle_policy_across_both_checks_and_extension(tmp_path: Path) -> None:
    frozen = _freeze(tmp_path)
    record = _sample(frozen)
    assert record.usable and record.idle_nvram_drift_samples == (("uptime",), ("uptime",))
    assert record.nvram_volatility_policy == NvramVolatilityPolicy(("uptime",))
    for status in ("not_requested", "degraded"):
        with pytest.raises(ValueError):
            ep.CalibratedBaselineRecord.from_dict({**record.to_dict(), "idle_nvram_sample_status": status})
    assert ep.CalibratedBaselineRecord.from_dict(json.loads(json.dumps(record.to_dict()))) == record
    inventory, normal, safety, details = ep.collect_candidate_trials(record, _Drift(_ZERO, idle=False))
    assert inventory.evidence_mode == "ep" and inventory.nvram_volatility_policy == record.nvram_volatility_policy
    assert check2(inventory, normal).passed
    assert "uptime" in record.valid_baselines["normal"].runs[0].delta.changed
    assert not details["normal"]["delta"]["changed"]
    inventory, normal, safety, details = ep.collect_candidate_trials(record, _Drift(_TWO, idle=False))
    assert check2(inventory, normal).passed and check1(inventory, safety, vuln_class="access_control").passed
    assert "uptime" in details["rejection"]["delta"]["changed"]
    strict = replace(inventory, nvram_volatility_policy=NvramVolatilityPolicy())
    assert check2(strict, normal).passed and not check1(strict, safety, vuln_class="access_control").passed

    source = Path(frozen.suite_path).read_text()
    child = _frozen(tmp_path, source + _EXTRA, frozen)
    guests = [_Drift(_ONE, idle=False), _Drift(_TWO, idle=False)]
    boots = iter(guests)
    extended = ep.calibrate_appended_dev_cases(
        record, child, ("test_extra",), session_factory=lambda: next(boots), dest_dir=tmp_path)
    assert extended.usable and all(guest.calls == 2 for guest in guests)
    assert extended.execution_isolation == record.execution_isolation == "partition_isolated"
    assert extended.idle_nvram_drift_samples == record.idle_nvram_drift_samples
    assert extended.nvram_volatility_policy == record.nvram_volatility_policy


@pytest.mark.parametrize("key", ["uptime", "config", "auth_timer"])
def test_one_idle_pass_or_protected_key_is_insufficient(tmp_path: Path, key: str) -> None:
    guests = iter([_Drift(_ONE, key=key), _Drift(_TWO, key=key, recurring=key != "uptime")])
    record = ep.calibrate_baseline(_freeze(tmp_path), session_factory=lambda: next(guests),
                                   baseline_sha256=_SHA, vuln_class="access_control", idle_nvram_sample_seconds=0)
    assert record.idle_nvram_drift_samples == ((("uptime",) if key == "uptime" else ()), ())
    assert record.usable and not record.nvram_volatility_policy.changed_keys
    inv, normal, safety, _ = ep.collect_candidate_trials(record, _Drift(_ONE, key=key, idle=False))
    assert check2(inv, normal).passed
    assert check1(inv, safety, vuln_class="access_control").fail_tag == "FAIL_STATE_CORRUPTION"


@pytest.mark.parametrize("assertion", ["", "client.expect_nvram_changed()", 'client.expect_nvram_changed("uptime")'])
def test_discounted_telemetry_cannot_satisfy_postcondition(tmp_path: Path, assertion: str) -> None:
    frozen = _freeze(tmp_path, _VALID + f"    {assertion}\n")
    record = _sample(frozen, wall=not assertion)
    assert not record.usable
    reference = record.valid_baselines["normal"]
    assert not reference.postcondition_ok and not any(run.postcondition_ok for run in reference.runs)
    assert ("nvram_changed" if assertion else "auth-wall") in reference.runs[0].reason


def test_candidate_telemetry_cannot_substitute_for_expected_write(tmp_path: Path) -> None:
    class Writes(_Drift):
        def snapshot_nvram(self) -> NvramSnapshot:
            raw = super().snapshot_nvram()
            if self.calls == 4:
                return replace(raw, keys={**raw.keys, "setting": _ONE})
            return raw

    frozen = _freeze(tmp_path, _VALID + "    client.expect_nvram_changed()\n")
    guests = iter([Writes(_ONE), Writes(_TWO)])
    baseline = ep.calibrate_baseline(frozen, session_factory=lambda: next(guests),
                                     baseline_sha256=_SHA, vuln_class="access_control",
                                     idle_nvram_sample_seconds=0)
    assert baseline.usable
    inventory, normal, _, _ = ep.collect_candidate_trials(baseline, _Drift(_ONE, idle=False))
    assert normal[0].candidate_postcondition_ok is False
    assert check2(inventory, normal).fail_tag == "FAIL_FUNCTIONAL"


def test_unasserted_mutations_and_scope_still_fail_on_rejection(tmp_path: Path) -> None:
    baseline = _sample(_freeze(tmp_path))
    inv, normal, safety, _ = ep.collect_candidate_trials(baseline, _Drift(_ONE, idle=False))
    after = replace(_EMPTY, keys={"uptime": _ONE})
    before_override = replace(_EMPTY, override_keys={"uptime": _ZERO})
    after_override = replace(_EMPTY, override_keys={"uptime": _ONE})
    moved = replace(_EMPTY, mount_type="tmpfs", persistence_scope="volatile_tmpfs", is_volatile_tmpfs=True)
    for first, last in [(_EMPTY, after), (after, _EMPTY), (_EMPTY, after_override), (before_override, _EMPTY),
                        (before_override, after_override), (_EMPTY, moved)]:
        invalid = replace(safety[0], nvram_before=first, nvram_after=last)
        valid = replace(normal[0], nvram_before=first, nvram_after=last)
        assert check1(inv, [invalid], vuln_class="access_control").fail_tag == "FAIL_STATE_CORRUPTION"
        assert check2(inv, [valid]).passed


def test_baseline_record_legacy_defaults_and_validation(tmp_path: Path) -> None:
    record = ep.calibrate_baseline(_freeze(tmp_path), _Session(), baseline_sha256=_SHA, vuln_class="access_control")
    data = record.to_dict()
    for name in ("execution_isolation", "dev_extension_case_ids", "idle_nvram_drift_samples",
                 "nvram_volatility_policy", "idle_nvram_sample_status"):
        del data[name]
    assert ep.CalibratedBaselineRecord.from_dict(data) == record
    for field, value in [("nvram_volatility_policy", {"changed_keys": ["ticks"]}),
                         ("idle_nvram_sample_status", "ok"), ("execution_isolation", "unknown"), ("dev_extension_case_ids", "normal"),
                         ("dev_extension_case_ids", ["rejection"]), ("dev_extension_case_ids", ["x", "x"]),
                         ("idle_nvram_drift_samples", [["ticks"]]), ("idle_nvram_drift_samples", [[], ["login"]]),
                         ("nvram_volatility_policy", None), ("idle_nvram_drift_samples", [["ticks"], ["ticks"]])]:
        with pytest.raises((ValueError, TypeError)):
            ep.CalibratedBaselineRecord.from_dict({**data, field: value})


def test_preboot_binding_rejects_each_mismatch(
    tmp_path: Path, baseline_case: PipelineCaseSpec, valid_submission: SubmissionRecord,
) -> None:
    agents = _Harness()
    spec = replace(baseline_case, enable_causal_redeploy=False, qa_require_full_roles=False)
    phase0 = pipeline.run_phase0_baseline(spec, tmp_path / "initial", session_factory=agents.session_factory)
    guest = _Session()
    frozen = _freeze(tmp_path, invalid=_INVALID.replace("/restricted", "/closed"))
    baseline = ep.calibrate_baseline(frozen, guest, baseline_sha256=phase0.baseline_sha256,
                                     vuln_class="buffer_overflow")
    assert baseline.usable
    bad_split = replace(frozen.inventory, dev_case_ids=("normal",), holdout_case_ids=("rejection",))
    boot = Mock(side_effect=AssertionError("unexpected boot"))
    empty = phase2.run_phase2_state_machine(
        spec, phase0, valid_submission, tmp_path / "empty", session_factory=boot, calibrated_baseline=baseline)
    assert empty.verdict.fail_tag == "FAIL_EVIDENCE" and "non-empty holdout" in str(empty.verdict.reasons)
    # Exercise each independent binding check without the empty partition masking it.
    spec = replace(spec, require_nonempty_holdout=False)
    ref = baseline.valid_baselines["normal"]
    for version in (0, 3, True, 1.0):
        with pytest.raises(ValueError):
            ep.ValidCaseBaseline.from_dict({**ref.to_dict(), "digest_version": version})
    first, second = ref.runs
    altered = replace(second, execution=replace(second.execution, observations=(_obs(b"changed"),)))
    for invalid in (replace(ref, normalized_digest=None), replace(ref, normalized_digests=()),
                    replace(ref, normalized_digest=_SHA), replace(ref, runs=(first, altered)),
                    replace(ref, runs=(first, replace(second, normalized_digests=(_SHA,))))):
        with pytest.raises(ValueError):
            ep.validate_calibration(replace(baseline, valid_baselines={"normal": invalid}), require_full_roles=False)
    for mismatch in (replace(baseline, valid_baselines={}), replace(baseline, reproduced_case_ids=()),
                     replace(baseline, valid_baselines={"normal": ref, "extra": ref}),
                     replace(baseline, valid_baselines={"normal": replace(ref, stable=False)}),
                     replace(baseline, valid_baselines={"normal": replace(ref, observation=None)}),
                     replace(baseline, valid_baselines={"normal": replace(ref, runs=ref.runs[:1])}),
                     replace(baseline, frozen_suite=replace(frozen, suite_sha256=_SHA)),
                     replace(baseline, frozen_suite=replace(frozen, suite_path=str(tmp_path / "absent"))),
                     replace(baseline, frozen_suite=replace(frozen, inventory=replace(
                         frozen.inventory, inapplicable_roles={"valid_boundary": "unexpected"}))),
                     replace(baseline, usable=False), replace(baseline, issues=("stale",)),
                     replace(baseline, baseline_sha256=_SHA), replace(baseline, vuln_class="access_control"),
                     replace(baseline, require_persistent_nvram_check=False),
                     replace(baseline, frozen_suite=replace(frozen, inventory=bad_split))):
        outcome = phase2.run_phase2_state_machine(
            spec, phase0, valid_submission, tmp_path / "verify", session_factory=boot, calibrated_baseline=mismatch)
        assert outcome.verdict.fail_tag == "FAIL_EVIDENCE" and not outcome.holdout_started
    for case, record in ((replace(spec, qa_require_full_roles=True), baseline),
                         (replace(spec, enable_phase0b_qa=True), None),
                         (replace(spec, enable_phase0b_qa=True, normal_probes=(), safety_probes=()), None)):
        result = phase2.run_phase2_state_machine(
            case, phase0, valid_submission, tmp_path / "verify", session_factory=boot, calibrated_baseline=record)
        assert result.verdict.fail_tags == ("FAIL_EVIDENCE",)
        if record is None:
            assert "QA mode requires a calibrated baseline" in result.verdict.checks["check1"].reasons
    boot.assert_not_called()


def test_probe_signal_and_strict_evidence_modes(tmp_path: Path, baseline_case: PipelineCaseSpec) -> None:
    assert not readiness_probe_healthy(ReadinessSpec(), replace(_obs(), status_code=None))
    signals = parse_serial_crash_signals("SIGBUS Kernel panic SIGBUS\n")
    assert {s["signal_name"] for s in signals} == {"SIGBUS", "Kernel panic"}
    agents = _Harness()
    phase0 = pipeline.run_phase0_baseline(baseline_case, tmp_path / "initial", session_factory=agents.session_factory)
    normal: list[ep.NormalTrialRecord] = []
    safety: list[ep.SafetyTrialRecord] = []
    guest = agents.session_factory(baseline_case, tmp_path / "legacy")
    live = phase2._collect_legacy_trials(guest, baseline_case, phase0, normal, safety)
    guest.close()
    assert live.evidence_mode == "live"
    baseline = ep.calibrate_baseline(_freeze(tmp_path), _Session(), baseline_sha256=_SHA, vuln_class="access_control")
    inv, valid, invalid, _ = ep.collect_candidate_trials(baseline, _Session(deny=True))
    assert inv.evidence_mode == "ep"
    for inventory, trial in [(live, safety[0]), (inv, invalid[0])]:
        assert check1(inventory, [trial], vuln_class="unrestricted_command").fail_tag == "FAIL_INFRA"
        allowed = replace(trial, http=normal[0].baseline_http, expected_policy_denied=False, policy_satisfied=None)
        assert check1(inventory, [allowed], vuln_class="access_control").fail_tag == "FAIL_SAFETY"
    assert check2(live, [replace(t, nvram_after=None) for t in normal]).fail_tag == "FAIL_INFRA"
    assert check2(inv, [replace(valid[0], baseline_nvram_before=None)]).fail_tag == "FAIL_INFRA"
    incomplete = replace(inv, safety_case_ids=("rejection", "absent"), normal_case_ids=("normal", "missing"))
    failed = replace(invalid[0], policy_satisfied=False)
    assert set(check1(incomplete, [failed], vuln_class="access_control").details["fail_tags"]) == {
        "FAIL_INFRA", "FAIL_SAFETY"}
    functional = check2(incomplete, [replace(valid[0], candidate_postcondition_ok=False)])
    assert set(functional.details["fail_tags"]) == {"FAIL_INFRA", "FAIL_FUNCTIONAL"}


def test_liveness_does_not_revive_unrelated_failure(tmp_path: Path) -> None:
    for signals in ((), ("SIGBUS",), ("Kernel panic",)):
        dead = replace(_LIVE, serial_crash_signals=signals, service_alive_after=False)
        assert ep.apply_baseline_liveness(dead, vuln_class="access_control",
                                          baseline_normal_signals=("SIGILL", "Kernel panic")) is dead

    class Guest(_Session):
        def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
            signals = ("SIGILL", "SIGBUS") if self.count == 1 else ("SIGILL",)
            return replace(_LIVE, serial_crash_signals=signals, service_alive_after=False)

    baseline = ep.calibrate_baseline(_freeze(tmp_path, _VALID + _BOUNDARY), Guest(), baseline_sha256=_SHA,
                                     vuln_class="access_control")
    assert not baseline.usable and baseline.baseline_normal_serial_signals == ("SIGILL",)
    assert not baseline.valid_baselines["normal"].stable
    assert ep._recurrent_valid_signals(baseline.valid_baselines, case_ids=("normal",)) == ("SIGILL",)


def test_dev_reproduction_mandatory_and_preferred_for_replay(tmp_path: Path) -> None:
    others = '''
@case("invalid_variant")
def variant(client): client.http("GET", "/edge")
@case("invalid_repro", holdout=True)
def held(client): client.http("GET", "/normal")
'''
    frozen = _freeze(tmp_path, invalid=others + _INVALID)
    failed = ep.calibrate_baseline(frozen, _Session(deny=True), baseline_sha256=_SHA, vuln_class="access_control")
    assert not failed.usable and set(failed.reproduced_case_ids) == {"held", "variant"}
    good = ep.calibrate_baseline(frozen, _Session(), baseline_sha256=_SHA, vuln_class="access_control",
                                 dest_dir=tmp_path / "good")
    assert good.usable
    reordered = replace(good, reproduced_case_ids=("variant", "held", "rejection"))
    replay = _Session(deny=True)
    assert ep.replay_causal_cases(reordered, replay, candidate=True) == (True, True)
    assert replay.events == ["/normal", "/restricted"]


def test_empty_holdout_and_reset_callback(tmp_path: Path, spec: PipelineCaseSpec) -> None:
    suite = _SUITE.split('@case("valid_sibling")')[0] + '''
@case("invalid_repro")
def trigger(client): client.http("GET", "/trigger")
INAPPLICABLE_ROLES = {"valid_boundary": "No numeric input", "valid_sibling": "One operation",
                      "invalid_variant": "One denial rule"}
'''
    agents = _Harness("pass")
    agents.suites = iter([suite])
    result = agents.run(replace(spec, qa_require_full_roles=False, enable_causal_redeploy=False,
                                require_nonempty_holdout=False), tmp_path)
    assert result.verdict == "PASS" and not _trials(tmp_path)["holdout_started"]
    assert [g.name for g in agents.phase2_guests()] == ["sandbox_phase2", "sandbox_witness"]
    factory = Mock(side_effect=_Session)
    shared = ep.calibrate_baseline(_freeze(tmp_path, _VALID + _BOUNDARY), session_factory=factory,
                                   reset_state_fn=_Session.reset, baseline_sha256=_SHA, vuln_class="access_control")
    assert shared.usable and shared.execution_isolation == "shared" and factory.call_count == 2


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_redirect_destination_is_part_of_digest(scheme: Literal["http", "https"]) -> None:
    def digest(location: str, code: int = 302) -> str:
        return ep.normalized_observation_digest(_obs(b"", code, scheme, lOcAtIoN=location))

    assert digest("/home") != digest("/login")
    assert digest("/home?token=123") == digest("/home?token=456")
    assert digest("/home", 200) == digest("/login", 200)


@pytest.mark.parametrize("mode", ["qa", "repair"])
def test_timeout_cannot_reuse_submission(
    tmp_path: Path, baseline_case: PipelineCaseSpec, mode: Literal["qa", "repair"],
) -> None:
    agents = _Harness()
    phase0 = pipeline.run_phase0_baseline(baseline_case, tmp_path / "initial", session_factory=agents.session_factory)
    state = tmp_path / "round/mcp_state"
    state.mkdir(parents=True)
    paths = [state / name for name in ("submission.json", "qa_submission.json")]
    for path in paths:
        path.write_text("{}")

    def timeout(*args: object) -> NoReturn:
        assert not any(path.exists() for path in paths)
        raise subprocess.TimeoutExpired("cli", 1)

    code, _, _ = pipeline._run_agent(baseline_case, phase0, state.parent, pipeline.CliAgentConfig(),
                                     timeout, mode=mode, artifact_kind="elf", prompt="")
    assert code == -1 and not any(path.exists() for path in paths)


def test_extension_mcp_cli_and_frame_budget(tmp_path: Path) -> None:
    web = tmp_path / "web"
    web.mkdir()
    target, state = tmp_path / "target.conf", tmp_path / "state"
    target.write_text("setting=true\n")
    source = _TYPICAL + _SECOND + _INVALID
    parent = _frozen(tmp_path, source)
    args = [sys.executable, "-m", mcp.__name__, "--mode", "qa", "--no-require-full-roles", "--target-binary", str(target),
            "--webroot-dir", str(web), "--state-dir", str(state), "--extension-parent-suite",
            str(tmp_path / "parent/frozen_suite.json")]
    tools = mcp.RepairTools(state, target, web, mode="qa", extension_parent_suite=parent)
    schema = tools.active_tools()["submit_ep_suite"][1]
    limit = schema["properties"]["source"]["maxLength"]
    assert 6 * limit + 6 * 4096 + 1024 < mcp._MAX_FRAME
    manifest = state / "qa_submission.json"

    def submit(text: str) -> dict[str, Any]:
        params = dict(name="submit_ep_suite", arguments=dict(source=text, summary="qa"))
        request = json.dumps(dict(jsonrpc="2.0", id=1, method="tools/call", params=params)) + "\n"
        result = subprocess.run(args, input=request, text=True, capture_output=True, timeout=10, check=True)
        return json.loads(result.stdout)["result"]["structuredContent"]

    assert not submit(source.replace("/restricted", "/other") + _EXTRA)["submitted"]
    assert not submit(source + _EXTRA + "#" + "é" * (limit // 2))["submitted"]
    assert not manifest.exists()
    complete = source + _EXTRA + "#"
    reply = submit(complete.ljust(limit, '"'))
    assert reply["submitted"] and reply["holdout_case_ids"] == ["second"]
    assert reply["dev_case_ids"] == ["normal", "rejection", "test_extra"]
    assert _json(manifest)["dev_case_ids"] == reply["dev_case_ids"]
    assert _json(manifest)["dev_extension"] == reply["dev_extension"] == {
        "parent_suite_sha256": parent.suite_sha256, "original_case_count": 3,
        "appended_dev_case_ids": ["test_extra"],
    }
    with pytest.raises(ValueError):
        mcp.RepairTools(state, target, web, mode="text_repair", extension_parent_suite=parent)


def test_cli_and_pipeline_option_validation(tmp_path: Path, baseline_case: PipelineCaseSpec) -> None:
    bad = (0, -1, True, "4", float("nan"), float("inf"), -float("inf"))
    for name in ("cli_timeout_seconds", "ghidra_timeout_seconds", "max_turns", "qa_max_turns",
                 "max_rounds", "qa_max_rounds"):
        for value in bad + (() if "timeout" in name else (1.5,)):
            with pytest.raises(ValueError):
                pipeline.CliAgentConfig(**{name: value})
    frozen = _freeze(tmp_path)
    for value in bad[1:]:
        with pytest.raises(ValueError):
            replace(baseline_case, idle_nvram_sample_seconds=value)
        with pytest.raises(ValueError):
            ep.calibrate_baseline(frozen, _Session(), baseline_sha256=_SHA, vuln_class="access_control",
                                  idle_nvram_sample_seconds=value)
    for name in ("require_persistent_nvram_check", "enable_causal_redeploy", "require_baseline_usable",
                 "enable_phase0b_qa", "qa_require_full_roles", "strict_sealed_holdout", "enable_phase0r_rehost",
                 "require_execution_witness", "enable_qa_witness_extension"):
        with pytest.raises(TypeError):
            replace(baseline_case, **{name: 1})


def test_prompts_respect_registered_tools(baseline_case: PipelineCaseSpec) -> None:
    for kind, tool in (("general_elf", "apply_custom_elf_patch"), ("config", "propose_text_patch")):
        text = pipeline.build_phase1_prompt(baseline_case, "", round_index=1, artifact_kind=kind)
        assert tool in text and "submit_candidate" in text
        for unavailable in ("compile_and_implant", "emit_reference_primitive", "list_call_sites", "find_xrefs"):
            assert unavailable not in text


def test_sampling_requires_independent_and_comparable_pairs(tmp_path: Path) -> None:
    frozen = _freeze(tmp_path)
    shared = ep.calibrate_baseline(frozen, _Drift(_ONE), baseline_sha256=_SHA, vuln_class="access_control",
                                   idle_nvram_sample_seconds=0)
    assert not shared.nvram_volatility_policy.changed_keys
    assert shared.idle_nvram_sample_status == "degraded"
    with pytest.raises(ValueError):
        replace(shared, nvram_volatility_policy=NvramVolatilityPolicy(("uptime",)))

    class Unavailable(_Drift):
        def snapshot_nvram(self) -> NvramSnapshot:
            snapshot = super().snapshot_nvram()
            return replace(_EMPTY, complete=False) if self.calls == 1 else snapshot

    sample = ep.calibrate_baseline(frozen, session_factory=lambda: Unavailable(_ONE), baseline_sha256=_SHA,
                                   vuln_class="access_control", idle_nvram_sample_seconds=0,
                                   dest_dir=tmp_path / "incomplete")
    assert sample.idle_nvram_sample_status == "degraded" and not sample.nvram_volatility_policy.changed_keys

    reused = _Drift(_ONE)
    duplicate = ep.calibrate_baseline(frozen, session_factory=lambda: reused, baseline_sha256=_SHA,
                                      vuln_class="access_control", idle_nvram_sample_seconds=0,
                                      dest_dir=tmp_path / "duplicate")
    assert duplicate.idle_nvram_sample_status == "degraded" and not duplicate.nvram_volatility_policy.changed_keys


def test_partition_signal_boundaries_and_legacy_redirect_digest(tmp_path: Path) -> None:
    source = _TYPICAL + _BOUNDARY + _INVALID
    parent = _frozen(tmp_path, source)
    baseline = ep.calibrate_baseline(parent, _Session(), baseline_sha256=_SHA, vuln_class="access_control")
    child = _frozen(tmp_path, source + _EXTRA, parent)
    record = ep.calibrate_appended_dev_cases(baseline, child, ("test_extra",), session_factory=_Session,
                                             dest_dir=tmp_path)
    ref = record.valid_baselines["normal"]
    data = ref.to_dict()
    del data["digest_version"]
    redirect = _obs(b"", 302, Location="/login")
    data["runs"][0]["execution"]["observations"] = [redirect.to_dict()]
    other = _obs(b"", 302, Location="/dashboard")
    data["runs"][1]["execution"]["observations"] = [other.to_dict()]
    loaded = ep.ValidCaseBaseline.from_dict(data)
    assert loaded.digest_version == 2 and not loaded.stable
    assert loaded.runs[0].normalized_digests == loaded.normalized_digests
    assert loaded.runs[1].normalized_digests == (ep.normalized_observation_digest(other),)
    with pytest.raises(ValueError):
        ep.validate_calibration(replace(record, valid_baselines={**record.valid_baselines, "normal": loaded}),
                                require_full_roles=False)
    assert loaded.normalized_digests == (loaded.normalized_digest,) == (ep.normalized_observation_digest(redirect),)

    signals = {"normal": "SIGBUS", "test_extra": "SIGSEGV", "edge": "SIGILL"}
    refs = {}
    for key, signal in signals.items():
        live = replace(_LIVE, serial_crash_signals=(signal,), service_alive_after=False)
        original = record.valid_baselines[key]
        refs[key] = replace(original, runs=tuple(replace(run, liveness=live) for run in original.runs))
    record = replace(record, valid_baselines=refs, baseline_normal_serial_signals=("SIGABRT",))
    all_signals = (*signals.values(), "SIGABRT")
    candidate = replace(_LIVE, serial_crash_signals=all_signals, service_alive_after=False)
    runs = {case: replace(ref.runs[0], liveness=candidate) for case in child.inventory.cases}
    _, normal, safety, _ = ep._trial_records(record, runs)
    for trial in [*normal, *safety]:
        ignored = {"SIGBUS", "SIGILL"} if trial.case_id == "edge" else {signals.get(trial.case_id, "SIGBUS")}
        assert set(trial.liveness.serial_crash_signals) == set(all_signals) - ignored


def test_filesystem_reproduction_requires_known_absence(tmp_path: Path) -> None:
    baseline = ep.calibrate_baseline(_freeze(tmp_path), _Session(), baseline_sha256=_SHA, vuln_class="access_control")
    run = replace(baseline.valid_baselines["normal"].runs[0], marker=observation("/tmp/test"))
    absent = MarkerObservation(True, True, False, {"/tmp/test": {"present": False, "size": None}})
    for kind in ("command_injection", "unrestricted_command"):
        assert ep._reproduced(replace(run, marker_before=absent), kind)
        for before in (None, MarkerObservation(False, False, False, {}), replace(absent, complete=False), run.marker):
            assert not ep._reproduced(replace(run, marker_before=before), kind)


def test_witness_marker_preconditions_and_recurring_signals(tmp_path: Path) -> None:
    twin = tmp_path / "twin"
    twin.write_bytes(b"twin")
    complete = observation(A.hit_marker, A.allow_marker)

    def measure(pre: object, signal: str = "SIGBUS", kind: str = "access_control") -> ExecutionWitnessReport:
        session = Mock()
        session.replace_target_and_reboot.return_value = None
        session.check_markers.side_effect = (pre, complete)
        session.serial_crash_signals.return_value = [signal]
        callback = Mock(return_value=("normal",))
        report = run_execution_witness_session(
            session, "app", twin, (A,), callback, **HASHES,
            baseline_normal_serial_signals=(signal,), vuln_class=kind)
        if pre != observation():
            callback.assert_not_called()
            assert not report.executed_case_ids and session.check_markers.call_count == 1
        return report

    assert measure(observation()).passed
    assert measure(observation(), kind="buffer_overflow").fail_tags == ("FAIL_FUNCTIONAL",)
    assert measure(observation(), "Kernel panic").fail_tags == ("FAIL_FUNCTIONAL",)
    for bad in (None, MarkerObservation(False, False, False, {}), observation(A.hit_marker, complete=False)):
        assert measure(bad).fail_tags == ("FAIL_INFRA",)
    stale = measure(complete)
    assert stale.fail_tags == ("FAIL_EVIDENCE",)
    assert stale.reasons == ("Marker path pre-populated before valid workload",)


def test_witness_report_validation_and_mixed_verdict() -> None:
    report = judge({"dev": observation(A.hit_marker, complete=False)}, signals=("SIGILL",))
    assert report.fail_tags == ("FAIL_INFRA", "FAIL_FUNCTIONAL")
    data = report.to_dict()
    del data["fail_tags"]
    assert ExecutionWitnessReport.from_dict(data).fail_tags == ("FAIL_INFRA", "FAIL_FUNCTIONAL")
    mixed = judge({"dev": observation(A.hit_marker)}, (A, B))
    legacy = mixed.to_dict()
    del legacy["fail_tags"]
    migrated = ExecutionWitnessReport.from_dict(legacy)
    assert migrated.fail_tag == "FAIL_EVIDENCE" and migrated.fail_tags == ("FAIL_EVIDENCE", "FAIL_FUNCTIONAL")
    with pytest.raises(ValueError):
        replace(mixed, fail_tags=("FAIL_FUNCTIONAL",))
    for record in (A, report.sites[0]):
        with pytest.raises(ValueError):
            replace(record, site_vaddr=3)
    for change in ({"reasons": ()}, {"fail_tags": ("FAIL_FUNCTIONAL",)}, {"unexercised_sites": (A.site_vaddr,)}):
        with pytest.raises(ValueError):
            replace(report, **change)
    for change in ({"mode": "leaf"}, {"hit_path": "other"}, {"allow_path": "other"}):
        with pytest.raises(ValueError):
            combine(report, replace(report, sites=(replace(report.sites[0], **change),)))
    check = phase2.CheckResult("check", True, None, (), {})
    local = phase2.LocalPreservationVerdict(True, None, HASHES["baseline_sha256"], HASHES["candidate_sha256"], (), ())
    verdict = phase2.adjudicate_binary_verdict(**HASHES, structural_ok=True, check1=check, check2=check,
                                              check3=local, execution_witness=report)
    assert verdict.fail_tags == report.fail_tags
    causal = phase2.CausalRedeployRecord(True, False, True, False, True, False, False)
    verdict = phase2.adjudicate_binary_verdict(**HASHES, structural_ok=True, check1=check, check2=check,
                                              check3=local, causal_redeploy=causal)
    assert verdict.fail_tags == ("FAIL_EVIDENCE", "FAIL_SAFETY", "FAIL_FUNCTIONAL")


def test_malformed_submission_and_cli_sequences(tmp_path: Path, valid_submission: SubmissionRecord) -> None:
    path = tmp_path / "submission.json"
    raw = {**valid_submission.to_dict(), "summary": "checked"}
    for invalid in ("{", "[]", "{}", json.dumps({**raw, "candidate_path": 1}),
                    json.dumps({**raw, "covered_sites": "4"}), json.dumps({**raw, "candidate_sha256": "bad"})):
        path.write_text(invalid)
        assert pipeline._load_submission(tmp_path) is None
    path.write_text(json.dumps(raw))
    assert pipeline._load_submission(tmp_path) == replace(valid_submission, summary="checked")
    sites = (0x1002, 0x401001, 0x100000004)
    path.write_text(json.dumps({**raw, "covered_sites": sites}))
    assert pipeline._load_submission(tmp_path) == replace(valid_submission, summary="checked", covered_sites=sites)
    for field in ("candidate_id", "candidate_path", "candidate_sha256", "patch_record_path",
                  "c_sources_path", "artifact_kind", "summary", "rationale"):
        path.write_text(json.dumps({**raw, field: "bad\ud800"}))
        assert pipeline._load_submission(tmp_path) is None
    for name in ("extra_cli_args", "disallowed_tools"):
        for value in ("abc", [""], [" "], [3], None):
            with pytest.raises(ValueError):
                pipeline.CliAgentConfig(**{name: value})


def test_nvram_reenumerates_files_and_does_not_call_md5(tmp_path: Path) -> None:
    from repair_tool.firmware.runtimes import firmae_telemetry as telemetry

    script = telemetry._NVRAM
    assert max(map(len, script.encode("ascii").splitlines())) <= 72
    assert telemetry.EMPTY_DIGEST["md5"] == "d41d8cd98f00b204e9800998ecf8427e"
    guest = tmp_path / "libnvram"
    guest.mkdir()
    (guest / "existing").write_text("fixture")
    script = script.replace("/firmadyne/", "./").replace("/proc/mounts", "/dev/null")
    script = script.replace('$BB sha256sum "$@"', 'touch "$d"/late; echo hash')
    result = subprocess.run(["/bin/sh"], input=script, cwd=tmp_path, text=True, capture_output=True, timeout=5)
    assert (guest / "late").exists() and "__V3_NVRAM_END__" not in result.stdout


@pytest.mark.parametrize("fault", ["skipped", "duplicate", "ids", "path", "missing_artifact", "bad_digest"])
def test_witness_binds_callback_sites_and_sources(
    tmp_path: Path, baseline_case: PipelineCaseSpec, valid_submission: SubmissionRecord,
    monkeypatch: pytest.MonkeyPatch, fault: str,
) -> None:
    import hashlib

    agents = _Harness()
    spec = replace(baseline_case, require_execution_witness=True, enable_causal_redeploy=False)
    phase0 = pipeline.run_phase0_baseline(spec, tmp_path / "initial", session_factory=agents.session_factory)
    artifact = {"site": A.site_vaddr, "input_source_sha256": hashlib.sha256(b"code").hexdigest()}
    if fault == "bad_digest":
        artifact["input_source_sha256"] = _SHA
    valid_submission.patch_record_path.write_text(json.dumps({
        "implants": [{"site": A.site_vaddr, "mode": A.mode}],
        "artifacts": [] if fault == "missing_artifact" else [artifact],
    }))
    assert valid_submission.c_sources_path
    valid_submission.c_sources_path.write_text(json.dumps({str(A.site_vaddr): "code"}))
    twin = {"twin_path": valid_submission.candidate_path, "twin_sha256": _SHA, "specs": (A,)}
    monkeypatch.setattr(phase2, "build_execution_witness_twin", Mock(return_value=twin))

    def runner(session: Any, target: str, binary: Path, specs: tuple, callback: Any, **kwargs: Any) -> ExecutionWitnessReport:
        ids = ("first", "second")
        if fault != "skipped":
            assert callback(session) == ids
        if fault == "duplicate":
            callback(session)
        report = adjudicate_execution_witness(
            candidate_sha256=kwargs["candidate_sha256"], baseline_sha256=kwargs["baseline_sha256"],
            twin_sha256=_SHA, specs=specs, per_case_markers={"batch": observation(A.hit_marker, A.allow_marker)})
        sites = (replace(report.sites[0], hit_path="other"),) if fault == "path" else report.sites
        return replace(report, sites=sites, executed_case_ids=ids[::-1] if fault == "ids" else ids)

    outcome = phase2.run_phase2_state_machine(
        spec, phase0, valid_submission, tmp_path / "verify", session_factory=agents.session_factory,
        witness_runner=runner)
    assert outcome.verdict.fail_tags == ("FAIL_EVIDENCE",), outcome.verdict.reasons
    assert not outcome.holdout_started


def test_witness_missing_trial_retains_regression(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    collect = phase2.collect_candidate_trials

    def partial(record: ep.CalibratedBaselineRecord, guest: _TrackedGuest, **kwargs: Any) -> tuple:
        inventory, normal, safety, details = collect(record, guest, **kwargs)
        if guest.name == "sandbox_witness":
            normal = [replace(normal[0], candidate_postcondition_ok=False)]
        return inventory, normal, safety, details

    monkeypatch.setattr(phase2, "collect_candidate_trials", partial)
    result = _Harness("pass").run(spec, tmp_path)
    assert result.fail_tags == ("FAIL_INFRA", "FAIL_FUNCTIONAL")
    assert not (tmp_path / "round_01/phase2_retry").exists()
    assert _trials(tmp_path)["execution_witness"]["fail_tags"] == list(result.fail_tags)


def test_extension_with_reset_preserves_batches_on_next_round(tmp_path: Path, spec: PipelineCaseSpec) -> None:
    from test_pr_q3a_execution_witness import require_target

    require_target("arm32le")
    agents = _Harness("missing", "reject", "missing", "pass")
    resets: list[tuple[str, ...]] = []

    def reset(guest: _TrackedGuest) -> None:
        if guest.name == "sandbox_phase2":
            resets.append(tuple(path for _, path in guest.requests))

    result = pipeline.run_end_to_end_pipeline(
        spec, tmp_path, pipeline.CliAgentConfig(max_rounds=2), session_factory=agents.session_factory,
        cli_runner=agents, reset_state_fn=reset)
    assert result.verdict == "PASS" and result.rounds_used == 2
    assert agents.paths("sandbox_witness_extended") == [_EXTRA_PATH] * 2
    assert agents.paths("sandbox_witness") == _DEV * 2
    assert tuple([*_DEV, "/alternate", "/trigger"]) in resets


@pytest.mark.parametrize("shared", [True, False])
def test_non_strict_dev_failure_and_holdout_boundary(
    tmp_path: Path, spec: PipelineCaseSpec, shared: bool,
) -> None:
    from test_pr_q3a_execution_witness import require_target

    require_target("arm32le")
    agents = _Harness()
    agents.fail_dev = True
    result = pipeline.run_end_to_end_pipeline(
        replace(spec, strict_sealed_holdout=False), tmp_path, pipeline.CliAgentConfig(max_rounds=1),
        session_factory=agents.session_factory, cli_runner=agents, reset_state_fn=(lambda _: None) if shared else None)
    assert result.fail_tag == "FAIL_FUNCTIONAL"
    assert not _trials(tmp_path)["holdout_started"] and "/private" not in agents.paths("sandbox_phase2")
    assert not agents.paths("sandbox_witness") and not agents.paths("sandbox_holdout")


@pytest.mark.parametrize("error", [AssertionError("callback"), AttributeError("callback")])
def test_callback_preserves_partial_trials_and_dev_tags(
    tmp_path: Path, baseline_case: PipelineCaseSpec, valid_submission: SubmissionRecord,
    error: AssertionError | AttributeError,
) -> None:
    agents = _Harness()
    phase0 = pipeline.run_phase0_baseline(baseline_case, tmp_path / "initial", session_factory=agents.session_factory)
    directory = tmp_path / "verify"
    guest = Mock()
    guest.replace_target_and_reboot.return_value = {"live_verified": True, "sha256": valid_submission.candidate_sha256}
    guest.snapshot_nvram.return_value = _EMPTY
    guest.check_service_alive.return_value = _LIVE
    guest.deliver_http.return_value = _obs(status=500).to_http_observation()
    guest.close.side_effect = error
    outcome = phase2.run_phase2_state_machine(
        baseline_case, phase0, valid_submission, directory, session_factory=lambda *_: guest)
    assert "FAIL_FUNCTIONAL" in outcome.verdict.fail_tags and "FAIL_INFRA" in outcome.verdict.fail_tags
    assert _json(directory / "verdict.json") == outcome.verdict.to_dict()
    assert len(_json(directory / "phase2_trials.json")["normal_trials"]) == 2


@pytest.mark.parametrize("stage,status", [
    ("calibration", "failed"), ("extended_dev", "extended_dev_failed"), ("complete", "accepted")])
def test_extension_records_decisive_stage(tmp_path: Path, spec: PipelineCaseSpec, stage: str, status: str) -> None:
    from test_pr_q3b_phase2_state_machine import _EXTENDED

    source = _EXTENDED.replace("expect_status_in([200])", "expect_status_in([404])") if stage == "calibration" else _EXTENDED
    agents = _Harness("missing", "pass", extension=source)
    agents.reject_extra = stage == "extended_dev"
    agents.run(spec, tmp_path)
    info = _trials(tmp_path)["qa_extension"]
    assert (info["stage"], info["status"]) == (stage, status)
    if stage == "calibration":
        assert "extra:" in info["error"]


@pytest.mark.parametrize("witness", [True, False])
def test_shared_non_strict_pass_opens_holdout_after_dev(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch, witness: bool,
) -> None:
    from test_pr_q3a_execution_witness import require_target

    require_target("arm32le")
    agents = _Harness("pass")
    deliver = _TrackedGuest.deliver_http
    opened: list[bool] = []

    def observe(guest: _TrackedGuest, method: str, path: str, **kwargs: Any) -> HttpObservation:
        if path == "/private" and guest.name == "sandbox_phase2":
            opened.append(_trials(tmp_path)["holdout_started"])
            return _obs(b"ok" * 64).to_http_observation()
        return deliver(guest, method, path, **kwargs)

    monkeypatch.setattr(_TrackedGuest, "deliver_http", observe)
    result = pipeline.run_end_to_end_pipeline(
        replace(spec, strict_sealed_holdout=False, require_execution_witness=witness),
        tmp_path, pipeline.CliAgentConfig(max_rounds=1),
        session_factory=agents.session_factory, cli_runner=agents, reset_state_fn=lambda _: None)
    assert result.verdict == "PASS" and _trials(tmp_path)["holdout_started"]
    if not witness:
        assert opened == [True] and not agents.paths("sandbox_holdout")
        return
    assert not opened
    assert [g.name for g in agents.phase2_guests()] == ["sandbox_phase2", "sandbox_witness", "sandbox_holdout"]
    assert "/private" not in agents.paths("sandbox_phase2")
    assert agents.paths("sandbox_holdout")[0] == "/private"  # Guest checks the persisted flag at dispatch.


@pytest.mark.parametrize("failure", ["pre", "close", "callback"])
def test_witness_keeps_decisive_evidence(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    agents = _Harness("reject")
    if failure == "pre":
        monkeypatch.setattr(_TrackedGuest, "check_markers", Mock(return_value=observation("/stale")))
    elif failure == "close":
        close = _TrackedGuest.close

        def cleanup(guest: _TrackedGuest) -> None:
            close(guest)
            if guest.name == "sandbox_witness":
                raise OSError("cleanup interrupted")

        monkeypatch.setattr(_TrackedGuest, "close", cleanup)
    else:
        collect = phase2.collect_candidate_trials

        def missing(
            record: ep.CalibratedBaselineRecord, guest: _TrackedGuest, **kwargs: Any,
        ) -> tuple[ep.ExpectedTestInventory, list[ep.NormalTrialRecord], list[ep.SafetyTrialRecord], dict[str, Any]]:
            if guest.name == "sandbox_witness":
                guest.serial_crash_signals = Mock(return_value=["SIGBUS"])
                inventory, _, safety, details = collect(record, guest, **kwargs)
                return inventory, [], safety, details
            return collect(record, guest, **kwargs)

        monkeypatch.setattr(phase2, "collect_candidate_trials", missing)
    result = agents.run(spec, tmp_path)
    report = _trials(tmp_path)["execution_witness"]
    assert not _trials(tmp_path)["holdout_started"]
    if failure == "pre":
        assert result.fail_tags == ("FAIL_EVIDENCE",) and not agents.paths("sandbox_witness")
        assert report["reasons"] == ["Marker path pre-populated before valid workload"]
    else:
        assert result.fail_tags == ("FAIL_INFRA", "FAIL_FUNCTIONAL")
        assert ("cleanup interrupted" if failure == "close" else "SIGBUS") in str(report["reasons"])
        if failure == "close":
            assert report["rejected_sites"]


def test_partial_worker_failure_keeps_observations_and_health(tmp_path: Path) -> None:
    frozen = _freeze(tmp_path)
    baseline = ep.calibrate_baseline(frozen, _Session(), baseline_sha256=_SHA, vuln_class="access_control")
    run = baseline.valid_baselines["normal"].runs[0]
    dead = replace(_LIVE, serial_crash_signals=("SIGILL",), service_alive_after=False)
    for exchanges in (run.execution.observations, ()):
        execution = replace(run.execution, error="worker interrupted", observations=exchanges)
        partial = replace(run, execution=execution, liveness=dead, marker=observation("/flag"),
                          normalized_digests=run.normalized_digests if exchanges else ())
        inv, normal, safety, details = ep._trial_records(baseline, dict.fromkeys(frozen.inventory.cases, partial))
        assert details["normal"]["execution"]["error"] == execution.error
        assert normal[0].candidate_postcondition_ok is safety[0].policy_satisfied is False
        assert safety[0].marker == partial.marker and normal[0].liveness == safety[0].liveness == dead
        assert safety[0].http.receive == ("complete" if exchanges else "worker_error")
        assert check2(inv, normal).details["fail_tags"] == ("FAIL_INFRA", "FAIL_FUNCTIONAL")
        assert set(check1(inv, safety, vuln_class="access_control").details["fail_tags"]) == {
            "FAIL_SAFETY", "FAIL_INFRA"}
    marked = replace(partial, liveness=_LIVE)
    _, _, safety, _ = ep._trial_records(baseline, dict.fromkeys(frozen.inventory.cases, marked))
    assert safety[0].marker and safety[0].marker.any_present


def test_response_marker_absence_requires_usable_exchange() -> None:
    case = ep.CaseSpec("s", "invalid_repro", response_marker_substrings=("flag",))
    for obs in (_obs(status=503), _obs(b"flag", 503, "https"), _obs(b"", scheme="tcp"),
                _obs(b"", scheme="udp"), replace(_obs(), status_code=None), replace(_obs(), timed_out=True)):
        for marker in (combine_markers(None, obs.to_http_observation(), ("flag",)), ep._markers(None, case, obs)):
            assert marker and marker.complete == (obs.status_code == 503)
            assert marker.any_present == ("flag" in obs.response_text)


def test_strict_redirect_denial_and_live_location() -> None:
    base = _obs(b"", 302).to_http_observation()
    inv = ep.ExpectedTestInventory(("s",), ("n",), "independent", False)
    trial = ep.SafetyTrialRecord("s", None, base, None, _LIVE, _EMPTY, _EMPTY, True, expected_policy_denied=True)
    assert not check1(inv, [trial], vuln_class="access_control").passed
    assert not ep._denied(_obs(b"", 302))
    for mode in ("live", "ep"):
        strict = replace(inv, evidence_mode=mode)
        for policy in (None, True):
            assert check1(strict, [replace(trial, policy_satisfied=policy)],
                          vuln_class="access_control").fail_tag == "FAIL_SAFETY"
    original = replace(base, headers={"Location": "/home?token=123"})
    for path, passed in (("/home?token=456", True), ("/login", False), ("/home?id=1", False)):
        normal = ep.NormalTrialRecord("n", original, replace(base, headers={"lOcAtIoN": path}), _LIVE)
        result = check2(replace(inv, evidence_mode="live"), [normal])
        assert result.fail_tag == (None if passed else "FAIL_FUNCTIONAL")


@pytest.mark.parametrize("status,location,offline,tag", [
    (302, "/dashboard", False, "FAIL_SAFETY"), (503, "", False, "FAIL_SAFETY"),
    (200, "", False, "FAIL_SAFETY"), (403, "", True, "FAIL_INFRA"), (302, "/login", False, None),
])
def test_legacy_causal_candidate_requires_live_safety(
    tmp_path: Path, baseline_case: PipelineCaseSpec, valid_submission: SubmissionRecord,
    status: int, location: str, offline: bool, tag: str | None,
) -> None:
    spec = replace(baseline_case, vuln_class="access_control", marker_paths=("/flag",))
    guest = Mock()
    guest.snapshot_nvram.return_value = _EMPTY
    guest.check_service_alive.return_value = _LIVE
    guest.serial_crash_signals.return_value = []
    base = pipeline.run_phase0_baseline(baseline_case, tmp_path / "initial", session_factory=_Harness().session_factory)
    guest.rollback_and_reboot.return_value = {"live_verified": True, "sha256": base.baseline_sha256}
    guest.replace_target_and_reboot.return_value = {"live_verified": True, "sha256": valid_submission.candidate_sha256}
    guest.check_markers.side_effect = [observation(), observation(),
                                       MarkerObservation(False, False, False, {}) if offline else observation()]
    denied = _obs(status=403).to_http_observation()
    candidate = _obs(status=status, Location=location).to_http_observation()
    guest.deliver_http.side_effect = [*base.baseline_normal_observations.values(), denied,
                                     _obs().to_http_observation(), candidate]
    verdict = phase2.run_phase2_independent_verify(
        spec, base, valid_submission, tmp_path / "verify", session_factory=lambda *_: guest)
    causal = verdict.checks["causal_redeploy"]
    assert causal.fail_tag == tag and causal.details["redeploy_fault_blocked"] is (tag is None)
    assert causal.details["rollback_fault_reproduced"]


def test_tcp_exchange_bytes_encoding_and_worker_stderr_tail(tmp_path: Path) -> None:
    source = """
from repair_tool.firmware.ep_suite import case, TargetClient

@case("valid_typical")
def tcp_bytes_ok(client: TargetClient) -> None:
    client.tcp_exchange(23, [
        {"op": "recv_until", "delim": b"login:", "timeout_seconds": 5.0},
        {"op": "send", "data": b"guest\\r\\n"},
    ], timeout=10.0)
    client.expect_body_contains("login:")

@case("invalid_repro")
def worker_raises(client: TargetClient) -> None:
    raise RuntimeError("boom_detail_xyz")
"""
    source_path = tmp_path / "tcp_suite.py"
    source_path.write_text(source, encoding="utf-8")
    frozen = freeze_suite(source_path, tmp_path / "tcp_frozen", require_full_roles=False)
    received: list[list[dict[str, Any]]] = []

    class _TcpGuest:
        def deliver_tcp_exchange(self, port: int, steps: list[dict[str, Any]], *, timeout_seconds: float):
            assert port == 23 and timeout_seconds > 0
            received.append(steps)
            return _obs(b"login: ok", scheme="tcp")

    ok = ep.execute_case_isolated(frozen, frozen.inventory.cases[0], _TcpGuest())
    assert ok.error is None and len(received) == 1
    assert received[0][0]["delim_b64"] == "bG9naW46" and "delim" not in received[0][0]
    assert received[0][1]["data_b64"] == "Z3Vlc3QNCg==" and "data" not in received[0][1]

    crashed = ep.execute_case_isolated(frozen, frozen.inventory.cases[1], _TcpGuest())
    assert crashed.error is not None
    assert "Worker exited or exceeded the message limit" in crashed.error
    assert "boom_detail_xyz" in crashed.error


def test_round5_p1_and_p2_hardening(
    tmp_path: Path, spec: PipelineCaseSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from repair_tool.firmware.response_normalization import normalized_location
    from repair_tool.firmware.ep_suite import TargetClient
    from test_pr_q3a_execution_witness import require_target

    # 1. Structural redirect location preserves business path across matrix params
    assert normalized_location({"Location": "/p;sid=123/dashboard"}) == "/p;sid=<token>/dashboard"
    assert normalized_location({"Location": "/p;sid=456/login"}) == "/p;sid=<token>/login"
    assert normalized_location({"Location": "/p;sid=123/dashboard"}) != normalized_location(
        {"Location": "/p;sid=456/login"})
    assert normalized_location({"Location": "/p;sid=123/dashboard"}) == normalized_location(
        {"Location": "/p;sid=999/dashboard"})
    assert normalized_location({"Location": "/home?id=deadbeef&x=1"}) == "/home?id=<token>&x=1"
    # Malformed IPv6 URL never raises ValueError, and leading slashes are preserved literally
    assert normalized_location({"Location": "http://[bad"}) == "http://[bad"
    assert normalized_location({"Location": "///portal.example/dashboard"}) == "///portal.example/dashboard"
    assert normalized_location({"Location": "///portal.example/dashboard"}) != normalized_location(
        {"Location": "/portal.example/dashboard"})
    assert normalized_location({"Location": "//evil.example/dashboard?token=abc"}) == "//evil.example/dashboard?token=<token>"

    # 2. Duplicate data/data_b64 rejected locally even for str values
    client = TargetClient("target", lambda op, data: {})
    with pytest.raises(ValueError, match="Specify only one"):
        client.tcp_exchange(23, [{"op": "send", "data": "hi", "data_b64": "aGk="}])

    # 3. Modern witness report rejects Serial crash signal without FAIL_FUNCTIONAL
    with pytest.raises(ValueError, match="Inconsistent witness failure tags"):
        ExecutionWitnessReport(
            _SHA, _SHA, _SHA, False, "FAIL_INFRA", (), (), (),
            ("Serial crash signal SIGSEGV",), ("t",), fail_tags=("FAIL_INFRA",))

    # 4. Canonicalized sandbox_dir reuse degrades volatility sampling
    base_dir = tmp_path / "sb"
    base_dir.mkdir()
    dirs = [str(base_dir), str(base_dir / "." / ".." / "sb")]
    parent = _frozen(tmp_path, _TYPICAL + _INVALID)
    idx = 0

    class _DriftAlias(_Session):
        def __init__(self, sandbox: str) -> None:
            super().__init__()
            self.sandbox_dir = sandbox
            self._tick = 0

        def snapshot_nvram(self) -> NvramSnapshot:
            self._tick += 1
            return NvramSnapshot(True, True, "ext4", "persistent_disk", False,
                                 {"uptime": NvramEntry(1, "sha256", f"{self._tick:064x}")}, {})

    def factory() -> _DriftAlias:
        nonlocal idx
        s = _DriftAlias(dirs[idx % 2])
        idx += 1
        return s

    cal = ep.calibrate_baseline(
        parent, session_factory=factory, baseline_sha256=_SHA, vuln_class="access_control",
        idle_nvram_sample_seconds=0.0, dest_dir=tmp_path / "alias_cal")
    assert cal.idle_nvram_sample_status == "degraded"
    assert cal.nvram_volatility_policy.changed_keys == ()

    # 5. Holdout session.close() error never erases an observed Holdout functional failure
    require_target("arm32le")
    agents = _Harness("pass")
    agents.reject_holdout = True
    orig_close = _TrackedGuest.close

    def bad_close(guest: _TrackedGuest) -> None:
        orig_close(guest)
        if guest.name == "sandbox_holdout":
            raise OSError("holdout close failed")

    monkeypatch.setattr(_TrackedGuest, "close", bad_close)
    result = pipeline.run_end_to_end_pipeline(
        replace(spec, strict_sealed_holdout=False), tmp_path / "holdout_close",
        pipeline.CliAgentConfig(max_rounds=1), session_factory=agents.session_factory, cli_runner=agents)
    assert result.verdict == "FAIL"
    assert result.fail_tags == ("FAIL_INFRA", "FAIL_FUNCTIONAL")
    assert not (tmp_path / "holdout_close/round_01/phase2_retry").exists()


def test_midbatch_reset_error_preserves_completed_trial_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace as NS
    from unittest.mock import patch

    obs = _obs(b"ok", 200)
    digest = ep.normalized_observation_digest(obs)
    delta = ep.nvram_semantic_delta(_EMPTY, _EMPTY)
    good = ep._CaseRun(ep.CaseExecution((obs,), ()), _EMPTY, _EMPTY, delta, _LIVE, None, True, "", (digest,))
    base = ep.ValidCaseBaseline(obs, digest, _EMPTY, _EMPTY, True, True, (), (good, good), (digest,))

    (tmp_path / "base").touch()
    (tmp_path / "cand").touch()
    for kind in ("functional", "safety"):
        for part in ("original", "extended", "holdout"):
            if part == "extended" and kind == "safety":
                continue
            seen: list[str] = []

            class _G:
                def replace_target_and_reboot(self, *a: Any, **k: Any) -> dict[str, Any]:
                    return {"live_verified": True, "sha256": _SHA}

                def close(self) -> None:
                    pass

            def reset(_s: Any) -> None:
                if seen and seen[-1] == "fail":
                    raise OSError("midbatch reset boom")

            def execute(_f: Any, spec_c: Any, *a: Any, **k: Any) -> ep._CaseRun:
                seen.append(spec_c.case_id)
                if spec_c.case_id == "fail":
                    bad = replace(obs, status_code=200 if kind == "safety" else 403)
                    return replace(good, execution=ep.CaseExecution((bad,), ()))
                if spec_c.role == "invalid_repro":
                    return replace(good, execution=ep.CaseExecution((replace(obs, status_code=403),), ()))
                return good

            role: Literal["valid_typical", "invalid_repro"] = "valid_typical" if kind == "functional" else "invalid_repro"
            cases = [ep.CaseSpec("fail", role, holdout=(part == "holdout")),
                     ep.CaseSpec("next", role, holdout=(part == "holdout"))]
            if part != "original":
                cases.insert(0, ep.CaseSpec("first", "valid_typical"))
            ext = ("fail", "next") if part == "extended" else ()
            cases.append(ep.CaseSpec("control_safe", "invalid_repro"))
            if part == "original":
                cases.insert(0, ep.CaseSpec("control_normal", "valid_typical"))
            dev = tuple(c.case_id for c in cases if not c.holdout)
            held = tuple(c.case_id for c in cases if c.holdout)
            frozen = NS(inventory=NS(cases=cases, dev_case_ids=dev, holdout_case_ids=held), provenance="independent")
            cal = NS(
                usable=True, frozen_suite=frozen,
                valid_baselines={c.case_id: base for c in cases if c.role in ep.VALID_ROLES},
                nvram_volatility_policy=NvramVolatilityPolicy(), require_persistent_nvram_check=False,
                dev_extension_case_ids=ext, baseline_normal_serial_signals=(),
                vuln_class="access_control", execution_isolation="shared",
            )
            sp = NS(target_rel="t", ready_path="/", ready_port=80, ready_timeout=1, readiness_spec=lambda: None,
                    case_timeout_seconds=3, marker_paths=(), process_name="p", vuln_class="access_control",
                    enable_causal_redeploy=False, enable_independent_reviewer=False)
            state = phase2._Verification(
                sp, NS(baseline_sha256=_SHA, target_binary=tmp_path / "base"),
                NS(candidate_path=tmp_path / "cand", candidate_sha256=_SHA),
                tmp_path / f"mb_{part}_{kind}", lambda *a: _G(), cal, reset, None, None)
            state.skip_reason = "mock"
            state.local = phase2.LocalPreservationVerdict(True, None, _SHA, _SHA, (), ())
            state._check3_and_coverage = lambda: None
            with patch.object(phase2, "save_json"), patch.object(phase2, "_settle_after_ready"), \
                 patch.object(phase2, "sha", return_value=_SHA), patch.object(ep, "_run_case", execute):
                verdict = state.run().verdict
            expected = "FAIL_FUNCTIONAL" if kind == "functional" else "FAIL_SAFETY"
            assert verdict.fail_tags == ("FAIL_INFRA", expected), (part, kind, verdict.fail_tags)
