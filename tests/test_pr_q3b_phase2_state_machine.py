"""Exercise Phase 2 with real frozen suites, candidate builds and disposable fake guests."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from repair_tool.firmware import cli_patch_pipeline as pipeline
from repair_tool.firmware import phase2_verification as phase2
from repair_tool.firmware.custom_elf_patch import build_custom_elf_candidate
from repair_tool.firmware.ep_runner import (
    CalibratedBaselineRecord, calibrate_appended_dev_cases, calibrate_baseline,
)
from repair_tool.firmware.ep_suite import freeze_suite, verify_append_only_dev_extension
from repair_tool.firmware.execution_witness import run_execution_witness_session
from repair_tool.firmware.iotpatch_mcp import RepairTools
from repair_tool.firmware.local_preservation import LocalPreservationVerdict
from repair_tool.firmware.runtime_observations import MarkerObservation
from repair_tool.firmware.v3_verifier import CheckResult, adjudicate_binary_verdict
from repair_tool.storage import sha
from test_pr1_arch_implant_p0 import CANONICAL, _elf
from test_pr4_endpoint_coverage import A, B, freeze
from test_pr6_cli_pipeline import OK_HTTP, baseline_case
from test_pr8c2_phase0b_pipeline import _Agents, _BINARY, _Guest
from test_pr_q3a_execution_witness import A as SITE, HASHES, judge, observation, require_target


_SUITE = _BINARY.replace("/limit-91", "/private")
_EXTRA = '''
@case("valid_boundary", case_id="extra", holdout=False)
def more(client):
    client.http("GET", "/limit-91")
    client.expect_status_in([200])
    client.expect_body_contains("ok")
'''
_EXTENDED = _SUITE + _EXTRA
_DEV = ["/normal", "/related"]
_EXTRA_PATH = "/limit-91"


def _freeze(tmp_path, source, name="original", *, extension_of=None):
    path = tmp_path / f"{name}.py"
    path.write_text(source)
    return freeze_suite(path, tmp_path / name, extension_of=extension_of)


def _json(path):
    return json.loads(path.read_bytes())


class _TrackedGuest(_Guest):
    def __init__(self, owner, spec, sandbox):
        super().__init__(spec.firmae_config.image_path.read_bytes(), owner.narrow_sha)
        self.owner, self.sandbox = owner, sandbox
        self.deployments = []
        self.name = sandbox.name

    def replace_target_and_reboot(self, target, candidate, **kwargs):
        self.deployments.append(candidate)
        result = super().replace_target_and_reboot(target, candidate, **kwargs)
        if self.name == self.owner.bad_digest:
            result["sha256"] = "a" * 64
        return result

    def deliver_http(self, method, path, **kwargs):
        if path == "/private" and self._current_sha != self._baseline_sha:
            assert self.name == "sandbox_holdout"
            assert _json(self.sandbox.parent / "phase2_trials.json")["holdout_started"]
        result = super().deliver_http(method, path, **kwargs)
        if path == "/private" and self.name == "sandbox_holdout" and self.owner.reject_holdout:
            return replace(result, http_status=403)
        if path == _EXTRA_PATH and not self.owner.reject_extra:
            return replace(OK_HTTP, path=path)
        if path == "/normal" and self.owner.fail_dev and self.name == "sandbox_phase2":
            return replace(OK_HTTP, path=path, http_status=403)
        return result

    def check_markers(self, paths):
        assert self.name.startswith("sandbox_witness")
        if not self.requests:
            return observation()
        status = next(self.owner.statuses)
        if status == "infra":
            return MarkerObservation(False, False, False, {})
        present = set(paths)
        if status in ("missing", "reject"):
            present.remove(paths[-1])
        if status == "missing":
            present.remove(paths[-2])
        return observation(*present)

    def close(self):
        assert self.owner.active is self
        self.owner.active = None


class _Harness(_Agents):
    def __init__(self, *statuses, extension=_EXTENDED):
        super().__init__(_SUITE, extension)
        self.statuses = iter(statuses)
        self.active = None
        self.reject_extra = self.fail_dev = self.reject_holdout = False
        self.bad_digest = None

    def session_factory(self, spec, sandbox):
        assert self.active is None, "concurrent sessions"
        self.active = _TrackedGuest(self, spec, sandbox)
        self.guests.append(self.active)
        return self.active

    def phase2_guests(self):
        return [g for g in self.guests if g.sandbox.parent.name in ("phase2", "phase2_retry")]

    def paths(self, name):
        return [path for g in self.guests if g.name == name for _, path in g.requests]

    def run(self, spec, output, rounds=1, runner=None, *, ghidra_cache_dir=None):
        if spec.artifact_kind == "elf" or spec.firmae_config.image_path.read_bytes().startswith(b"\x7fELF"):
            require_target("arm32le")
        result = pipeline.run_end_to_end_pipeline(
            spec, output, pipeline.CliAgentConfig(max_rounds=rounds, ghidra_cache_dir=ghidra_cache_dir),
            session_factory=self.session_factory, cli_runner=self, witness_runner=runner)
        assert self.active is None
        return result


@pytest.fixture
def spec(baseline_case):
    return replace(baseline_case, normal_probes=(), safety_probes=(), enable_phase0b_qa=True,
                   require_execution_witness=True, frozen_manifest=freeze(baseline_case.firmae_config.image_path, A, B))


def _trials(tmp_path, index=1):
    return _json(tmp_path / f"round_{index:02d}/phase2/phase2_trials.json")


def test_embedded_wrapper_witness_binds_raw_c_source(tmp_path, baseline_case):
    require_target("mips32le")
    agents = _Harness("pass", "pass")
    config = replace(baseline_case.firmae_config, arch="mips32le")
    config.image_path.write_bytes(_elf("<", pic=True, length=4096))
    spec = replace(baseline_case, firmae_config=config, require_execution_witness=True,
                   enable_causal_redeploy=False)
    phase0 = pipeline.run_phase0_baseline(spec, tmp_path / "initial", session_factory=agents.session_factory)
    tools = RepairTools(tmp_path / "state", phase0.target_binary, phase0.webroot_dir, mode="repair")
    source = "int repair_entry(int x) { return x < 0; }"
    built = tools.compile_and_implant([dict(site=CANONICAL, mode="wrapper", source=source)])
    assert built["built_ok"] and built["check3_passed"], built
    folder = tools.state / "candidates" / built["candidate_id"]
    patch, sources = folder / "patch_record.json", folder / "c_sources.json"
    record = _json(patch)
    artifact, = record["artifacts"]
    assert _json(sources) == {str(CANONICAL): source}
    assert artifact["input_source_sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert artifact["source_sha256"] == sha(folder / "repair.c") != artifact["input_source_sha256"]
    sub = pipeline.SubmissionRecord(built["candidate_id"], folder / "candidate",
                                    built["candidate_sha256"], patch, sources, (CANONICAL,), "")

    def run(name):
        return phase2.run_phase2_state_machine(
            spec, phase0, sub, tmp_path / name, session_factory=agents.session_factory)

    outcome = run("phase2")
    assert outcome.verdict.verdict == "PASS", outcome.verdict.reasons
    assert outcome.witness_report.twin_sha256 == sha(tmp_path / "phase2/witness_twin/witness_twin")
    sources.write_text(json.dumps({str(CANONICAL): source.replace("<", ">")}))
    rejected = run("tampered")
    assert rejected.verdict.fail_tag == "FAIL_EVIDENCE" and not rejected.holdout_started
    assert "source differs" in str(rejected.witness_report.reasons)
    assert not (tmp_path / "tampered/witness_twin").exists()

    sources.write_text(json.dumps({str(CANONICAL): source}))
    del artifact["input_source_sha256"]
    patch.write_text(json.dumps(record))
    assert run("legacy").witness_report.passed


@pytest.mark.parametrize("second", ["4096", "0x1000"])
def test_duplicate_source_sites_rejected(tmp_path, second):
    path = tmp_path / "c_sources.json"
    path.write_text(f'{{"4096": "a", "{second}": "b"}}')
    with pytest.raises(ValueError, match="Duplicate C source site"):
        phase2._load_c_sources(path)


def test_production_witness_holdout_causal_order(tmp_path, spec):
    agents = _Harness("pass")
    result = agents.run(spec, tmp_path)
    assert result.verdict == "PASS", result.fail_tags
    dev, twin, held = agents.phase2_guests()
    assert [g.name for g in (dev, twin, held)] == ["sandbox_phase2", "sandbox_witness", "sandbox_holdout"]
    candidate = result.final_candidate_path
    assert dev.deployments == [candidate]
    assert held.deployments == [candidate, candidate] and held.rollbacks == 1
    assert twin.deployments == [tmp_path / "round_01/phase2/witness_twin/witness_twin"]
    assert agents.paths(twin.name) == _DEV
    assert agents.paths(dev.name) == [*_DEV, "/alternate", "/trigger", "/variant"]
    assert agents.paths(held.name) == ["/private", "/normal", "/trigger", "/normal", "/trigger"]
    assert [digest for digest, _ in held.requests] == [
        result.final_candidate_sha256, *[result.phase0.baseline_sha256] * 2,
        *[result.final_candidate_sha256] * 2]
    trials = _trials(tmp_path)
    assert trials["holdout_started"] and not trials["qa_extended"]
    report = result.rounds[0].execution_witness
    assert report.passed and report.candidate_sha256 == sha(candidate) != report.twin_sha256
    assert report.twin_sha256 == sha(twin.deployments[0])
    assert report.to_dict() == _json(tmp_path / "round_01/phase2/execution_witness.json")
    assert trials["execution_witness"] == result.to_dict()["rounds"][0]["execution_witness"]
    assert all(result.rounds[0].verdict.checks[k].passed for k in (
        "coverage", "check3", "check1", "check2", "execution_witness", "causal_redeploy"))


def test_rejection_feedback_and_second_round(tmp_path, spec):
    agents = _Harness("reject", "pass")
    result = agents.run(spec, tmp_path, rounds=2)
    first, second = result.rounds
    assert first.verdict.fail_tags == ("FAIL_FUNCTIONAL",)
    assert first.execution_witness.rejected_sites == (B,)
    assert not _trials(tmp_path)["holdout_started"] and _trials(tmp_path, 2)["holdout_started"]
    feedback = first.feedback_for_next_round
    assert "hit_never_allowed" in feedback and hex(B) in feedback
    assert feedback in agents.repair_prompts[1]
    assert not any(token in feedback for token in ("private_edge_73", "/private", "typical", "batch["))
    assert second.verdict.verdict == result.verdict == "PASS"
    assert agents.paths("sandbox_holdout").count("/private") == 1
    assert len(agents.qa_prompts) == 1


def test_unexercised_without_extension(tmp_path, spec):
    agents = _Harness("missing")
    result = agents.run(replace(spec, enable_qa_witness_extension=False), tmp_path)
    assert result.fail_tags == ("FAIL_EVIDENCE",)
    assert not _trials(tmp_path)["holdout_started"] and not agents.paths("sandbox_holdout")
    assert len(agents.qa_prompts) == 1
    feedback = result.rounds[0].feedback_for_next_round
    assert "unexercised" in feedback and hex(B) in feedback


@pytest.mark.parametrize("regression", [False, True])
def test_extension_calibrates_only_new_dev_on_baseline_and_carries_forward(tmp_path, spec, regression, monkeypatch):
    agents = _Harness("missing", "pass", "pass")
    agents.reject_extra = regression
    index = tmp_path / "ghidra" / "baseline"
    monkeypatch.setattr(pipeline, "ensure_ghidra_index", Mock(return_value=index))
    result = agents.run(spec, tmp_path, rounds=2, ghidra_cache_dir=index.parent)
    assert result.verdict == "PASS", result.fail_tags
    assert len(agents.qa_prompts) == 2
    directory = tmp_path / "round_01/phase2/qa_extension"
    args = _json(directory / "mcp_config.json")["mcpServers"]["iotpatch"]["args"]
    assert args[:4] == ["-m", "repair_tool.firmware.iotpatch_mcp", "--mode", "qa"]
    assert args[args.index("--target-binary") + 1] == str(result.phase0.target_binary)
    assert args[args.index("--webroot-dir") + 1] == str(result.phase0.webroot_dir)
    assert args[args.index("--ghidra-index-dir") + 1] == str(index)
    assert str(result.rounds[0].phase1.submission.candidate_path) not in args
    assert not (directory / "empty_webroot").exists()
    prompt = agents.qa_prompts[1]
    assert spec.case_brief.strip() in prompt and spec.endpoint in prompt and spec.target_rel in prompt
    assert _SUITE in prompt and hex(B) in prompt and hex(A) not in prompt
    assert "repair_entry" not in prompt and "valid_baselines" not in prompt
    sessions = [g for g in agents.guests if g.sandbox.parent == directory]
    assert len(sessions) == 2
    for guest in sessions:
        assert not guest.deployments and guest.requests == [(result.phase0.baseline_sha256, _EXTRA_PATH)]
    path = directory / "frozen/baseline_evidence.json"
    assert not path.stat().st_mode & 0o222
    before, after = _json(result.phase0b.calibrated_baseline_path), _json(path)
    assert after["reproduced_case_ids"] == before["reproduced_case_ids"]
    assert after["valid_baselines"].pop("extra")["stable"]
    assert after["valid_baselines"] == before["valid_baselines"]
    assert "private_edge_73" in before["valid_baselines"]
    assert _trials(tmp_path)["qa_extended"]
    extended = [g for g in agents.guests if g.name == "sandbox_dev_extended"]
    assert [g.requests for g in extended] == [
        [(r.phase1.submission.candidate_sha256, _EXTRA_PATH)] for r in result.rounds]
    assert agents.paths("sandbox_holdout").count("/private") == 1
    if regression:
        assert result.rounds_used == 2 and result.rounds[0].verdict.fail_tags == ("FAIL_FUNCTIONAL",)
        assert not _trials(tmp_path)["holdout_started"]
        assert agents.paths("sandbox_witness_extended") == [_EXTRA_PATH]
        assert agents.paths("sandbox_witness") == _DEV * 2
        assert _EXTRA_PATH not in agents.paths("sandbox_phase2")
        assert _trials(tmp_path, 2)["holdout_started"]
    else:
        assert result.rounds_used == 1 and _trials(tmp_path)["holdout_started"]
        assert agents.paths("sandbox_witness_extended") == [_EXTRA_PATH]
        assert _trials(tmp_path)["execution_witness"]["passed"]


@pytest.mark.parametrize("invalid_extension", [False, True])
def test_one_attempt_even_if_extension_rejected_or_insufficient(tmp_path, spec, invalid_extension):
    source = _EXTENDED.replace("/private", "/changed") if invalid_extension else _EXTENDED
    agents = _Harness(*(["missing"] * 4), extension=source)
    result = agents.run(spec, tmp_path, rounds=2)
    assert result.fail_tags == ("FAIL_EVIDENCE",) and result.rounds_used == 2
    assert len(agents.qa_prompts) == 2 and not agents.paths("sandbox_holdout")
    assert _trials(tmp_path)["qa_extended"] is not invalid_extension
    assert not _trials(tmp_path, 2)["qa_extended"]
    assert not any(_trials(tmp_path, i)["holdout_started"] for i in (1, 2))
    if not invalid_extension:
        assert agents.paths("sandbox_witness_extended") == [_EXTRA_PATH] * 2
        assert agents.paths("sandbox_witness") == _DEV * 2


def test_dev_regression_stops_before_witness(tmp_path, spec):
    agents = _Harness()
    agents.fail_dev = True
    result = agents.run(spec, tmp_path)
    assert result.fail_tag == "FAIL_FUNCTIONAL"
    assert [g.name for g in agents.phase2_guests()] == ["sandbox_phase2"]
    assert not _trials(tmp_path)["holdout_started"]


def test_witness_infra_can_retry_before_holdout(tmp_path, spec):
    agents = _Harness("infra", "pass")
    result = agents.run(spec, tmp_path)
    assert result.verdict == "PASS" and result.rounds_used == 1
    assert _trials(tmp_path)["execution_witness"]["fail_tag"] == "FAIL_INFRA"
    assert not _trials(tmp_path)["holdout_started"]
    assert agents.paths("sandbox_holdout").count("/private") == 1


@pytest.mark.parametrize("where", ["sandbox_phase2", "sandbox_witness", "sandbox_holdout", "sandbox_dev_extended"])
def test_live_digest_failure_does_not_reopen_sealed_checks(tmp_path, spec, where):
    agents = _Harness("missing" if where == "sandbox_dev_extended" else "pass", "pass")
    agents.bad_digest = where
    result = agents.run(spec, tmp_path, rounds=2)
    assert not agents.paths(where)
    assert _trials(tmp_path)["holdout_started"] == (where == "sandbox_holdout")
    if where == "sandbox_holdout":
        assert result.fail_tag == "FAIL_INFRA" and not (tmp_path / "round_01/phase2_retry").exists()
    elif where in ("sandbox_phase2", "sandbox_witness"):
        assert result.fail_tag == "FAIL_INFRA" and not agents.paths("sandbox_witness")
    else:
        assert result.fail_tag == "FAIL_INFRA" and len(agents.qa_prompts) == 2
        assert result.rounds_used == 1
        assert _json(tmp_path / "round_01/phase2/verdict.json")["fail_tags"] == ["FAIL_INFRA"]
        assert (tmp_path / "round_01/phase2_retry/verdict.json").exists()
        assert _EXTRA_PATH not in agents.paths("sandbox_phase2")
        assert len([g for g in agents.guests if g.name == where]) == 2


def test_sealed_regression_is_terminal_and_skips_causal(tmp_path, spec):
    agents = _Harness("pass")
    agents.reject_holdout = True
    result = agents.run(spec, tmp_path, rounds=2)
    assert result.fail_tags == ("FAIL_FUNCTIONAL",) and result.rounds_used == 1
    assert _trials(tmp_path)["holdout_started"] and agents.paths("sandbox_holdout") == ["/private"]
    assert result.rounds[0].feedback_for_next_round is None
    assert not agents.guests[-1].rollbacks


def test_extended_witness_rejection_is_still_pre_holdout(tmp_path, spec):
    agents = _Harness("missing", "reject")
    result = agents.run(spec, tmp_path)
    assert result.fail_tags == ("FAIL_FUNCTIONAL",)
    assert _trials(tmp_path)["qa_extended"] and not _trials(tmp_path)["holdout_started"]
    assert "hit_never_allowed" in result.rounds[0].feedback_for_next_round
    assert not agents.paths("sandbox_holdout")


@pytest.mark.parametrize("change", ["file", "report"])
def test_rebind_before_holdout(tmp_path, spec, change):
    agents = _Harness("pass")

    def runner(*args, **kwargs):
        report = run_execution_witness_session(*args, **kwargs)
        if change == "file":
            agents.phase2_guests()[0].deployments[0].write_bytes(b"changed")
            return report
        return replace(report, candidate_sha256="d"*64)

    result = agents.run(spec, tmp_path, runner=runner)
    assert result.fail_tag == "FAIL_EVIDENCE"
    assert not _trials(tmp_path)["holdout_started"] and not agents.paths("sandbox_holdout")


@pytest.mark.parametrize("bad", [
    _EXTENDED.replace("/related", "/other"),
    _EXTENDED.replace('valid_sibling"', 'valid_sibling", description="changed"'),
    _EXTENDED.replace("/private", "/replacement"),
    _EXTENDED.replace('@case("invalid_repro")\ndef alternate(client):\n    client.http("GET", "/alternate")', ""),
    _EXTENDED.replace("holdout=False", "holdout=True"),
    _EXTENDED.replace('valid_boundary", case_id', 'invalid_variant", case_id'),
    _EXTENDED + '\nINAPPLICABLE_ROLES = {"valid_boundary": "skip"}\n',
    _EXTENDED + "\ntypical = more\n",
    _SUITE,
    _SUITE + "def broken(",
])
def test_append_only_rejections(tmp_path, bad):
    with pytest.raises(ValueError):
        verify_append_only_dev_extension(_freeze(tmp_path, _SUITE), bad)


def test_calibration_rejects_non_dev_selection_before_boot_and_checks_nonvacuity(tmp_path):
    original = _freeze(tmp_path, _SUITE)
    extended = _freeze(tmp_path, _EXTENDED.replace(_EXTRA_PATH, "/wall"), "extended",
                       extension_of=original)
    guest = _Guest(b"base", None)
    baseline = calibrate_baseline(original, guest, baseline_sha256=guest._baseline_sha,
                                  vuln_class="buffer_overflow")
    assert baseline.usable
    boot = Mock(side_effect=AssertionError("unexpected boot"))
    for ids in [(), ("private_edge_73",), ("typical",), ("observed",), ("extra", "extra"), ("unknown",)]:
        with pytest.raises(ValueError):
            calibrate_appended_dev_cases(baseline, extended, ids, session_factory=boot, dest_dir=tmp_path)
    record = calibrate_appended_dev_cases(
        baseline, extended, ("extra",), session_factory=lambda: _Guest(b"base", None), dest_dir=tmp_path)
    assert not record.usable and not record.valid_baselines["extra"].stable
    assert record.valid_baselines["private_edge_73"] is baseline.valid_baselines["private_edge_73"]
    assert record.reproduced_case_ids == baseline.reproduced_case_ids
    assert CalibratedBaselineRecord.from_dict(_json(tmp_path / "baseline_evidence.json")) == record


def test_site_extraction_and_strict_options(baseline_case):
    assert phase2.extract_patched_sites({"implants": [{"site": B}, {"site": A}],
                                        "declared_edits": [{"site": B}, {"site": 42}]}) == (B, A, 42)
    assert phase2.extract_patched_sites({"declared_edits": [{"site": A}]}) == (A,)
    assert phase2.extract_patched_sites({}) == ()
    for option in ("require_execution_witness", "enable_qa_witness_extension"):
        assert pipeline.PipelineCaseSpec.__dataclass_fields__[option].default is True
        with pytest.raises(TypeError):
            replace(baseline_case, **{option: 1})
    assert pipeline.run_phase2_independent_verify is phase2.run_phase2_independent_verify
    assert pipeline.verify_causal_redeploy is phase2.verify_causal_redeploy


def test_general_elf_declared_only_single_production_session(tmp_path, baseline_case):
    agents = _Harness()
    target = baseline_case.firmae_config.image_path
    spec = replace(baseline_case, require_execution_witness=True, frozen_manifest=freeze(target, A))
    phase0 = pipeline.run_phase0_baseline(spec, tmp_path / "initial", session_factory=agents.session_factory)
    built = build_custom_elf_candidate(
        target, tmp_path / "general", byte_edits=[dict(
            vaddr=A, expected_hex=target.read_bytes()[0x200:0x204].hex(), replacement_hex="0000a0e1")])
    patch = tmp_path / "record.json"
    del built["record"]["implants"]
    patch.write_text(json.dumps(built["record"]))
    sub = pipeline.SubmissionRecord("general", built["candidate"], sha(built["candidate"]), patch, None, (A,), "")
    outcome = phase2.run_phase2_state_machine(
        spec, phase0, sub, tmp_path / "phase2", session_factory=agents.session_factory)
    assert outcome.verdict.verdict == "PASS", outcome.verdict.reasons
    assert outcome.witness_report is None and not outcome.holdout_started
    assert len(agents.phase2_guests()) == 1
    assert _json(tmp_path / "phase2/phase2_trials.json")["execution_witness"]["status"] == "not_applicable"


def test_text_not_applicable(tmp_path, baseline_case):
    agents = _Harness()
    spec = replace(baseline_case, target_rel="etc/example.conf", require_execution_witness=True,
                   enable_phase0b_qa=True, normal_probes=(), safety_probes=())
    spec.firmae_config.image_path.write_text("policy=allow\n")
    result = agents.run(spec, tmp_path)
    assert result.verdict == "PASS"
    assert [g.name for g in agents.phase2_guests()] == ["sandbox_phase2", "sandbox_holdout"]
    assert agents.paths("sandbox_holdout")[0] == "/private"
    assert _trials(tmp_path)["execution_witness_status"] == "not_applicable"


@pytest.mark.parametrize("missing", ["file", "partial", "empty", "replaced"])
def test_missing_sources_never_award_pass(tmp_path, baseline_case, missing):
    agents = _Harness()
    spec = replace(baseline_case, require_execution_witness=True)
    original = pipeline.run_phase1_repair_round

    def submit(*args, **kwargs):
        artifacts = original(*args, **kwargs)
        path = artifacts.submission.c_sources_path
        if missing == "file":
            path.unlink()
        elif missing == "replaced":
            path.write_text(json.dumps({**_json(path), str(A): "int repair_entry(void) { return 0; }"}))
        else:
            path.write_text(json.dumps({str(A): _json(path)[str(A)]} if missing == "partial" else {}))
        return artifacts

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "run_phase1_repair_round", submit)
        result = agents.run(spec, tmp_path)
    assert result.fail_tag == "FAIL_EVIDENCE"
    assert result.rounds[0].execution_witness.fail_tag == "FAIL_EVIDENCE"
    assert not _trials(tmp_path)["holdout_started"]
    assert [g.name for g in agents.phase2_guests()] == ["sandbox_phase2"]


def test_legacy_witness_no_unneeded_holdout_vm(tmp_path, baseline_case):
    agents = _Harness("pass")
    spec = replace(baseline_case, require_execution_witness=True, enable_causal_redeploy=False)
    result = agents.run(spec, tmp_path)
    assert result.verdict == "PASS"
    assert agents.paths("sandbox_witness") == ["/ok", "/next"]
    assert [g.name for g in agents.phase2_guests()] == ["sandbox_phase2", "sandbox_witness"]


@pytest.mark.parametrize("failure", ["missing", "check3", "coverage"])
def test_static_failure_zero_boot(tmp_path, baseline_case, failure):
    agents = _Harness()
    spec = replace(baseline_case, require_execution_witness=True)
    phase0 = pipeline.run_phase0_baseline(spec, tmp_path / "initial", session_factory=agents.session_factory)
    sub = None
    if failure != "missing":
        require_target("arm32le")
        sub = pipeline.run_phase1_repair_round(
            spec, phase0, tmp_path / "build", pipeline.CliAgentConfig(), round_index=1, cli_runner=agents,
        ).submission
        if failure == "check3":
            sub.candidate_path.write_bytes(b"corrupt")
        else:
            spec = replace(spec, frozen_manifest=freeze(phase0.target_binary, A))
    outcome = phase2.run_phase2_state_machine(
        spec, phase0, sub, tmp_path / "phase2", session_factory=Mock(side_effect=AssertionError("boot")))
    assert outcome.verdict.fail_tag == {"missing": "FAIL_GENERATION", "check3": "FAIL_LOCAL_EQUIV",
                                        "coverage": "FAIL_COVERAGE"}[failure]
    assert not outcome.holdout_started and outcome.dev_verdict is outcome.witness_report is None


def test_adjudication_digest_binding_and_report_type():
    local = LocalPreservationVerdict(True, None, HASHES["baseline_sha256"], HASHES["candidate_sha256"], (), ())
    checks = dict(**HASHES, structural_ok=True, check3=local,
                  check1=CheckResult("check1", True, None, (), {}),
                  check2=CheckResult("check2", True, None, (), {}))
    good = judge({"dev": observation(SITE.hit_marker, SITE.allow_marker)})
    assert adjudicate_binary_verdict(**checks, execution_witness=good).verdict == "PASS"
    for digest in (None, "", "d"*63, "d"*65, "g"*64):
        verdict = adjudicate_binary_verdict(**checks, execution_witness=replace(good, twin_sha256=digest))
        assert verdict.fail_tags == ("FAIL_EVIDENCE",) and "twin SHA-256" in str(verdict.reasons)
    for key in HASHES:
        wrong = replace(good, **{key: "a"*64})
        verdict = adjudicate_binary_verdict(**checks, execution_witness=wrong)
        assert verdict.fail_tags == ("FAIL_EVIDENCE",) and not verdict.checks["execution_witness"].passed
    with pytest.raises(TypeError):
        adjudicate_binary_verdict(**checks, execution_witness=good.to_dict())
