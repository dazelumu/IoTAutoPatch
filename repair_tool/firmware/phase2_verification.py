"""Independent verification of a production repair and its disposable execution twin."""
from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import RepairError
from ..storage import save_json, sha
from .endpoint_coverage import EndpointCoverageVerdict, evaluate_endpoint_coverage
from .ep_runner import (
    CalibratedBaselineRecord, apply_baseline_liveness as _apply_baseline_liveness,
    collect_candidate_trials, dev_control_id, filter_trials_by_ids, replay_causal_cases,
    with_liveness_readiness,
)
from .ep_suite import VALID_ROLES, verify_append_only_dev_extension
from .execution_witness import (
    ExecutionWitnessReport, build_execution_witness_twin, run_execution_witness_session,
)
from .local_preservation import (
    LocalPreservationVerdict, verify_artifact_preservation, verify_final_elf_preservation,
)
from .pipeline_inputs import (
    Phase0Artifacts, PipelineCaseSpec, SubmissionRecord,
    artifact_kind_for_case as _artifact_kind,
    probe_and_settle as _probe_and_settle,
    combine_markers as _combine_markers,
    fault_observed as _fault_observed,
    default_session_factory as _default_session_factory,
    settle_after_ready as _settle_after_ready,
    trial_options as _trial_options,
    SessionFactory as _SessionFactory,
    ResetState as _ResetState,
)
from .runtime_observations import ServiceLivenessObservation
from .runtimes.firmae_live import FirmAELiveSession
from .v3_verifier import (
    BinaryVerdict,
    CausalRedeployRecord,
    CheckResult,
    ExpectedTestInventory,
    NormalTrialRecord,
    SafetyTrialRecord,
    adjudicate_binary_verdict,
    evaluate_check1_safety_and_state,
    evaluate_check2_functional_equivalence,
)


def _deferred_check(name: str, fail_tag: str, reason: str) -> CheckResult:
    return CheckResult(name, False, fail_tag, (reason,), {"fail_tags": (fail_tag,)})


def _load_c_sources(path: Path) -> dict[int, str]:
    def unique_sites(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError("Duplicate C source site")
        return values

    raw = json.loads(path.read_text(encoding="utf-8").strip() or "{}", object_pairs_hook=unique_sites)
    if not isinstance(raw, dict) or any(type(v) is not str for v in raw.values()):
        raise ValueError("Expected C sources keyed by site")
    sources = {int(k, 0): v for k, v in raw.items()}
    if len(sources) != len(raw):
        raise ValueError("Duplicate C source site")
    return sources


def _collect_legacy_trials(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts,
    normal_trials: list[NormalTrialRecord], safety_trials: list[SafetyTrialRecord],
) -> ExpectedTestInventory:
    """Mirror baseline ordering and retain completed trials if a later probe fails."""
    inventory = ExpectedTestInventory(
        safety_case_ids=tuple(probe.case_id for probe in case_spec.safety_probes),
        normal_case_ids=tuple(probe.case_id for probe in case_spec.normal_probes),
        normal_corpus_provenance=case_spec.normal_corpus_provenance,
        require_persistent_nvram_check=case_spec.require_persistent_nvram_check,
    )
    def candidate_liveness(offset: int) -> ServiceLivenessObservation:
        liveness = session.check_service_alive(
            readiness=case_spec.readiness_spec(),
            probe_path=case_spec.ready_path,
            port=case_spec.ready_port,
            process_name=case_spec.process_name,
            serial_offset=offset,
        )
        return _apply_baseline_liveness(
            liveness,
            vuln_class=case_spec.vuln_class,
            baseline_normal_signals=phase0.baseline_normal_serial_signals,
        )

    for probe in case_spec.normal_probes:
        nvram_before = session.snapshot_nvram() if case_spec.require_persistent_nvram_check else None
        offset = session.serial_offset()
        patched_http = _probe_and_settle(session, probe)
        liveness = candidate_liveness(offset)
        nvram_after = session.snapshot_nvram() if case_spec.require_persistent_nvram_check else None
        normal_trials.append(
            NormalTrialRecord(
                case_id=probe.case_id,
                baseline_http=phase0.baseline_normal_observations[probe.case_id],
                patched_http=patched_http,
                liveness=liveness,
                nvram_before=nvram_before,
                nvram_after=nvram_after,
                expected_status_codes=probe.expected_status_codes,
                length_tolerance=probe.length_tolerance,
            )
        )

    for probe in case_spec.safety_probes:
        nvram_before = session.snapshot_nvram()
        offset = session.serial_offset()
        http_obs = _probe_and_settle(session, probe)
        fs_marker = (
            session.check_markers(case_spec.marker_paths)
            if case_spec.marker_paths
            else None
        )
        marker = _combine_markers(fs_marker, http_obs, probe.response_marker_substrings)
        liveness = candidate_liveness(offset)
        nvram_after = session.snapshot_nvram()
        safety_trials.append(
            SafetyTrialRecord(
                case_id=probe.case_id,
                site_vaddr=probe.site_vaddr,
                http=http_obs,
                marker=marker,
                liveness=liveness,
                nvram_before=nvram_before,
                nvram_after=nvram_after,
                expect_rejected_cleanly=probe.expect_rejected_cleanly,
                expected_tier2_literal_accepted=probe.expected_tier2_literal_accepted,
            )
        )

    return inventory


def _replay_legacy_fault(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, *, candidate: bool,
) -> tuple[bool, ServiceLivenessObservation]:
    probe = next(
        (p for p in case_spec.safety_probes if p.case_id in phase0.reproduced_safety_case_ids),
        case_spec.safety_probes[0],
    )
    offset = session.serial_offset()
    obs = _probe_and_settle(session, probe)
    fs = session.check_markers(case_spec.marker_paths) if case_spec.marker_paths else None
    marker = _combine_markers(fs, obs, probe.response_marker_substrings)
    live = session.check_service_alive(
        readiness=case_spec.readiness_spec(),
        probe_path=case_spec.ready_path, port=case_spec.ready_port,
        process_name=case_spec.process_name, serial_offset=offset,
    )
    if candidate:
        live = _apply_baseline_liveness(
            live, vuln_class=case_spec.vuln_class,
            baseline_normal_signals=phase0.baseline_normal_serial_signals,
        )
    return _fault_observed(case_spec.vuln_class, obs, marker, live), live


def verify_causal_redeploy(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts,
    candidate_path: Path, candidate_sha256: str, *,
    calibrated_baseline: CalibratedBaselineRecord | None = None,
    reset_state_fn: _ResetState | None = None,
) -> CausalRedeployRecord:
    """Verify the second A and B deployments against the original measured pair."""
    def replay(candidate: bool) -> tuple[bool, bool | None]:
        _settle_after_ready(case_spec)
        if calibrated_baseline is not None:
            return with_liveness_readiness(replay_causal_cases)(
                calibrated_baseline, session, candidate=candidate,
                **_trial_options(case_spec, reset_state_fn))
        reproduced, live = _replay_legacy_fault(session, case_spec, phase0, candidate=candidate)
        if candidate:
            return not reproduced and live.available and live.service_alive_after, None
        return reproduced, None

    boot = dict(ready_path=case_spec.ready_path, ready_port=case_spec.ready_port,
                ready_timeout=case_spec.ready_timeout, readiness=case_spec.readiness_spec())
    rb = session.rollback_and_reboot(case_spec.target_rel, **boot)
    rb_sha_ok = rb.get("live_verified") is True and rb.get("sha256") == phase0.baseline_sha256
    reproduced, rb_normal = replay(False)

    rd = session.replace_target_and_reboot(case_spec.target_rel, candidate_path, **boot)
    rd_sha_ok = rd.get("live_verified") is True and rd.get("sha256") == candidate_sha256
    blocked, rd_normal = replay(True)
    control_required = (calibrated_baseline is not None
                        and dev_control_id(calibrated_baseline.frozen_suite) is not None)
    normal_ok = rd_normal is True if control_required else rd_normal is not False
    return CausalRedeployRecord(
        rollback_baseline_sha_matched=rb_sha_ok, rollback_fault_reproduced=reproduced,
        redeploy_candidate_sha_matched=rd_sha_ok, redeploy_checks_passed=blocked and normal_ok,
        rollback_normal_passed=rb_normal, redeploy_normal_passed=rd_normal,
        redeploy_fault_blocked=blocked if calibrated_baseline is not None else None,
    )


WitnessRunner = Callable[..., ExecutionWitnessReport]
"""A replacement for the disposable twin session runner."""
_QAExtension = Callable[
    [CalibratedBaselineRecord, tuple[int, ...], Path], tuple[CalibratedBaselineRecord | None, str | None]
]
_RUNTIME_ERRORS = (OSError, RuntimeError, ValueError, TypeError, LookupError, OverflowError, RepairError,
                   subprocess.SubprocessError)


@dataclass(frozen=True, slots=True)
class Phase2Outcome:
    """Return the verdict, feedback boundary and any stronger baseline for later rounds."""

    verdict: BinaryVerdict
    dev_verdict: BinaryVerdict | None
    witness_report: ExecutionWitnessReport | None
    holdout_started: bool
    qa_extended: bool = False
    extended_calibrated_baseline: CalibratedBaselineRecord | None = None


def extract_patched_sites(patch_record: Mapping[str, Any]) -> tuple[int, ...]:
    """Return distinct implant and general ELF edit addresses in declaration order."""
    sites = {}
    for key in ("implants", "declared_edits"):
        for row in patch_record.get(key, ()):
            site = row["site"]
            if type(site) is not int:
                raise ValueError("Expected an integer patch site")
            sites[site] = None
    return tuple(sites)


def _extension_ids(original: CalibratedBaselineRecord, extended: CalibratedBaselineRecord,
                   require_full_roles: bool) -> tuple[str, ...]:
    """Validate the handoff from an independently supplied QA callback."""
    frozen = extended.frozen_suite
    path = Path(frozen.suite_path)
    inventory, added = verify_append_only_dev_extension(
        original.frozen_suite, path.read_text(encoding="utf-8"), require_full_roles=require_full_roles)
    if (not extended.usable or extended.issues or inventory != frozen.inventory
            or sha(path) != frozen.suite_sha256
            or original.baseline_sha256 != extended.baseline_sha256
            or original.vuln_class != extended.vuln_class
            or original.require_persistent_nvram_check != extended.require_persistent_nvram_check
            or original.reproduced_case_ids != extended.reproduced_case_ids
            or original.baseline_normal_serial_signals != extended.baseline_normal_serial_signals
            or set(extended.valid_baselines) != set(original.valid_baselines).union(added)
            or any(extended.valid_baselines[k] != v for k, v in original.valid_baselines.items())
            or any(not extended.valid_baselines[k].stable for k in added)):
        raise ValueError("Invalid extended calibration or changed original evidence")
    return added


class _Verification:
    """Keep evidence local to a single attempt, including partially completed trials."""

    def __init__(self, spec: PipelineCaseSpec, phase0: Phase0Artifacts, submission: SubmissionRecord | None,
                 directory: Path, factory: _SessionFactory, baseline: CalibratedBaselineRecord | None,
                 reset: _ResetState | None, runner: WitnessRunner, extend: _QAExtension | None):
        self.spec, self.phase0, self.submission = spec, phase0, submission
        self.directory, self.factory = directory, factory
        self.baseline, self.reset = baseline, reset
        self.runner, self.extend = runner, extend
        self.normal: list[NormalTrialRecord] = []
        self.safety: list[SafetyTrialRecord] = []
        self.causal: CausalRedeployRecord | None = None
        self.dev: BinaryVerdict | None = None
        self.report: ExecutionWitnessReport | None = None
        self.holdout_started = self.qa_extended = False
        self.skip_reason = ""
        self.witness_status = "not_run"
        self.coverage: EndpointCoverageVerdict | None = None
        self.sources: dict[int, str] | None = None

    def _save_trials(self) -> None:
        witness = (self.report.to_dict() if self.report else
                   {"status": self.witness_status,
                    "reason": self.skip_reason or "Stopped before execution witness"})
        save_json(self.directory / "phase2_trials.json", {
            "normal_trials": [t.to_dict() for t in self.normal],
            "safety_trials": [t.to_dict() for t in self.safety],
            "causal_redeploy": self.causal.to_dict() if self.causal else None,
            "holdout_started": self.holdout_started, "qa_extended": self.qa_extended,
            "execution_witness": witness,
            "execution_witness_status": self.witness_status,
        })

    def _judge(self, check1: CheckResult, check2: CheckResult, *, final: bool = False) -> BinaryVerdict:
        return adjudicate_binary_verdict(
            baseline_sha256=self.phase0.baseline_sha256, candidate_sha256=self.local.candidate_sha256,
            structural_ok=self.submission is not None, check1=check1, check2=check2,
            check3=self.local, coverage_verdict=self.coverage, causal_redeploy=self.causal,
            execution_witness=self.report if final else None,
        )

    def _deferred(self, tag: str, reason: str) -> BinaryVerdict:
        # An earlier coverage gap is superseded once extended Dev verification
        # begins. Preserve the report in trials without masking a boot failure.
        return self._judge(_deferred_check("check1", tag, reason),
                           _deferred_check("check2", tag, reason), final=self.holdout_started)

    def _check3_and_coverage(self) -> BinaryVerdict | None:
        sub = self.submission
        if sub is None:
            self.local = LocalPreservationVerdict(
                False, "FAIL_LOCAL_EQUIV", self.phase0.baseline_sha256, "", (),
                ("No candidate was submitted by Phase 1",))
            return self._deferred("FAIL_GENERATION", "No submitted candidate to test")
        self.patch = json.loads(sub.patch_record_path.read_text(encoding="utf-8"))
        if not isinstance(self.patch, dict):
            raise ValueError("Invalid patch record")
        kind = _artifact_kind(self.spec, self.phase0)
        if kind != "elf":
            self.skip_reason = "Non-ELF target"
        elif self.patch.get("patch_strategy") == "general_elf":
            self.skip_reason = "general_elf"
        elif not self.spec.require_execution_witness:
            self.skip_reason = "Execution witness disabled by case"
        if self.skip_reason:
            self.witness_status = "not_applicable"
        if kind == "elf":
            manifest = self.spec.frozen_manifest
            sites = extract_patched_sites(self.patch)
            if sub.c_sources_path and sub.c_sources_path.is_file():
                self.sources = _load_c_sources(sub.c_sources_path)
            # Missing sources do not prevent the independent binary audit. The
            # witness gate rejects incomplete source evidence before holdout.
            if not self.skip_reason and any(not (self.sources or {}).get(k, "").strip() for k in sites):
                self.sources = None
            self.local = verify_final_elf_preservation(
                baseline_binary=self.phase0.target_binary, candidate_binary=sub.candidate_path,
                patch_record=self.patch, c_sources_by_site=self.sources, manifest=manifest)
            if manifest is not None:
                self.coverage = evaluate_endpoint_coverage(manifest, sites, patch_record=self.patch)
        else:
            self.local = verify_artifact_preservation(
                baseline_file=self.phase0.target_binary, candidate_file=sub.candidate_path,
                patch_record=self.patch, artifact_kind=kind)
        if self.coverage is not None and not self.coverage.passed:
            return self._deferred("FAIL_COVERAGE", "Skipped live verification after coverage failure")
        if not self.local.passed:
            return self._deferred("FAIL_LOCAL_EQUIV", "Skipped live verification after Check 3 failure")
        if (self.local.baseline_sha256 != self.phase0.baseline_sha256
                or self.baseline and self.baseline.baseline_sha256 != self.phase0.baseline_sha256):
            return self._deferred("FAIL_EVIDENCE", "Verification baseline digest mismatch")
        return None

    @contextmanager
    def _production(self, name: str) -> Iterator[FirmAELiveSession]:
        with closing(self.factory(self.spec, self.directory / name)) as session:
            deployed = session.replace_target_and_reboot(
                self.spec.target_rel, self.submission.candidate_path, ready_path=self.spec.ready_path,
                ready_port=self.spec.ready_port, ready_timeout=self.spec.ready_timeout,
                readiness=self.spec.readiness_spec())
            if (not isinstance(deployed, Mapping) or deployed.get("live_verified") is not True
                    or deployed.get("sha256") != self.local.candidate_sha256):
                raise OSError("Live guest digest did not match candidate")
            _settle_after_ready(self.spec)
            yield session

    def _collect(self, session: FirmAELiveSession, ids: Sequence[str] | None) -> None:
        if self.baseline is None:
            self.inventory = _collect_legacy_trials(
                session, self.spec, self.phase0, self.normal, self.safety)
            return
        self.inventory, normal, safety, _ = collect_candidate_trials(
            self.baseline, session, case_ids=ids, **_trial_options(self.spec, self.reset))
        self.normal.extend(normal)
        self.safety.extend(safety)

    def _checks(self, *, dev: bool) -> tuple[CheckResult, CheckResult]:
        inventory, safety, normal = self.inventory, self.safety, self.normal
        if dev and self.baseline:
            inventory, safety, normal = filter_trials_by_ids(
                inventory, safety, normal, self.baseline.frozen_suite.inventory.dev_case_ids)
        return (evaluate_check1_safety_and_state(inventory, safety, vuln_class=self.spec.vuln_class),
                evaluate_check2_functional_equivalence(inventory, normal))

    def _valid_cases(self, session: FirmAELiveSession) -> tuple[str, ...]:
        _settle_after_ready(self.spec)
        if self.baseline is None:
            for probe in self.spec.normal_probes:
                _probe_and_settle(session, probe)
            return tuple(p.case_id for p in self.spec.normal_probes)
        split = self.baseline.frozen_suite.inventory
        ids = tuple(c.case_id for c in split.cases
                    if c.role in VALID_ROLES and c.case_id in split.dev_case_ids)
        _, normal, _, _ = collect_candidate_trials(
            self.baseline, session, case_ids=ids, **_trial_options(self.spec, self.reset))
        if tuple(t.case_id for t in normal) != ids:
            raise RuntimeError("Missing valid case execution during witness")
        return ids

    def _witness_failure(self, reason: str, *, infra: bool = False) -> ExecutionWitnessReport:
        return ExecutionWitnessReport(
            self.local.candidate_sha256, self.phase0.baseline_sha256, None, False,
            "FAIL_INFRA" if infra else "FAIL_EVIDENCE", (), (), (), (reason,))

    def _measure(self, sandbox: str) -> ExecutionWitnessReport:
        if not self.sources or not self.patch.get("implants"):
            return self._witness_failure("Missing C source for implanted sites")
        direct = {row["site"] for row in self.patch["implants"]
                  if row.get("original_call_kind") in ("direct_jal", "direct_bl")}
        for artifact in self.patch.get("artifacts", ()):
            site = artifact["site"]
            if "input_source_sha256" in artifact:
                recorded = artifact["input_source_sha256"]
            elif artifact.get("mode") == "wrapper" and site not in direct:
                # Legacy embedded wrappers hashed the expanded translation unit only.
                if not artifact.get("source_sha256"):
                    return self._witness_failure("Missing embedded wrapper source digest")
                continue
            else:
                recorded = artifact.get("source_sha256")
                if not recorded:
                    continue
            if hashlib.sha256(self.sources[site].encode("utf-8")).hexdigest() != recorded:
                return self._witness_failure("Witness source differs from production source")
        try:
            twin = build_execution_witness_twin(
                self.phase0.target_binary, self.submission.candidate_path, self.patch,
                self.sources, self.directory / "witness_twin")
        except RepairError as exc:
            return self._witness_failure(f"Cannot build execution witness: {exc}",
                                         infra=exc.status == "infrastructure_failed")
        except (ValueError, KeyError, TypeError) as exc:
            return self._witness_failure(f"Cannot build execution witness: {exc}")
        with closing(self.factory(self.spec, self.directory / sandbox)) as session:
            report = self.runner(
                session, self.spec.target_rel, twin["twin_path"], twin["specs"], self._valid_cases,
                candidate_sha256=self.local.candidate_sha256, baseline_sha256=self.phase0.baseline_sha256,
                readiness=self.spec.readiness_spec(), reset_state_fn=self.reset)
        if type(report) is not ExecutionWitnessReport or report.passed == bool(report.reasons):
            return self._witness_failure("Missing execution witness report")
        if report.passed and (report.twin_sha256 != twin["twin_sha256"]
                              or tuple(s.site_vaddr for s in report.sites) !=
                              tuple(s.site_vaddr for s in twin["specs"])):
            return self._witness_failure("Execution witness twin or site mismatch")
        return report

    def _execution_witness(self) -> BinaryVerdict | None:
        for sandbox in ("sandbox_witness", "sandbox_witness_extended"):
            try:
                self.report = self._measure(sandbox)
            except _RUNTIME_ERRORS as exc:
                self.report = self._witness_failure(f"Witness session failed: {exc}", infra=True)
            save_json(self.directory / "execution_witness.json", self.report.to_dict())
            verdict = self._judge(self.dev.checks["check1"], self.dev.checks["check2"], final=True)
            passed = verdict.checks["execution_witness"].passed
            self.witness_status = "passed" if passed else "failed"
            if passed:
                return None
            if (self.report.fail_tag != "FAIL_EVIDENCE" or not self.report.unexercised_sites
                    or self.qa_extended or not self.extend or not self.baseline
                    or not self.spec.enable_qa_witness_extension):
                return verdict
            try:
                extended, error = self.extend(
                    self.baseline, self.report.unexercised_sites, self.directory / "qa_extension")
                if type(extended) is not CalibratedBaselineRecord or error or not extended.usable:
                    return verdict
                added = _extension_ids(self.baseline, extended, self.spec.qa_require_full_roles)
            except _RUNTIME_ERRORS:
                return verdict
            self.qa_extended = True
            self.baseline = extended
            with self._production("sandbox_dev_extended") as session:
                self._collect(session, added)
                self.dev = self._judge(*self._checks(dev=True))
            if self.dev.verdict != "PASS":
                return self.dev
        raise RuntimeError("Witness attempts exhausted")

    def _sealed_holdout(self, session: FirmAELiveSession | None) -> BinaryVerdict:
        sub = self.submission
        if (sub.candidate_sha256 != self.local.candidate_sha256
                or sha(sub.candidate_path) != self.local.candidate_sha256):
            return self._deferred("FAIL_EVIDENCE", "Candidate changed before sealed verification")
        self.holdout_started = True
        self._save_trials()
        held = (self.baseline.frozen_suite.inventory.holdout_case_ids
                if self.baseline and self.spec.strict_sealed_holdout else ())
        if session is None and (held or self.spec.enable_causal_redeploy):
            with self._production("sandbox_holdout") as fresh:
                return self._finish_production(fresh, held)
        return self._finish_production(session, held)

    def _finish_production(self, session, held: Sequence[str]) -> BinaryVerdict:
        if held:
            if self.reset:
                self.reset(session)
            self._collect(session, held)
        check1, check2 = self._checks(dev=False)
        if self.spec.enable_causal_redeploy and check1.passed and check2.passed:
            self.causal = verify_causal_redeploy(
                session, self.spec, self.phase0, self.submission.candidate_path,
                self.local.candidate_sha256, calibrated_baseline=self.baseline, reset_state_fn=self.reset)
        return self._judge(check1, check2, final=True)

    def _dev_verify(self, session: FirmAELiveSession) -> BinaryVerdict:
        ids = (self.baseline.frozen_suite.inventory.dev_case_ids
               if self.baseline and self.spec.strict_sealed_holdout else None)
        self._collect(session, ids)
        return self._judge(*self._checks(dev=True))

    def _run(self) -> BinaryVerdict:
        try:
            failure = self._check3_and_coverage()
        except _RUNTIME_ERRORS as exc:
            self.local = LocalPreservationVerdict(
                False, "FAIL_LOCAL_EQUIV", self.phase0.baseline_sha256, "", (),
                (f"Invalid submission evidence: {exc}",))
            return self._deferred("FAIL_EVIDENCE", "Could not verify submission evidence")
        if failure:
            return failure

        with self._production("sandbox_phase2") as session:
            self.dev = self._dev_verify(session)
            if self.spec.strict_sealed_holdout and self.dev.verdict != "PASS":
                return self.dev
            if self.skip_reason:
                return self._sealed_holdout(session)

        # The production session must be closed before building or booting a twin.
        failure = self._execution_witness()
        if failure:
            return failure
        return self._sealed_holdout(None)

    def run(self) -> Phase2Outcome:
        """Persist partial evidence even if a later session or reboot fails."""
        try:
            verdict = self._run()
        except _RUNTIME_ERRORS as exc:
            verdict = self._deferred("FAIL_INFRA", f"Phase 2 runtime failure: {exc}")
        self._save_trials()
        if self.baseline:
            save_json(self.directory / "dev_verdict.json", (self.dev or verdict).to_dict())
        save_json(self.directory / "verdict.json", verdict.to_dict())
        return Phase2Outcome(verdict, self.dev, self.report, self.holdout_started, self.qa_extended,
                             self.baseline if self.qa_extended else None)


def run_phase2_state_machine(
    case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, submission: SubmissionRecord | None,
    verify_dir: Path, *, session_factory: _SessionFactory | None = None,
    calibrated_baseline: CalibratedBaselineRecord | None = None, reset_state_fn: _ResetState | None = None,
    witness_runner: WitnessRunner | None = None, qa_extension_fn: _QAExtension | None = None,
    allow_qa_extension: bool = True,
) -> Phase2Outcome:
    """Gate sealed production verification on static checks, Dev and applicable witness evidence."""
    directory = Path(verify_dir).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    return _Verification(
        case_spec, phase0, submission, directory, session_factory or _default_session_factory,
        calibrated_baseline, reset_state_fn, witness_runner or run_execution_witness_session,
        qa_extension_fn if allow_qa_extension else None,
    ).run()


def run_phase2_independent_verify(
    case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, submission: SubmissionRecord | None,
    verify_dir: Path, *, session_factory: _SessionFactory | None = None,
    calibrated_baseline: CalibratedBaselineRecord | None = None, reset_state_fn: _ResetState | None = None,
    witness_runner: WitnessRunner | None = None, qa_extension_fn: _QAExtension | None = None,
    allow_qa_extension: bool = True,
) -> BinaryVerdict:
    """Preserve the verdict-only Phase 2 interface for existing callers."""
    return run_phase2_state_machine(
        case_spec, phase0, submission, verify_dir, session_factory=session_factory,
        calibrated_baseline=calibrated_baseline, reset_state_fn=reset_state_fn,
        witness_runner=witness_runner, qa_extension_fn=qa_extension_fn,
        allow_qa_extension=allow_qa_extension,
    ).verdict
