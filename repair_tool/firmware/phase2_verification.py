"""Independent verification of a production repair and its disposable execution twin."""
from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from ..errors import RUNTIME_ERRORS as _RUNTIME_ERRORS, RepairError
from ..storage import save_json, sha
from .endpoint_coverage import EndpointCoverageVerdict, evaluate_endpoint_coverage
from .ep_runner import (
    CalibratedBaselineRecord, apply_baseline_liveness as _apply_baseline_liveness,
    collect_candidate_trials, dev_control_id, filter_trials_by_ids, replay_causal_cases,
    partition_signals, validate_calibration, verified_extension_ids, with_liveness_readiness,
)
from .ep_suite import VALID_ROLES
from .execution_witness import (
    ExecutionWitnessReport, WitnessWorkloadError, WitnessTwin, build_execution_witness_twin, combine_execution_witness_reports,
    run_execution_witness_session, witness_tags,
)
from .implant import legacy_wrapper_source
from .local_preservation import (
    LocalPreservationVerdict, verify_artifact_preservation, verify_final_elf_preservation,
)
from .pipeline_inputs import (
    HttpProbeSpec, Phase0Artifacts, PipelineCaseSpec, SubmissionRecord,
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
from .review_artifacts import build_dev_summary_markdown
from .runtime_observations import ServiceLivenessObservation
from .runtimes.firmae_live import FirmAELiveSession
from .v3_verifier import (
    BinaryVerdict,
    CausalRedeployRecord,
    CheckResult,
    ExpectedTestInventory,
    NormalTrialRecord,
    ReviewVerdict,
    SafetyTrialRecord,
    adjudicate_binary_verdict,
    evaluate_check1_safety_and_state,
    evaluate_check2_functional_equivalence,
)


def _deferred_check(name: str, fail_tag: str, reason: str) -> CheckResult:
    return CheckResult(name, False, fail_tag, (reason,), {"fail_tags": (fail_tag,)})


def _load_c_sources(path: Path) -> dict[int, str]:
    def unique_sites(pairs: list[tuple[str, object]]) -> dict[str, object]:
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
    normal_trials: list[NormalTrialRecord], safety_trials: list[SafetyTrialRecord], *,
    normal_only: bool = False,
) -> ExpectedTestInventory:
    """Mirror baseline ordering and retain completed trials if a later probe fails."""
    inventory = ExpectedTestInventory(
        safety_case_ids=tuple(probe.case_id for probe in case_spec.safety_probes),
        normal_case_ids=tuple(probe.case_id for probe in case_spec.normal_probes),
        normal_corpus_provenance=case_spec.normal_corpus_provenance, evidence_mode="live",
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

    if normal_only:
        return inventory
    for probe in case_spec.safety_probes:
        safety_trials.append(_legacy_safety_trial(session, case_spec, phase0, probe))
    return inventory


def _legacy_safety_trial(
    session: FirmAELiveSession, spec: PipelineCaseSpec, phase0: Phase0Artifacts, probe: HttpProbeSpec,
) -> SafetyTrialRecord:
    before = session.snapshot_nvram()
    offset = session.serial_offset()
    http = _probe_and_settle(session, probe)
    fs = session.check_markers(spec.marker_paths) if spec.marker_paths else None
    marker = _combine_markers(fs, http, probe.response_marker_substrings)
    live = session.check_service_alive(
        readiness=spec.readiness_spec(), probe_path=spec.ready_path, port=spec.ready_port,
        process_name=spec.process_name, serial_offset=offset)
    live = _apply_baseline_liveness(live, vuln_class=spec.vuln_class,
                                    baseline_normal_signals=phase0.baseline_normal_serial_signals)
    return SafetyTrialRecord(
        probe.case_id, probe.site_vaddr, http, marker, live, before, session.snapshot_nvram(),
        probe.expect_rejected_cleanly, probe.expected_tier2_literal_accepted,
        expected_policy_denied=spec.vuln_class == "access_control")


def _replay_legacy_fault(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, *, candidate: bool,
) -> tuple[bool, tuple[str, ...]]:
    probe = next(
        (p for p in case_spec.safety_probes if p.case_id in phase0.reproduced_safety_case_ids),
        case_spec.safety_probes[0],
    )
    if candidate:
        trial = _legacy_safety_trial(session, case_spec, phase0, probe)
        inventory = ExpectedTestInventory(
            (probe.case_id,), tuple(p.case_id for p in case_spec.normal_probes),
            case_spec.normal_corpus_provenance, case_spec.require_persistent_nvram_check, evidence_mode="live")
        check = evaluate_check1_safety_and_state(inventory, (trial,), vuln_class=case_spec.vuln_class)
        reproduced = _fault_observed(case_spec.vuln_class, trial.http, trial.marker, trial.liveness)
        tags = set(check.details["fail_tags"])
        if reproduced:
            tags.add("FAIL_SAFETY")
        return not reproduced and check.passed, tuple(sorted(tags))

    offset = session.serial_offset()
    obs = _probe_and_settle(session, probe)
    fs = session.check_markers(case_spec.marker_paths) if case_spec.marker_paths else None
    marker = _combine_markers(fs, obs, probe.response_marker_substrings)
    live = session.check_service_alive(
        readiness=case_spec.readiness_spec(),
        probe_path=case_spec.ready_path, port=case_spec.ready_port,
        process_name=case_spec.process_name, serial_offset=offset,
    )
    return _fault_observed(case_spec.vuln_class, obs, marker, live), ()


def verify_causal_redeploy(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts,
    candidate_path: Path, candidate_sha256: str, *,
    calibrated_baseline: CalibratedBaselineRecord | None = None,
    reset_state_fn: _ResetState | None = None,
) -> CausalRedeployRecord:
    """Verify the second A and B deployments against the original measured pair."""
    def replay(candidate: bool) -> tuple[bool, bool | None, tuple[str, ...]]:
        _settle_after_ready(case_spec)
        if calibrated_baseline is not None:
            passed, normal = with_liveness_readiness(replay_causal_cases)(
                calibrated_baseline, session, candidate=candidate,
                **_trial_options(case_spec, reset_state_fn))
            return passed, normal, ()
        passed, failure_tags = _replay_legacy_fault(session, case_spec, phase0, candidate=candidate)
        return passed, None, failure_tags

    boot = dict(ready_path=case_spec.ready_path, ready_port=case_spec.ready_port,
                ready_timeout=case_spec.ready_timeout, readiness=case_spec.readiness_spec())
    rb = session.rollback_and_reboot(case_spec.target_rel, **boot)
    rb_sha_ok = rb.get("live_verified") is True and rb.get("sha256") == phase0.baseline_sha256
    reproduced, rb_normal, _ = replay(False)

    rd = session.replace_target_and_reboot(case_spec.target_rel, candidate_path, **boot)
    rd_sha_ok = rd.get("live_verified") is True and rd.get("sha256") == candidate_sha256
    blocked, rd_normal, failures = replay(True)
    control_required = (calibrated_baseline is not None
                        and dev_control_id(calibrated_baseline.frozen_suite) is not None)
    normal_ok = rd_normal is True if control_required else rd_normal is not False
    return CausalRedeployRecord(
        rollback_baseline_sha_matched=rb_sha_ok, rollback_fault_reproduced=reproduced,
        redeploy_candidate_sha_matched=rd_sha_ok, redeploy_checks_passed=blocked and normal_ok,
        rollback_normal_passed=rb_normal, redeploy_normal_passed=rd_normal,
        redeploy_fault_blocked=blocked,
        redeploy_telemetry_complete=False if "FAIL_INFRA" in failures else None,
        redeploy_state_preserved=False if "FAIL_STATE_CORRUPTION" in failures else None,
        redeploy_safety_passed=False if "FAIL_SAFETY" in failures else None,
    )


WitnessRunner = Callable[..., ExecutionWitnessReport]
"""A replacement for the disposable twin session runner."""
ReviewFn = Callable[[Path, str, Path, Path], ReviewVerdict | None]
"""Review the candidate against a controller-projected Dev summary in a fresh directory."""
_QAExtension = Callable[
    [CalibratedBaselineRecord, tuple[int, ...], Path], tuple[CalibratedBaselineRecord | None, str | None]
]


@dataclass(frozen=True, slots=True)
class Phase2Outcome:
    """Return the verdict, feedback boundary and any stronger baseline for later rounds."""

    verdict: BinaryVerdict
    dev_verdict: BinaryVerdict | None
    witness_report: ExecutionWitnessReport | None
    holdout_started: bool
    qa_extended: bool = False
    extended_calibrated_baseline: CalibratedBaselineRecord | None = None
    review_verdict: ReviewVerdict | None = None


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
    validate_calibration(extended, require_full_roles=require_full_roles)
    added = verified_extension_ids(
        original.frozen_suite, extended.frozen_suite, require_full_roles=require_full_roles)
    if (not extended.preserves_policy(original)
            or extended.idle_nvram_sample_status != original.idle_nvram_sample_status
            or extended.nvram_volatility_policy != original.nvram_volatility_policy
            or extended.idle_nvram_drift_samples != original.idle_nvram_drift_samples
            or extended.execution_isolation != original.execution_isolation
            or extended.dev_extension_case_ids != original.dev_extension_case_ids + added
            or original.baseline_sha256 != extended.baseline_sha256
            or original.vuln_class != extended.vuln_class
            or original.require_persistent_nvram_check != extended.require_persistent_nvram_check
            or original.reproduced_case_ids != extended.reproduced_case_ids
            or original.baseline_normal_serial_signals != extended.baseline_normal_serial_signals
            or set(extended.valid_baselines) != set(original.valid_baselines).union(added)
            or any(extended.valid_baselines[k] != v for k, v in original.valid_baselines.items())):
        raise ValueError("Invalid extended calibration or changed original evidence")
    return added


class _WitnessRegression(RuntimeError):
    """Retain the complete functional decision, including any missing evidence."""

    def __init__(self, check2: CheckResult) -> None:
        self.check2 = check2
        super().__init__("Witness valid cases failed functional equivalence: " + "; ".join(check2.reasons))


class _Verification:
    """Keep evidence local to a single attempt, including partially completed trials."""

    def __init__(self, spec: PipelineCaseSpec, phase0: Phase0Artifacts, submission: SubmissionRecord | None,
                 directory: Path, factory: _SessionFactory, baseline: CalibratedBaselineRecord | None,
                 reset: _ResetState | None, runner: WitnessRunner, extend: _QAExtension | None,
                 review_fn: ReviewFn | None = None) -> None:
        self.spec, self.phase0, self.submission = spec, phase0, submission
        self.directory, self.factory = directory, factory
        self.baseline, self.reset = baseline, reset
        self.runner, self.extend = runner, extend
        self.review_fn = review_fn
        self.review: ReviewVerdict | None = None
        self.review_status = "not_run" if spec.enable_independent_reviewer else "disabled"
        self.dev_details: dict[str, Any] = {}
        self.normal: list[NormalTrialRecord] = []
        self.safety: list[SafetyTrialRecord] = []
        self.causal: CausalRedeployRecord | None = None
        self.dev: BinaryVerdict | None = None
        self.latest_checks: dict[str, CheckResult] | None = None
        self.report: ExecutionWitnessReport | None = None
        self.holdout_started = self.qa_extended = False
        self.qa_extension_info: dict[str, Any] = {
            "attempted": False, "status": "not_attempted", "stage": None, "error_type": None,
            "error": None, "added_case_ids": (), "parent_suite_sha256": None,
        }
        self._twin: WitnessTwin | None = None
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
            "qa_extension": self.qa_extension_info,
            "execution_witness": witness,
            "execution_witness_status": self.witness_status,
            "review_status": self.review_status,
            "review_verdict": self.review.to_dict() if self.review else None,
        })

    def _judge(self, check1: CheckResult, check2: CheckResult, *, final: bool = False) -> BinaryVerdict:
        return adjudicate_binary_verdict(
            baseline_sha256=self.phase0.baseline_sha256, candidate_sha256=self.local.candidate_sha256,
            structural_ok=self.submission is not None, check1=check1, check2=check2,
            check3=self.local, coverage_verdict=self.coverage, causal_redeploy=self.causal,
            execution_witness=self.report if final else None,
            review=self.review,
        )

    def _deferred(self, tag: str, reason: str) -> BinaryVerdict:
        observed = self.latest_checks
        if observed is None and getattr(self, "inventory", None) is not None and (self.normal or self.safety):
            try:
                c1, c2 = self._checks(dev=not self.holdout_started)
                observed = {"check1": c1, "check2": c2}
            except _RUNTIME_ERRORS:
                observed = None

        def deferred(name: str) -> CheckResult:
            previous = (observed[name] if observed
                        else self.dev.checks[name] if self.dev else None)
            if previous is None or previous.passed:
                return _deferred_check(name, tag, reason)
            prior = previous.details.get("fail_tags", (previous.fail_tag,))
            tags = tuple(dict.fromkeys((tag, *prior)))
            return CheckResult(name, False, tag, previous.reasons + (reason,),
                               {**previous.details, "fail_tags": tags})

        return self._judge(deferred("check1"), deferred("check2"), final=self.holdout_started)

    def _validate_baseline(self) -> None:
        baseline = self.baseline
        if self.local.baseline_sha256 != self.phase0.baseline_sha256:
            raise ValueError("Verification baseline digest mismatch")
        if baseline is None:
            return
        if (baseline.baseline_sha256 != self.phase0.baseline_sha256
                or baseline.vuln_class != self.spec.vuln_class
                or baseline.require_persistent_nvram_check != self.spec.require_persistent_nvram_check):
            raise ValueError("Mismatched calibrated baseline")
        if self.spec.require_nonempty_holdout and not baseline.frozen_suite.inventory.holdout_case_ids:
            raise ValueError("A non-empty holdout is required")
        validate_calibration(baseline, require_full_roles=self.spec.qa_require_full_roles)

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
        if self.spec.enable_phase0b_qa and self.baseline is None:
            return self._deferred("FAIL_EVIDENCE", "QA mode requires a calibrated baseline")
        try:
            self._validate_baseline()
        except _RUNTIME_ERRORS as exc:
            return self._deferred("FAIL_EVIDENCE", f"Invalid baseline evidence: {exc}")
        return None

    @contextmanager
    def _production(self, name: str) -> Iterator[FirmAELiveSession]:
        assert self.submission is not None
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
        held = self.baseline.frozen_suite.inventory.holdout_case_ids
        if ids is None or (not self.holdout_started and not set(held).isdisjoint(ids)):
            raise ValueError("Expected explicit Dev cases before sealed verification")
        def keep_partial(
            inventory: ExpectedTestInventory, normal: list[NormalTrialRecord],
            safety: list[SafetyTrialRecord],
        ) -> None:
            self.inventory = inventory
            self.normal.extend(normal)
            self.safety.extend(safety)

        options = _trial_options(self.spec, self.reset)
        params = inspect.signature(collect_candidate_trials).parameters
        if "on_partial" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            options["on_partial"] = keep_partial
        self.inventory, normal, safety, details = collect_candidate_trials(
            self.baseline, session, case_ids=ids, **options)
        if not self.holdout_started and self.spec.enable_independent_reviewer:
            self.dev_details.update((key, details[key]) for key in ids if key in details)
        self.normal.extend(normal)
        self.safety.extend(safety)

    def _checks(self, *, dev: bool) -> tuple[CheckResult, CheckResult]:
        inventory, safety, normal = self.inventory, self.safety, self.normal
        if dev and self.baseline:
            inventory, safety, normal = filter_trials_by_ids(
                inventory, safety, normal, self.baseline.frozen_suite.inventory.dev_case_ids)
        return (evaluate_check1_safety_and_state(inventory, safety, vuln_class=self.spec.vuln_class),
                evaluate_check2_functional_equivalence(inventory, normal))

    def _valid_cases_for(
        self, ids: tuple[str, ...],
    ) -> Callable[[FirmAELiveSession], tuple[str, ...]]:
        def execute(session: FirmAELiveSession) -> tuple[str, ...]:
            _settle_after_ready(self.spec)
            if self.baseline is None:
                normal: list[NormalTrialRecord] = []
                inventory = _collect_legacy_trials(
                    session, self.spec, self.phase0, normal, [], normal_only=True)
            else:
                inventory, normal, _, _ = collect_candidate_trials(
                    self.baseline, session, case_ids=ids, **_trial_options(self.spec, self.reset))
            check2 = evaluate_check2_functional_equivalence(replace(inventory, normal_case_ids=ids), normal)
            if not check2.passed:
                raise _WitnessRegression(check2)
            return tuple(t.case_id for t in normal)

        return execute

    def _witness_failure(self, reason: str, *, infra: bool = False,
                         check2: CheckResult | None = None) -> ExecutionWitnessReport:
        if check2 is not None:
            tags = check2.details.get("fail_tags", (check2.fail_tag,))
        else:
            tags = ("FAIL_INFRA" if infra else "FAIL_EVIDENCE",)
        return ExecutionWitnessReport(
            self.local.candidate_sha256, self.phase0.baseline_sha256, None, False,
            tags[0], (), (), (), (reason,), fail_tags=tags)

    def _build_twin(self) -> ExecutionWitnessReport | None:
        assert self.submission is not None
        if not self.sources or not self.patch.get("implants"):
            return self._witness_failure("Missing C source for implanted sites")
        try:
            artifacts = {row["site"]: row for row in self.patch.get("artifacts", ())}
            if len(artifacts) != len(self.patch.get("artifacts", ())):
                return self._witness_failure("Duplicate source artifacts")
            for implant in self.patch["implants"]:
                site = implant["site"]
                artifact = artifacts.get(site)
                if not artifact or artifact.get("mode", implant["mode"]) != implant["mode"]:
                    return self._witness_failure(f"Missing or mismatched source artifact at {site:#x}")
                source = self.sources[site]
                if "input_source_sha256" in artifact:
                    recorded = artifact["input_source_sha256"]
                else:
                    recorded = artifact.get("source_sha256")
                    if implant["mode"] == "wrapper":
                        source = legacy_wrapper_source(self.phase0.target_binary, site, source)
                if hashlib.sha256(source.encode("utf-8")).hexdigest() != recorded:
                    return self._witness_failure("Witness source differs from production source")
        except (RepairError, ValueError, LookupError, TypeError, AttributeError, OSError) as exc:
            return self._witness_failure(f"Invalid source artifact: {exc}")
        try:
            self._twin = build_execution_witness_twin(
                self.phase0.target_binary, self.submission.candidate_path, self.patch,
                self.sources, self.directory / "witness_twin")
        except RepairError as exc:
            return self._witness_failure(f"Cannot build execution witness: {exc}",
                                         infra=exc.status == "infrastructure_failed")
        except (ValueError, KeyError, TypeError) as exc:
            return self._witness_failure(f"Cannot build execution witness: {exc}")
        return None

    def _measure(self, sandbox: str, ids: tuple[str, ...]) -> ExecutionWitnessReport:
        twin = self._twin
        if twin is None:
            raise RuntimeError("Missing witness twin")
        observed_calls: list[tuple[str, ...]] = []
        execute = self._valid_cases_for(ids)
        signals = (partition_signals(self.baseline, ids) if self.baseline
                   else self.phase0.baseline_normal_serial_signals)

        def tracked(current: FirmAELiveSession) -> tuple[str, ...]:
            observed_calls.append(())
            if current is not session or len(observed_calls) != 1:
                return ()
            observed_calls[0] = execute(current)
            return observed_calls[0]

        session = self.factory(self.spec, self.directory / sandbox)
        cleanup_error = ""
        callback_failed = False
        try:
            report = self.runner(
                session, self.spec.target_rel, twin["twin_path"], twin["specs"], tracked,
                candidate_sha256=self.local.candidate_sha256, baseline_sha256=self.phase0.baseline_sha256,
                readiness=self.spec.readiness_spec(), reset_state_fn=self.reset,
                baseline_normal_serial_signals=signals, vuln_class=self.spec.vuln_class)
        except (_WitnessRegression, WitnessWorkloadError) as exc:
            callback_failed = True
            cause = exc.__cause__ if isinstance(exc, WitnessWorkloadError) else exc
            check = cause.check2 if isinstance(cause, _WitnessRegression) else None
            report = self._witness_failure(str(exc), infra=True, check2=check)
            if isinstance(exc, WitnessWorkloadError):
                tags = witness_tags((*report.fail_tags, "FAIL_FUNCTIONAL" if exc.crashes else "FAIL_INFRA"))
                report = replace(report, fail_tag=tags[0], fail_tags=tags)
        finally:
            try:
                session.close()
            except _RUNTIME_ERRORS as exc:
                cleanup_error = f"Witness session cleanup failed: {type(exc).__name__}: {exc}"
        if type(report) is not ExecutionWitnessReport:
            return self._witness_failure("Missing execution witness report")
        if cleanup_error:
            tags = witness_tags((*report.fail_tags, "FAIL_INFRA"))
            report = replace(report, passed=False, fail_tag=tags[0], fail_tags=tags,
                             reasons=(*report.reasons, cleanup_error))
        if callback_failed:
            return report
        bound = (report.twin_sha256 == twin["twin_sha256"]
                 and report.candidate_sha256 == self.local.candidate_sha256
                 and report.baseline_sha256 == self.phase0.baseline_sha256)
        if (bound and not report.passed and not report.executed_case_ids and not observed_calls
                and any("Pre-workload marker" in r or "Marker path pre-populated" in r for r in report.reasons)):
            return report
        actual = tuple((s.site_vaddr, s.mode, s.hit_path, s.allow_path) for s in report.sites)
        expected = tuple((s.site_vaddr, s.mode, s.hit_marker, s.allow_marker) for s in twin["specs"])
        if not bound or actual != expected or observed_calls != [ids] or report.executed_case_ids != ids:
            if report.fail_tag == "FAIL_INFRA":
                return replace(report, twin_sha256=None)
            return self._witness_failure("Execution witness workload, twin or site mismatch")
        return report

    def _extend_dev(self) -> tuple[str, ...]:
        if not self.baseline or not self.extend or not self.report:
            return ()
        info = self.qa_extension_info
        info.update(attempted=True, status="failed", stage="extend",
                    parent_suite_sha256=self.baseline.frozen_suite.suite_sha256)
        qa_ext_dir = self.directory / "qa_extension"
        try:
            extended, error = self.extend(
                self.baseline, self.report.unexercised_sites, qa_ext_dir)
            if error or type(extended) is not CalibratedBaselineRecord:
                if (qa_ext_dir / "frozen" / "ep_suite.py").is_file() or (error and "calibration" in error.lower()):
                    info.update(stage="calibration")
                info.update(error_type="QAExtensionError", error=error or "Missing extended calibration")
                return ()
            if not extended.usable or extended.issues:
                info.update(stage="calibration", error_type="CalibrationError",
                            error="; ".join(extended.issues) or "Unusable extended calibration")
                return ()
            info.update(stage="validate", status="validation_failed")
            added = _extension_ids(self.baseline, extended, self.spec.qa_require_full_roles)
        except _RUNTIME_ERRORS as exc:
            if info["stage"] == "extend" and (
                    (qa_ext_dir / "frozen" / "ep_suite.py").is_file() or "calibration" in str(exc).lower()):
                info.update(stage="calibration")
            info.update(error_type=type(exc).__name__, error=str(exc))
            return ()
        self.qa_extended = True
        self.baseline = extended
        info.update(added_case_ids=added)
        return added

    def _witness_verdict(self) -> BinaryVerdict | None:
        assert self.report is not None and self.dev is not None
        save_json(self.directory / "execution_witness.json", self.report.to_dict())
        verdict = self._judge(self.dev.checks["check1"], self.dev.checks["check2"], final=True)
        passed = verdict.checks["execution_witness"].passed
        self.witness_status = "passed" if passed else "failed"
        return None if passed else verdict

    def _witness_batch(self, ids: tuple[str, ...], *, extended: bool = False) -> ExecutionWitnessReport:
        try:
            if extended:
                return self._measure("sandbox_witness_extended", ids)
            return self._build_twin() or self._measure("sandbox_witness", ids)
        except _RUNTIME_ERRORS as exc:
            return self._witness_failure(f"Witness session failed: {exc}", infra=True)

    def _execution_witness(self, ext_dev: tuple[str, ...]) -> BinaryVerdict | None:
        if self.baseline:
            split = self.baseline.frozen_suite.inventory
            ids = tuple(c.case_id for c in split.cases if c.role in VALID_ROLES
                        and c.case_id in split.dev_case_ids and c.case_id not in ext_dev)
        else:
            ids = tuple(probe.case_id for probe in self.spec.normal_probes)
        initial = self.report = self._witness_batch(ids)
        if not initial.twin_sha256 or not initial.executed_case_ids:
            return self._witness_verdict()
        gaps = {f"Site {site:#x} unexercised" for site in initial.unexercised_sites}
        if not ext_dev and (
                initial.fail_tag != "FAIL_EVIDENCE" or not gaps or set(initial.reasons) != gaps
                or initial.rejected_sites or not self.extend or not self.baseline
                or self.baseline.dev_extension_case_ids or not self.spec.enable_qa_witness_extension):
            return self._witness_verdict()

        save_json(self.directory / "execution_witness_initial.json", initial.to_dict())
        if not ext_dev:
            verdict = self._witness_verdict()
            ext_dev = self._extend_dev()
            if not ext_dev:
                return verdict
            self.qa_extension_info.update(stage="extended_dev", status="extended_dev_failed")
            with self._production("sandbox_dev_extended") as session:
                self._collect(session, ext_dev)
                self.dev = self._judge(*self._checks(dev=True))
            if self.dev.verdict != "PASS":
                return self.dev

        self.qa_extension_info.update(stage="extended_witness", status="extended_witness_failed")
        extra = self._witness_batch(ext_dev, extended=True)
        if extra.twin_sha256 and extra.executed_case_ids:
            self.report = combine_execution_witness_reports(initial, extra)
        else:
            # A failed boot or incomplete trace has no batch identity to merge.
            tags = witness_tags(initial.fail_tags + extra.fail_tags)
            self.report = replace(initial, passed=False, fail_tag=tags[0], fail_tags=tags,
                                  reasons=initial.reasons + extra.reasons)
        verdict = self._witness_verdict()
        if verdict is None:
            self.qa_extension_info.update(stage="complete", status="accepted")
        else:
            self.qa_extension_info.update(error="; ".join(self.report.reasons))
        return verdict

    @property
    def _isolated(self) -> bool:
        return (self.baseline is not None and self.baseline.execution_isolation == "partition_isolated"
                and self.reset is None)

    @property
    def _held(self) -> tuple[str, ...]:
        if self.baseline is not None:
            return self.baseline.frozen_suite.inventory.holdout_case_ids
        return ()

    def _pair_matches(self) -> bool:
        sub = self.submission
        try:
            return (sub is not None and sub.candidate_path.is_file() and self.phase0.target_binary.is_file()
                    and sub.candidate_sha256 == self.local.candidate_sha256 == sha(sub.candidate_path)
                    and self.phase0.baseline_sha256 == self.local.baseline_sha256 == sha(self.phase0.target_binary))
        except OSError:
            return False

    def _review_failure(self, status: str, reason: str) -> BinaryVerdict:
        assert self.dev is not None
        self.review_status = status
        tag = "FAIL_INFRA" if status == "infra_error" else "FAIL_EVIDENCE"
        passed = self._judge(self.dev.checks["check1"], self.dev.checks["check2"], final=True)
        checks = {**passed.checks, "review": _deferred_check("review", tag, reason)}
        return BinaryVerdict.from_checks(passed.baseline_sha256, passed.candidate_sha256, checks)

    def _independent_review(self) -> BinaryVerdict | None:
        assert self.dev is not None and self.submission is not None
        summary = self.directory / "dev_summary.md"
        dev_ids = set(self.baseline.frozen_suite.inventory.dev_case_ids) if self.baseline else None
        trials = [t for t in (*self.normal, *self.safety) if dev_ids is None or t.case_id in dev_ids]
        summary.write_text(build_dev_summary_markdown(
            self.dev, trials, self.dev_details, self.local.safety_warnings,
            self.witness_status, self.report, self._held), encoding="utf-8", newline="\n")
        summary.chmod(0o444)
        if self.review_fn is None:
            return self._review_failure("missing", "Independent review callback required")
        directory = self.directory / "review"
        directory.mkdir(exist_ok=True)
        try:
            review = self.review_fn(self.submission.candidate_path, self.local.candidate_sha256,
                                    summary, directory)
            if type(review) is not ReviewVerdict:
                raise ValueError("Missing review")
            # Revalidate even records supplied by an external callback.
            review = ReviewVerdict.from_dict(review.to_dict())
        except (TypeError, ValueError, LookupError, AttributeError, RecursionError):
            return self._review_failure("invalid", "Missing or malformed independent review")
        except _RUNTIME_ERRORS:
            return self._review_failure("infra_error", "Independent reviewer execution failed")
        if (review.baseline_sha256 != self.phase0.baseline_sha256
                or review.candidate_sha256 != self.local.candidate_sha256 or not self._pair_matches()):
            return self._review_failure("mismatch", "Independent review used a different artifact pair")
        self.review = review
        self.review_status = review.decision
        save_json(self.directory / "review_verdict.json", review.to_dict())
        if review.decision != "ACCEPT":
            return self._judge(self.dev.checks["check1"], self.dev.checks["check2"], final=True)
        return None

    def _sealed_holdout(self, session: FirmAELiveSession | None) -> BinaryVerdict:
        if not self._pair_matches():
            return self._deferred("FAIL_EVIDENCE", "Baseline or candidate artifact changed during verification")
        if self.spec.enable_independent_reviewer:
            failure = self._independent_review()
            if failure:
                return failure
        held = self._held
        if held:
            self.holdout_started = True
            self._save_trials()
        if session is None and (held or self.spec.enable_causal_redeploy):
            with self._production("sandbox_holdout") as fresh:
                return self._finish_production(fresh, held)
        return self._finish_production(session, held)

    def _finish_production(self, session: FirmAELiveSession | None, held: Sequence[str]) -> BinaryVerdict:
        if held:
            assert session is not None
            if self.reset:
                self.reset(session)
            self._collect(session, held)
        check1, check2 = self._checks(dev=False)
        self.latest_checks = {"check1": check1, "check2": check2}
        if self.spec.enable_causal_redeploy and check1.passed and check2.passed:
            assert session is not None and self.submission is not None
            self.causal = verify_causal_redeploy(
                session, self.spec, self.phase0, self.submission.candidate_path,
                self.local.candidate_sha256, calibrated_baseline=self.baseline, reset_state_fn=self.reset)
        return self._judge(check1, check2, final=True)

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

        ext_dev = self.baseline.dev_extension_case_ids if self.baseline else ()
        ids: tuple[str, ...] | None = None
        sandbox = "sandbox_phase2"
        if self.baseline is not None:
            ids = tuple(key for key in self.baseline.frozen_suite.inventory.dev_case_ids if key not in ext_dev)
        if ext_dev and not self.reset:
            with self._production(sandbox) as session:
                self._collect(session, ids)
            sandbox, ids = "sandbox_dev_extended", ext_dev

        if ext_dev and not self.skip_reason:
            self.qa_extension_info.update(stage="extended_dev", status="extended_dev_failed",
                                          added_case_ids=ext_dev)
        with self._production(sandbox) as session:
            self._collect(session, ids)
            if ext_dev and self.reset:
                self.reset(session)
                self._collect(session, ext_dev)
            self.dev = self._judge(*self._checks(dev=True))
            if self.dev.verdict != "PASS":
                return self.dev
            if self.skip_reason and not (self._isolated and self._held):
                return self._sealed_holdout(session)

        if not self.skip_reason:
            if ext_dev:
                self.qa_extension_info.update(stage="extended_witness", status="extended_witness_failed")
            failure = self._execution_witness(ext_dev)
            if failure:
                return failure
        return self._sealed_holdout(None)

    def run(self) -> Phase2Outcome:
        """Persist partial evidence even if a later session or reboot fails."""
        try:
            verdict = self._run()
        except _RUNTIME_ERRORS as exc:
            verdict = self._deferred("FAIL_INFRA", f"Phase 2 runtime failure: {exc}")
        finally:
            self._save_trials()
        if verdict.verdict == "PASS" and not self._pair_matches():
            verdict = self._deferred("FAIL_EVIDENCE", "Baseline or candidate artifact changed during verification")
        save_json(self.directory / "verdict.json", verdict.to_dict())
        if self.baseline:
            save_json(self.directory / "dev_verdict.json", (self.dev or verdict).to_dict())
        return Phase2Outcome(verdict, self.dev, self.report, self.holdout_started, self.qa_extended,
                             self.baseline if self.qa_extended else None, self.review)


def run_phase2_state_machine(
    case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, submission: SubmissionRecord | None,
    verify_dir: Path, *, session_factory: _SessionFactory | None = None,
    calibrated_baseline: CalibratedBaselineRecord | None = None, reset_state_fn: _ResetState | None = None,
    witness_runner: WitnessRunner | None = None, qa_extension_fn: _QAExtension | None = None,
    allow_qa_extension: bool = True, review_fn: ReviewFn | None = None,
) -> Phase2Outcome:
    """Gate sealed verification on static checks, Dev, applicable witness evidence and review."""
    directory = Path(verify_dir).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    return _Verification(
        case_spec, phase0, submission, directory, session_factory or _default_session_factory,
        calibrated_baseline, reset_state_fn, witness_runner or run_execution_witness_session,
        qa_extension_fn if allow_qa_extension else None, review_fn,
    ).run()


def run_phase2_independent_verify(
    case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, submission: SubmissionRecord | None,
    verify_dir: Path, *, session_factory: _SessionFactory | None = None,
    calibrated_baseline: CalibratedBaselineRecord | None = None, reset_state_fn: _ResetState | None = None,
    witness_runner: WitnessRunner | None = None, qa_extension_fn: _QAExtension | None = None,
    allow_qa_extension: bool = True, review_fn: ReviewFn | None = None,
) -> BinaryVerdict:
    """Preserve the verdict-only Phase 2 interface for existing callers."""
    return run_phase2_state_machine(
        case_spec, phase0, submission, verify_dir, session_factory=session_factory,
        calibrated_baseline=calibrated_baseline, reset_state_fn=reset_state_fn,
        witness_runner=witness_runner, qa_extension_fn=qa_extension_fn,
        allow_qa_extension=allow_qa_extension, review_fn=review_fn,
    ).verdict
