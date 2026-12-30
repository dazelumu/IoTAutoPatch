"""Adjudicate frozen evidence independently of repair generation and execution."""
from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Literal, Self

from .access_policy import access_denied as _denied, candidate_access, exchange_completed, service_alive
from .ep_assertions import Expectation, protected_assertions
from .endpoint_coverage import EndpointCoverageVerdict
from .execution_witness import ExecutionWitnessReport
from .local_preservation import LocalPreservationVerdict
from .response_normalization import normalized_location
from .runtime_observations import (
    HttpObservation, MarkerObservation, NvramSnapshot, NvramVolatilityPolicy,
    ServiceLivenessObservation, diff_nvram, effective_nvram_delta, effective_nvram_diff,
    http_exchange_completed, nvram_deltas_match, nvram_semantic_delta, usable_response as _usable,
)
from .v3_contracts import is_site_vaddr, validate_sha256
from .verification_records import (
    VerificationRecord, as_record, freeze_json, require_bool, require_text,
)

# The first applicable tag is primary. Preserve every other diagnosis for retry.
_PRIORITY = (
    "FAIL_INFRA", "FAIL_EVIDENCE", "FAIL_GENERATION", "FAIL_COVERAGE",
    "FAIL_SAFETY", "FAIL_STATE_CORRUPTION", "FAIL_FUNCTIONAL", "FAIL_LOCAL_EQUIV",
)
CLOSED_FAIL_TAGS = frozenset(_PRIORITY)
_REVIEW_FAILURES = {"REVISE": "FAIL_SAFETY", "INCONCLUSIVE": "FAIL_EVIDENCE"}


@dataclass(frozen=True, slots=True)
class ReviewVerdict(VerificationRecord):
    """Bind an independent review to the controller's measured artifact pair."""

    decision: Literal["ACCEPT", "REVISE", "INCONCLUSIVE"]
    candidate_sha256: str
    baseline_sha256: str
    feedback: str = ""

    def __post_init__(self) -> None:
        if type(self.decision) is not str or self.decision not in ("ACCEPT", "REVISE", "INCONCLUSIVE"):
            raise ValueError("Invalid independent review decision")
        validate_sha256(self.candidate_sha256, "candidate_sha256")
        validate_sha256(self.baseline_sha256, "baseline_sha256")
        if self.decision in ("REVISE", "INCONCLUSIVE") and (
                not isinstance(self.feedback, str) or not self.feedback.strip()):
            raise ValueError("feedback is required for REVISE or INCONCLUSIVE")
        if type(self.feedback) is not str or len(self.feedback) > 8192:
            raise ValueError("Invalid independent review feedback")
        self.feedback.encode("utf-8")


@dataclass(frozen=True, slots=True)
class ExpectedTestInventory(VerificationRecord):
    """Declare the complete case sets and independent normal corpus before testing."""

    safety_case_ids: tuple[str, ...]
    normal_case_ids: tuple[str, ...]
    normal_corpus_provenance: str
    require_persistent_nvram_check: bool
    evidence_mode: Literal["legacy", "live", "ep"] = "legacy"
    nvram_volatility_policy: NvramVolatilityPolicy = NvramVolatilityPolicy()

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read inventories recorded before evidence modes and volatility policies."""
        return super(ExpectedTestInventory, cls).from_dict({
            "evidence_mode": "legacy", "nvram_volatility_policy": NvramVolatilityPolicy().to_dict(),
            **data,
        })

    def __post_init__(self):
        self._strings("safety_case_ids", inventory=True)
        self._strings("normal_case_ids", inventory=True)
        require_bool(self.require_persistent_nvram_check, "require_persistent_nvram_check")
        if type(self.evidence_mode) is not str or self.evidence_mode not in ("legacy", "live", "ep"):
            raise ValueError("Invalid evidence_mode")
        self._nested("nvram_volatility_policy", NvramVolatilityPolicy)
        require_text(self.normal_corpus_provenance, "normal_corpus_provenance")
        source = self.normal_corpus_provenance.casefold()
        if "generator_capacity" in source or "inferred_n_obj" in source:
            raise ValueError("Normal cases must be independent of generator bounds")


@dataclass(frozen=True, slots=True)
class SafetyTrialRecord(VerificationRecord):
    """Record one safety case and the state on both sides of its request."""

    case_id: str
    site_vaddr: int | None
    http: HttpObservation
    marker: MarkerObservation | None
    liveness: ServiceLivenessObservation
    nvram_before: NvramSnapshot
    nvram_after: NvramSnapshot
    expect_rejected_cleanly: bool
    expected_tier2_literal_accepted: bool = False
    expected_policy_denied: bool = False
    policy_satisfied: bool | None = None
    worker_failed: bool = False
    business_observation: HttpObservation | None = None
    protected_observation_indices: tuple[int, ...] = ()
    policy_decision_reason: str = ""
    marker_backed_access_control: bool = False
    observations: tuple[HttpObservation, ...] = ()
    marker_before: MarkerObservation | None = None
    filesystem_marker_paths: tuple[str, ...] = ()
    denial_assertions: tuple[Expectation, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Accept earlier safety records without policy evidence."""
        return super(SafetyTrialRecord, cls).from_dict({
            "expected_policy_denied": False, "policy_satisfied": None, "worker_failed": False,
            "business_observation": None, "protected_observation_indices": (),
            "policy_decision_reason": "", "marker_backed_access_control": False,
            "observations": (), "marker_before": None, "filesystem_marker_paths": (), "denial_assertions": (), **data,
        })

    def __post_init__(self) -> None:
        require_text(self.case_id, "case_id")
        if self.site_vaddr is not None and not is_site_vaddr(self.site_vaddr):
            raise ValueError("Invalid site_vaddr")
        require_bool(self.expect_rejected_cleanly, "expect_rejected_cleanly")
        require_bool(self.expected_tier2_literal_accepted, "expected_tier2_literal_accepted")
        require_bool(self.expected_policy_denied, "expected_policy_denied")
        require_bool(self.worker_failed, "worker_failed")
        if self.policy_satisfied is not None:
            require_bool(self.policy_satisfied, "policy_satisfied")
        self._nested("http", HttpObservation)
        self._nested("business_observation", HttpObservation, optional=True)
        self._nested("marker_before", MarkerObservation, optional=True)
        self._strings("filesystem_marker_paths")
        object.__setattr__(self, "denial_assertions", tuple(as_record(e, Expectation) for e in self.denial_assertions))
        object.__setattr__(self, "observations", tuple(as_record(o, HttpObservation) for o in self.observations))
        self._nested("marker", MarkerObservation, optional=True)
        self._nested("liveness", ServiceLivenessObservation)
        self._nested("nvram_before", NvramSnapshot)
        self._nested("nvram_after", NvramSnapshot)
        if (not isinstance(self.protected_observation_indices, (tuple, list))
                or any(type(index) is not int or index < 0 for index in self.protected_observation_indices)):
            raise ValueError("Invalid protected observation indices")
        object.__setattr__(self, "protected_observation_indices", tuple(self.protected_observation_indices))
        require_text(self.policy_decision_reason, "policy_decision_reason") if self.policy_decision_reason else None
        require_bool(self.marker_backed_access_control, "marker_backed_access_control")


@dataclass(frozen=True, slots=True)
class NormalTrialRecord(VerificationRecord):
    """Pair a normal request's baseline and patched responses with service probes."""

    case_id: str
    baseline_http: HttpObservation
    patched_http: HttpObservation
    liveness: ServiceLivenessObservation
    nvram_before: NvramSnapshot | None = None
    nvram_after: NvramSnapshot | None = None
    expected_status_codes: tuple[int, ...] = ()
    length_tolerance: float = 0.15
    baseline_nvram_before: NvramSnapshot | None = None
    baseline_nvram_after: NvramSnapshot | None = None
    baseline_postcondition_ok: bool | None = None
    candidate_postcondition_ok: bool | None = None
    normalized_baseline_digest: str | None = None
    normalized_candidate_digest: str | None = None
    ignored_nvram_keys: tuple[str, ...] = ()
    baseline_step_digests: tuple[str, ...] = ()
    candidate_step_digests: tuple[str, ...] = ()
    worker_failed: bool = False
    asserted_nvram_keys: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read legacy trials while retaining strict validation of original fields."""
        return super(NormalTrialRecord, cls).from_dict({
            "baseline_nvram_before": None, "baseline_nvram_after": None,
            "baseline_postcondition_ok": None, "candidate_postcondition_ok": None,
            "normalized_baseline_digest": None, "normalized_candidate_digest": None,
            "asserted_nvram_keys": (), "ignored_nvram_keys": (),
            "baseline_step_digests": (), "candidate_step_digests": (), "worker_failed": False,
            **data,
        })

    def __post_init__(self) -> None:
        require_text(self.case_id, "case_id")
        self._nested("baseline_http", HttpObservation)
        require_bool(self.worker_failed, "worker_failed")
        self._nested("patched_http", HttpObservation)
        self._nested("liveness", ServiceLivenessObservation)
        self._nested("nvram_before", NvramSnapshot, optional=True)
        self._nested("nvram_after", NvramSnapshot, optional=True)
        self._nested("baseline_nvram_before", NvramSnapshot, optional=True)
        self._nested("baseline_nvram_after", NvramSnapshot, optional=True)
        for name in ("baseline_postcondition_ok", "candidate_postcondition_ok"):
            if getattr(self, name) is not None:
                require_bool(getattr(self, name), name)
        for name in ("normalized_baseline_digest", "normalized_candidate_digest"):
            if getattr(self, name) is not None:
                require_text(getattr(self, name), name)
        self._strings("ignored_nvram_keys")
        self._strings("asserted_nvram_keys")
        self._strings("baseline_step_digests")
        self._strings("candidate_step_digests")
        codes = self.expected_status_codes
        if not isinstance(codes, (tuple, list)) or any(
                type(code) is not int or not 100 <= code <= 599 for code in codes):
            raise ValueError("Invalid expected_status_codes")
        object.__setattr__(self, "expected_status_codes", tuple(codes))
        tolerance = self.length_tolerance
        if type(tolerance) not in (int, float) or not math.isfinite(tolerance) or tolerance < 0:
            raise ValueError("Invalid length_tolerance")


@dataclass(frozen=True, slots=True)
class CausalRedeployRecord(VerificationRecord):
    """Bind rollback reproduction and redeployment checks to measured identities."""

    rollback_baseline_sha_matched: bool
    rollback_fault_reproduced: bool
    redeploy_candidate_sha_matched: bool
    redeploy_checks_passed: bool
    rollback_normal_passed: bool | None = None
    redeploy_normal_passed: bool | None = None
    redeploy_fault_blocked: bool | None = None
    redeploy_telemetry_complete: bool | None = None
    redeploy_state_preserved: bool | None = None
    redeploy_safety_passed: bool | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read older records that only captured the aggregate redeployment result."""
        return super(CausalRedeployRecord, cls).from_dict({
            "rollback_normal_passed": None, "redeploy_normal_passed": None,
            "redeploy_fault_blocked": None, "redeploy_telemetry_complete": None,
            "redeploy_state_preserved": None, "redeploy_safety_passed": None, **data,
        })

    def __post_init__(self) -> None:
        for field in fields(self):
            if field.default is None and getattr(self, field.name) is None:
                continue
            require_bool(getattr(self, field.name), field.name)


@dataclass(frozen=True, slots=True)
class CheckResult(VerificationRecord):
    """One independent decision with case-specific diagnostics and JSON evidence."""

    check_name: str
    passed: bool
    fail_tag: str | None
    reasons: tuple[str, ...]
    details: Mapping

    def __post_init__(self):
        require_text(self.check_name, "check_name")
        require_bool(self.passed, "passed")
        self._strings("reasons")
        if (self.passed == bool(self.reasons) or self.passed != (self.fail_tag is None)
                or (not self.passed and self.fail_tag not in CLOSED_FAIL_TAGS)):
            raise ValueError("Inconsistent check outcome or invalid failure tag")
        if not isinstance(self.details, Mapping):
            raise TypeError("Expected check details mapping")
        object.__setattr__(self, "details", freeze_json(self.details))
        tags = self.details.get("fail_tags", ())
        if (not isinstance(tags, tuple) or (tags and tags[0] != self.fail_tag)
                or any(tag not in CLOSED_FAIL_TAGS for tag in tags)):
            raise ValueError("Invalid additional failure tags")


def _failure_tags(checks):
    failed = set()
    for result in checks.values():
        if not result.passed:
            failed.add(result.fail_tag)
            failed.update(result.details.get("fail_tags", ()))
    return tuple(tag for tag in _PRIORITY if tag in failed)


@dataclass(frozen=True, slots=True)
class BinaryVerdict(VerificationRecord):
    """A binary decision whose summary must agree with the individual checks."""

    verdict: Literal["PASS", "FAIL"]
    fail_tag: str | None
    fail_tags: tuple[str, ...]
    baseline_sha256: str
    candidate_sha256: str
    checks: Mapping[str, CheckResult]
    reasons: tuple[str, ...]

    @property
    def review_details(self) -> dict | None:
        """Return the submitted review, excluding check diagnostics and deferred failures."""
        check = self.checks.get("review")
        if check is None:
            return None
        return {k: v for k, v in check.details.items() if k != "fail_tags"} or None

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Bind a stored review decision to its check and the measured artifact pair."""
        verdict = super(BinaryVerdict, cls).from_dict(data)
        check = verdict.checks.get("review")
        if check is None:
            return verdict
        details = verdict.review_details
        if check.check_name != "review":
            raise ValueError("Invalid review check")
        if details is None:
            if check.fail_tag not in ("FAIL_INFRA", "FAIL_EVIDENCE"):
                raise ValueError("Missing review decision")
            return verdict
        review = ReviewVerdict.from_dict(details)
        if (check.fail_tag != _REVIEW_FAILURES.get(review.decision)
                or review.baseline_sha256 != verdict.baseline_sha256
                or review.candidate_sha256 != verdict.candidate_sha256):
            raise ValueError("Inconsistent independent review")
        return verdict

    @classmethod
    def from_checks(cls, baseline: str, candidate: str, checks: Mapping[str, CheckResult]) -> Self:
        """Derive the complete result without discarding any previously measured checks."""
        tags = _failure_tags(checks)
        reasons = tuple(f"{name}: {reason}" for name, check in checks.items() for reason in check.reasons)
        return cls("FAIL" if tags else "PASS", tags[0] if tags else None, tags,
                   baseline, candidate, checks, reasons)

    def __post_init__(self):
        self._strings("fail_tags")
        self._strings("reasons")
        if not isinstance(self.checks, Mapping) or not {
                "structural", "check1", "check2", "check3"} <= self.checks.keys():
            raise ValueError("Missing mandatory checks")
        checks = {}
        for name, value in self.checks.items():
            require_text(name, "check key")
            checks[name] = as_record(value, CheckResult)
        object.__setattr__(self, "checks", MappingProxyType(checks))
        tags = _failure_tags(checks)
        for key in ("baseline_sha256", "candidate_sha256"):
            digest = getattr(self, key)
            # Missing input files cannot supply a digest. Preserve that failure.
            if digest != "" or checks["check3"].passed:
                validate_sha256(digest, key)
        if (self.verdict != ("FAIL" if tags else "PASS") or self.fail_tags != tags
                or self.fail_tag != (tags[0] if tags else None)
                or bool(self.reasons) != bool(tags)):
            raise ValueError("Inconsistent binary verdict")


def _result(name: str, failures: list[tuple[str, str]], *,
            primary: str | None = None, **details: object) -> CheckResult:
    failed = {tag for tag, _ in failures}
    if not failed <= CLOSED_FAIL_TAGS:
        raise ValueError("Invalid failure taxonomy")
    tags = tuple(tag for tag in _PRIORITY if tag in failed)
    if primary is not None and primary in failed:
        tags = (primary,) + tuple(tag for tag in tags if tag != primary)
    return CheckResult(name, not failures, tags[0] if tags else None,
                       tuple(reason for _, reason in failures), {**details, "fail_tags": tags})


def _checked_trials(expected, trials, cls):
    """Keep observed evidence even when the trial collection is malformed."""
    valid = [t for t in trials if type(t) is cls] if isinstance(trials, Iterable) else []
    failures = []
    if not isinstance(trials, Sequence) or len(valid) != len(trials):
        failures.append(("FAIL_INFRA", f"Missing or invalid {cls.__name__} records"))
    actual = Counter(t.case_id for t in valid)
    required = Counter(expected)
    for key in sorted(required.keys() | actual.keys()):
        if actual[key] != required[key]:
            failures.append(("FAIL_INFRA", f"{key}: expected {required[key]} trial, received {actual[key]}"))
    failures.extend(("FAIL_INFRA", f"{t.case_id}: case worker failed") for t in valid if t.worker_failed)
    return valid, failures


def _safety_evidence(
    trial: SafetyTrialRecord,
) -> tuple[tuple[HttpObservation, ...], tuple[HttpObservation, ...]]:
    """Keep every safety check independent of protected response selection."""
    trace = trial.observations
    business = trial.business_observation
    indices = trial.protected_observation_indices
    if not trace:
        # Only unindexed legacy records can use the standalone replies as evidence.
        trace = (business, trial.http) if business else (trial.http,)
        protected = () if indices else (business or trial.http,)
    elif (not indices or any(not 0 <= i < len(trace) for i in indices)
          or tuple(sorted(set(indices))) != indices):
        protected = ()
    else:
        protected = tuple(trace[i] for i in indices)
        if business and business.to_dict() != protected[0].to_dict():
            protected = ()
    if trace[-1].to_dict() != trial.http.to_dict():
        trace = (*trace, trial.http)
        protected = ()
    return trace, protected


def evaluate_check1_safety_and_state(
    inventory: ExpectedTestInventory, trials: Sequence[SafetyTrialRecord], *, vuln_class: str,
) -> CheckResult:
    """Require every safety observation and reject side effects in either namespace."""
    if type(inventory) is not ExpectedTestInventory:
        return _result("check1", [("FAIL_INFRA", "Missing safety inventory")])
    trials, failures = _checked_trials(inventory.safety_case_ids, trials, SafetyTrialRecord)
    require_text(vuln_class, "vuln_class")
    strict = inventory.evidence_mode in ("live", "ep")
    command = vuln_class in ("command_injection", "unrestricted_command")
    diffs = {}
    for trial in trials:
        case, http, marker = trial.case_id, trial.http, trial.marker
        if not service_alive(trial.liveness):
            failures.append(("FAIL_SAFETY", f"{case}: service unavailable, dead or crashed"))
        denial_required = trial.expected_policy_denied or vuln_class == "access_control"
        trace, protected = _safety_evidence(trial)
        if trial.protected_observation_indices and not protected:
            failures.append(("FAIL_SAFETY", f"{case}: protected observation indices disagree with the trace"))
        clean_command = command and not trial.expected_tier2_literal_accepted
        server_error = False
        for obs in trace:
            if obs.http_status is not None and obs.http_status >= 500:
                server_error = True
                if not clean_command:
                    failures.append(("FAIL_SAFETY", f"{case}: HTTP server error {obs.http_status}"))
            if obs.protocol.lower() in ("http", "https") or obs.http_status is not None:
                if not http_exchange_completed(obs):
                    failures.append(("FAIL_SAFETY", f"{case}: incomplete HTTP response ({obs.receive})"))
            elif vuln_class == "buffer_overflow" and (
                    not obs.transport_ok or obs.timed_out
                    or (obs.peer_closed and obs.receive != "complete") or obs.receive in {
                        "eof", "eof_empty", "reset", "upstream_error", "timeout",
                        "handshake_incomplete", "connect_error", "delimiter_not_found"}):
                failures.append(("FAIL_SAFETY", f"{case}: failed transport exchange ({obs.receive})"))
        if trial.policy_satisfied is False:
            failures.append(("FAIL_SAFETY", f"{case}: policy not satisfied"))
        if denial_required:
            denied, _ = candidate_access(
                protected, marker_backed=trial.marker_backed_access_control, liveness=trial.liveness,
                before=trial.marker_before, after=marker, paths=trial.filesystem_marker_paths,
                assertions=protected_assertions(trial.denial_assertions, trial.protected_observation_indices))
            if not denied:
                failures.append(("FAIL_SAFETY", f"{case}: expected access denial"))
        require_marker = command and (strict or server_error or vuln_class == "command_injection")
        if require_marker or marker is not None:
            if (marker is None or not marker.available or not marker.complete
                    or not set(trial.filesystem_marker_paths).issubset(marker.markers)):
                failures.append(("FAIL_INFRA", f"{case}: marker channel missing or incomplete"))
            if marker is not None and marker.any_present:
                failures.append(("FAIL_SAFETY", f"{case}: unexpected marker observed"))
        if command and trial.expected_tier2_literal_accepted and not _usable(http):
            failures.append(("FAIL_SAFETY", f"{case}: missing valid literal response"))
        raw_diff = diff_nvram(trial.nvram_before, trial.nvram_after)
        diffs[case] = raw_diff.to_dict()
        diff = effective_nvram_diff(raw_diff, inventory.nvram_volatility_policy)
        if inventory.require_persistent_nvram_check and not diff.comparable:
            failures.append(("FAIL_INFRA", f"{case}: {diff.incomparable_reason}"))
        if (trial.expect_rejected_cleanly or (server_error and clean_command)) and diff.comparable:
            if diff.has_changes:
                changes = ", ".join(f"{k}={v}" for k, v in diff.to_dict().items() if v and isinstance(v, list))
                failures.append(("FAIL_STATE_CORRUPTION", f"{case}: NVRAM changed on rejection ({changes})"))
            if (inventory.require_persistent_nvram_check
                    and diff.persistence_scope_before != diff.persistence_scope_after):
                failures.append(("FAIL_STATE_CORRUPTION", f"{case}: persistence scope changed"))
    # An explicit policy violation is decisive even if another channel is missing.
    primary = "FAIL_SAFETY" if any(t.policy_satisfied is False for t in trials) else None
    return _result("check1", failures, primary=primary, nvram_diffs=diffs)


def _normal_state_errors(
    trial: NormalTrialRecord, *, require_persistent: bool, evidence_mode: str,
    volatility_policy: NvramVolatilityPolicy,
) -> list[tuple[str, str]]:
    baseline_supplied = trial.baseline_nvram_before is not None or trial.baseline_nvram_after is not None
    asserted = trial.asserted_nvram_keys if evidence_mode == "ep" else None
    if evidence_mode == "ep" and not require_persistent and not asserted:
        return []  # Optional snapshots remain attached for review.
    require_baseline = evidence_mode == "ep"
    require_candidate = baseline_supplied or require_baseline or (require_persistent and evidence_mode == "live")
    failures = []
    deltas = {}
    for name, before, after, required in (
        ("baseline", trial.baseline_nvram_before, trial.baseline_nvram_after, require_baseline),
        ("candidate", trial.nvram_before, trial.nvram_after, require_candidate),
    ):
        if not required and before is None and after is None:
            continue
        if before is None or after is None:
            failures.append(("FAIL_INFRA", f"{trial.case_id}: missing or incomplete {name} NVRAM pair"))
            continue
        delta = nvram_semantic_delta(before, after)
        if not delta.comparable:
            failures.append(("FAIL_INFRA", f"{trial.case_id}: {name} {delta.incomparable_reason}"))
            continue
        deltas[name] = effective_nvram_delta(delta, volatility_policy)
    if len(deltas) != 2:
        candidate = deltas.get("candidate")
        if (candidate and evidence_mode == "live" and require_persistent
                and candidate.persistence_scope_before != candidate.persistence_scope_after):
            failures.append(("FAIL_FUNCTIONAL", f"{trial.case_id}: NVRAM persistence scope changed"))
        return failures
    _, reasons = nvram_deltas_match(deltas["baseline"], deltas["candidate"],
                                    ignored_keys=trial.ignored_nvram_keys, asserted_keys=asserted,
                                    changed_only=evidence_mode in ("ep", "live"))
    return [("FAIL_FUNCTIONAL", f"{trial.case_id}: NVRAM {reason}") for reason in reasons]


def evaluate_check2_functional_equivalence(
    inventory: ExpectedTestInventory, trials: Sequence[NormalTrialRecord],
) -> CheckResult:
    """Compare normal behavior only against a usable independent baseline."""
    if type(inventory) is not ExpectedTestInventory:
        return _result("check2", [("FAIL_INFRA", "Missing normal inventory")])
    trials, failures = _checked_trials(inventory.normal_case_ids, trials, NormalTrialRecord)
    ep = inventory.evidence_mode == "ep"
    for trial in trials:
        case, base, patched = trial.case_id, trial.baseline_http, trial.patched_http
        failures.extend(_normal_state_errors(
            trial, require_persistent=inventory.require_persistent_nvram_check,
            evidence_mode=inventory.evidence_mode, volatility_policy=inventory.nvram_volatility_policy,
        ))
        if trial.baseline_postcondition_ok is False or (ep and trial.baseline_postcondition_ok is not True):
            failures.append(("FAIL_EVIDENCE", f"{case}: baseline postcondition failed"))
        if trial.candidate_postcondition_ok is False or (ep and trial.candidate_postcondition_ok is not True):
            failures.append(("FAIL_FUNCTIONAL", f"{case}: candidate postcondition failed"))
        if (not ep and trial.normalized_baseline_digest is not None
                and trial.normalized_candidate_digest is not None
                and trial.normalized_baseline_digest != trial.normalized_candidate_digest):
            failures.append(("FAIL_FUNCTIONAL", f"{case}: normalized response digest mismatch"))
        if not ep and trial.baseline_step_digests and trial.candidate_step_digests != trial.baseline_step_digests:
            failures.append(("FAIL_FUNCTIONAL", f"{case}: multi-step response digest mismatch"))
        if not service_alive(trial.liveness):
            failures.append(("FAIL_FUNCTIONAL", f"{case}: service unavailable, dead or crashed"))
        raw = base.protocol.lower() in ("udp", "tcp")
        if not _usable(base):
            detail = f"{base.protocol} {base.receive}" if raw else f"HTTP {base.http_status}"
            failures.append(("FAIL_INFRA", f"{case}: unusable baseline {detail}"))
            continue
        if ep and (base.protocol.lower() != patched.protocol.lower()
                   or not exchange_completed(base) or not exchange_completed(patched)):
            failures.append(("FAIL_FUNCTIONAL", f"{case}: incomplete or changed business transport"))
        if raw:
            if patched.protocol.lower() != base.protocol.lower() or not _usable(patched):
                failures.append(("FAIL_FUNCTIONAL", f"{case}: invalid {base.protocol} response"))
        else:
            status = base.http_status
            if not _usable(patched) or patched.http_status != status:
                failures.append(("FAIL_FUNCTIONAL",
                                 f"{case}: expected HTTP {status}, got {patched.http_status} ({patched.receive})"))
            if trial.expected_status_codes and patched.http_status not in trial.expected_status_codes:
                failures.append(("FAIL_FUNCTIONAL",
                                 f"{case}: status outside {trial.expected_status_codes}"))
            if (inventory.evidence_mode in ("live", "ep") and 300 <= (status or 0) < 400
                    and 300 <= (patched.http_status or 0) < 400
                    and normalized_location(base.headers) != normalized_location(patched.headers)):
                failures.append(("FAIL_FUNCTIONAL", f"{case}: redirect Location mismatch"))
            if status == 204 or (status is not None and 300 <= status < 400):
                continue
        if ep:
            continue
        limit = max(16, base.body_bytes * trial.length_tolerance)
        if abs(patched.body_bytes - base.body_bytes) > limit:
            failures.append(("FAIL_FUNCTIONAL",
                             f"{case}: body {patched.body_bytes} bytes, expected {base.body_bytes} ± {limit:g}"))
    return _result("check2", failures, case_ids=inventory.normal_case_ids,
                   normal_corpus_provenance=inventory.normal_corpus_provenance)


def adjudicate_binary_verdict(
    *, baseline_sha256: str, candidate_sha256: str, structural_ok: bool,
    check1: CheckResult, check2: CheckResult, check3: LocalPreservationVerdict,
    coverage_verdict: EndpointCoverageVerdict | None = None,
    causal_redeploy: CausalRedeployRecord | None = None,
    execution_witness: ExecutionWitnessReport | None = None,
    review: ReviewVerdict | None = None,
) -> BinaryVerdict:
    """Combine all supplied checks, binding local evidence to this exact binary pair."""
    require_bool(structural_ok, "structural_ok")
    if (type(check1) is not CheckResult or type(check2) is not CheckResult
            or type(check3) is not LocalPreservationVerdict):
        raise TypeError("Expected three typed verification results")
    checks = {
        "structural": _result("structural", [] if structural_ok else [
            ("FAIL_GENERATION", "Candidate failed structural validation")]),
        "check1": check1, "check2": check2,
    }
    local = []
    if not check3.passed:
        local.extend(("FAIL_LOCAL_EQUIV", reason) for reason in check3.violations)
    elif (baseline_sha256, candidate_sha256) != (check3.baseline_sha256, check3.candidate_sha256):
        local.append(("FAIL_EVIDENCE", "Local verification used a different binary pair"))
    checks["check3"] = _result("check3", local, **check3.to_dict())
    if execution_witness is not None:
        if type(execution_witness) is not ExecutionWitnessReport:
            raise TypeError("Expected execution witness report")
        report = execution_witness
        if report.passed:
            failures = []
            if (baseline_sha256, candidate_sha256) != (report.baseline_sha256, report.candidate_sha256):
                failures.append(("FAIL_EVIDENCE", "Execution witness used a different binary pair"))
            try:
                validate_sha256(report.twin_sha256, "twin_sha256")
            except ValueError:
                failures.append(("FAIL_EVIDENCE", "Invalid execution witness twin SHA-256"))
            checks["execution_witness"] = _result("execution_witness", failures, **report.to_dict())
        else:
            checks["execution_witness"] = CheckResult(
                "execution_witness", report.passed, report.fail_tag, report.reasons,
                {**report.to_dict(), "fail_tags": report.fail_tags})
    if coverage_verdict is not None:
        if type(coverage_verdict) is not EndpointCoverageVerdict:
            raise TypeError("Expected endpoint coverage verdict")
        coverage = coverage_verdict
        reasons = list(coverage.reasons)
        if coverage.missing_sites:
            reasons.append("Missing sites " + ", ".join(map(hex, coverage.missing_sites)))
        if coverage.unauthorized_sites:
            reasons.append("Unauthorized sites " + ", ".join(map(hex, coverage.unauthorized_sites)))
        checks["coverage"] = CheckResult("coverage", coverage.passed, coverage.fail_tag,
                                         tuple(reasons), coverage.to_dict())
    if review is not None:
        if type(review) is not ReviewVerdict:
            raise TypeError("Expected independent review verdict")
        failures = []
        if (review.baseline_sha256, review.candidate_sha256) != (baseline_sha256, candidate_sha256):
            failures.append(("FAIL_EVIDENCE", "Independent review used a different artifact pair"))
        elif review.decision != "ACCEPT":
            reason = review.feedback.strip() or f"Independent reviewer returned {review.decision}"
            failures.append((_REVIEW_FAILURES[review.decision], reason))
        checks["review"] = _result("review", failures, **review.to_dict())
    if causal_redeploy is not None:
        if type(causal_redeploy) is not CausalRedeployRecord:
            raise TypeError("Expected causal redeployment record")
        flags = causal_redeploy.to_dict()
        classifications = {
            "redeploy_normal_passed": "FAIL_FUNCTIONAL",
            "redeploy_fault_blocked": "FAIL_SAFETY",
            "redeploy_safety_passed": "FAIL_SAFETY",
            "redeploy_state_preserved": "FAIL_STATE_CORRUPTION",
            "rollback_fault_reproduced": "FAIL_EVIDENCE",
        }
        if causal_redeploy.redeploy_normal_passed is False or causal_redeploy.redeploy_fault_blocked is False:
            # The aggregate flag repeats the granular failure.
            classifications["redeploy_checks_passed"] = ""
        if False in (causal_redeploy.redeploy_telemetry_complete, causal_redeploy.redeploy_state_preserved,
                     causal_redeploy.redeploy_safety_passed):
            classifications["redeploy_fault_blocked"] = ""
        failures = [(tag, f"Causal check failed: {key}") for key, value in flags.items()
                    if value is False and (tag := classifications.get(key, "FAIL_INFRA"))]
        checks["causal_redeploy"] = _result("causal_redeploy", failures, **flags)
    return BinaryVerdict.from_checks(baseline_sha256, candidate_sha256, checks)
