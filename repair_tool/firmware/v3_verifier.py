"""Adjudicate frozen evidence independently of repair generation and execution."""
from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Literal, Self

from .endpoint_coverage import EndpointCoverageVerdict
from .execution_witness import ExecutionWitnessReport
from .local_preservation import LocalPreservationVerdict
from .runtime_observations import (
    HttpObservation, MarkerObservation, NvramSnapshot, ServiceLivenessObservation, diff_nvram,
    nvram_deltas_match, nvram_semantic_delta,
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


@dataclass(frozen=True, slots=True)
class ExpectedTestInventory(VerificationRecord):
    """Declare the complete case sets and independent normal corpus before testing."""

    safety_case_ids: tuple[str, ...]
    normal_case_ids: tuple[str, ...]
    normal_corpus_provenance: str
    require_persistent_nvram_check: bool

    def __post_init__(self):
        self._strings("safety_case_ids", inventory=True)
        self._strings("normal_case_ids", inventory=True)
        require_bool(self.require_persistent_nvram_check, "require_persistent_nvram_check")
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

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Accept earlier safety records without policy evidence."""
        return super(SafetyTrialRecord, cls).from_dict({
            "expected_policy_denied": False, "policy_satisfied": None, **data,
        })

    def __post_init__(self) -> None:
        require_text(self.case_id, "case_id")
        if self.site_vaddr is not None and not is_site_vaddr(self.site_vaddr):
            raise ValueError("Invalid site_vaddr")
        require_bool(self.expect_rejected_cleanly, "expect_rejected_cleanly")
        require_bool(self.expected_tier2_literal_accepted, "expected_tier2_literal_accepted")
        require_bool(self.expected_policy_denied, "expected_policy_denied")
        if self.policy_satisfied is not None:
            require_bool(self.policy_satisfied, "policy_satisfied")
        self._nested("http", HttpObservation)
        self._nested("marker", MarkerObservation, optional=True)
        self._nested("liveness", ServiceLivenessObservation)
        self._nested("nvram_before", NvramSnapshot)
        self._nested("nvram_after", NvramSnapshot)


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

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read legacy trials while retaining strict validation of original fields."""
        return super(NormalTrialRecord, cls).from_dict({
            "baseline_nvram_before": None, "baseline_nvram_after": None,
            "baseline_postcondition_ok": None, "candidate_postcondition_ok": None,
            "normalized_baseline_digest": None, "normalized_candidate_digest": None,
            "ignored_nvram_keys": (), "baseline_step_digests": (), "candidate_step_digests": (),
            **data,
        })

    def __post_init__(self) -> None:
        require_text(self.case_id, "case_id")
        self._nested("baseline_http", HttpObservation)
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

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read older records that only captured the aggregate redeployment result."""
        return super(CausalRedeployRecord, cls).from_dict({
            "rollback_normal_passed": None, "redeploy_normal_passed": None,
            "redeploy_fault_blocked": None, **data,
        })

    def __post_init__(self):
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


def _inventory_errors(expected, trials, cls):
    if not isinstance(trials, Sequence) or any(type(t) is not cls for t in trials):
        return [("FAIL_INFRA", f"Missing or invalid {cls.__name__} records")]
    actual = Counter(t.case_id for t in trials)
    required = Counter(expected)
    return [("FAIL_INFRA", f"{key}: expected {required[key]} trial, received {actual[key]}")
            for key in sorted(required.keys() | actual.keys()) if actual[key] != required[key]]


def _usable(http: HttpObservation) -> bool:
    if not http.transport_ok or http.timed_out:
        return False
    if http.protocol in ("udp", "tcp"):
        return http.body_bytes > 0
    return http.http_status is not None and http.http_status < 500


def _denied(http: HttpObservation) -> bool:
    if http.timed_out:
        return False
    if http.http_status is not None:
        return http.transport_ok and http.http_status in {
            400, 401, 403, 404, 405, 301, 302, 303, 307, 308,
        }
    return http.body_bytes == 0 and http.receive in ("eof_empty", "closed", "rejected")


def _alive(probe):
    return probe.available and probe.service_alive_after and not probe.serial_crash_signals


def evaluate_check1_safety_and_state(
    inventory: ExpectedTestInventory, trials: Sequence[SafetyTrialRecord], *, vuln_class: str,
) -> CheckResult:
    """Require every safety observation and reject side effects in either namespace."""
    if type(inventory) is not ExpectedTestInventory:
        return _result("check1", [("FAIL_INFRA", "Missing safety inventory")])
    failures = _inventory_errors(inventory.safety_case_ids, trials, SafetyTrialRecord)
    if failures:
        return _result("check1", failures)
    require_text(vuln_class, "vuln_class")
    diffs = {}
    for trial in trials:
        case, http, marker = trial.case_id, trial.http, trial.marker
        if not _alive(trial.liveness):
            failures.append(("FAIL_SAFETY", f"{case}: service unavailable, dead or crashed"))
        if trial.policy_satisfied is False:
            failures.append(("FAIL_SAFETY", f"{case}: policy not satisfied"))
        elif (vuln_class == "access_control" and trial.policy_satisfied is None
              and trial.expected_policy_denied and not _denied(http)):
            failures.append(("FAIL_SAFETY", f"{case}: expected access denial"))
        if vuln_class == "buffer_overflow":
            if not http.transport_ok or http.timed_out or http.receive in {
                    "eof_empty", "reset", "upstream_error", "timeout"}:
                failures.append(("FAIL_SAFETY", f"{case}: failed HTTP exchange ({http.receive})"))
        elif vuln_class == "command_injection" or marker is not None:
            if marker is None or not marker.available or not marker.complete:
                failures.append(("FAIL_INFRA", f"{case}: marker channel missing or incomplete"))
            elif marker.any_present:
                failures.append(("FAIL_SAFETY", f"{case}: unexpected marker observed"))
            if (vuln_class == "command_injection" and trial.expected_tier2_literal_accepted
                    and not _usable(http)):
                failures.append(("FAIL_SAFETY", f"{case}: missing valid literal response"))
        diff = diff_nvram(trial.nvram_before, trial.nvram_after)
        diffs[case] = diff.to_dict()
        if inventory.require_persistent_nvram_check and not diff.comparable:
            failures.append(("FAIL_INFRA", f"{case}: {diff.incomparable_reason}"))
        if trial.expect_rejected_cleanly and diff.comparable and diff.has_changes:
            changes = ", ".join(f"{k}={v}" for k, v in diffs[case].items() if v and isinstance(v, list))
            failures.append(("FAIL_STATE_CORRUPTION", f"{case}: NVRAM changed on rejection ({changes})"))
    # An explicit policy violation is decisive even if another channel is missing.
    primary = "FAIL_SAFETY" if any(t.policy_satisfied is False for t in trials) else None
    return _result("check1", failures, primary=primary, nvram_diffs=diffs)


def _normal_state_errors(trial: NormalTrialRecord) -> list[tuple[str, str]]:
    deltas = {}
    for name, before, after in (
        ("baseline", trial.baseline_nvram_before, trial.baseline_nvram_after),
        ("candidate", trial.nvram_before, trial.nvram_after),
    ):
        if before is None and after is None:
            continue
        if before is None or after is None:
            return [("FAIL_INFRA", f"{trial.case_id}: incomplete {name} NVRAM pair")]
        delta = nvram_semantic_delta(before, after)
        if not delta.comparable:
            return [("FAIL_INFRA", f"{trial.case_id}: {name} {delta.incomparable_reason}")]
        deltas[name] = delta
    if len(deltas) != 2:
        return []
    _, reasons = nvram_deltas_match(deltas["baseline"], deltas["candidate"],
                                    ignored_keys=trial.ignored_nvram_keys)
    return [("FAIL_FUNCTIONAL", f"{trial.case_id}: NVRAM {reason}") for reason in reasons]


def evaluate_check2_functional_equivalence(
    inventory: ExpectedTestInventory, trials: Sequence[NormalTrialRecord],
) -> CheckResult:
    """Compare normal behavior only against a usable independent baseline."""
    if type(inventory) is not ExpectedTestInventory:
        return _result("check2", [("FAIL_INFRA", "Missing normal inventory")])
    failures = _inventory_errors(inventory.normal_case_ids, trials, NormalTrialRecord)
    if failures:
        return _result("check2", failures)
    for trial in trials:
        case, base, patched = trial.case_id, trial.baseline_http, trial.patched_http
        failures.extend(_normal_state_errors(trial))
        if trial.baseline_postcondition_ok is False:
            failures.append(("FAIL_EVIDENCE", f"{case}: baseline postcondition failed"))
        if trial.candidate_postcondition_ok is False:
            failures.append(("FAIL_FUNCTIONAL", f"{case}: candidate postcondition failed"))
        if (trial.normalized_baseline_digest is not None
                and trial.normalized_candidate_digest is not None
                and trial.normalized_baseline_digest != trial.normalized_candidate_digest):
            failures.append(("FAIL_FUNCTIONAL", f"{case}: normalized response digest mismatch"))
        if trial.baseline_step_digests and trial.candidate_step_digests != trial.baseline_step_digests:
            failures.append(("FAIL_FUNCTIONAL", f"{case}: multi-step response digest mismatch"))
        raw = base.protocol in ("udp", "tcp")
        if not _usable(base):
            detail = f"{base.protocol} {base.receive}" if raw else f"HTTP {base.http_status}"
            failures.append(("FAIL_INFRA", f"{case}: unusable baseline {detail}"))
            continue
        if not _alive(trial.liveness):
            failures.append(("FAIL_FUNCTIONAL", f"{case}: service unavailable, dead or crashed"))
        if raw:
            if patched.protocol != base.protocol or not _usable(patched):
                failures.append(("FAIL_FUNCTIONAL", f"{case}: invalid {base.protocol} response"))
        else:
            status = base.http_status
            if not _usable(patched) or patched.http_status != status:
                failures.append(("FAIL_FUNCTIONAL",
                                 f"{case}: expected HTTP {status}, got {patched.http_status} ({patched.receive})"))
            if trial.expected_status_codes and patched.http_status not in trial.expected_status_codes:
                failures.append(("FAIL_FUNCTIONAL",
                                 f"{case}: status outside {trial.expected_status_codes}"))
            if status == 204 or (status is not None and 300 <= status < 400):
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
                "execution_witness", report.passed, report.fail_tag, report.reasons, report.to_dict())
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
    if causal_redeploy is not None:
        if type(causal_redeploy) is not CausalRedeployRecord:
            raise TypeError("Expected causal redeployment record")
        flags = causal_redeploy.to_dict()
        failures = [("FAIL_INFRA", f"Causal check failed: {k}") for k, v in flags.items() if v is False]
        checks["causal_redeploy"] = _result("causal_redeploy", failures, **flags)
    tags = _failure_tags(checks)
    reasons = tuple(f"{name}: {reason}" for name, check in checks.items() for reason in check.reasons)
    return BinaryVerdict("FAIL" if tags else "PASS", tags[0] if tags else None, tags,
                         baseline_sha256, candidate_sha256, checks, reasons)
