"""Measure mutant discrimination with a frozen suite and file-backed test policies."""
from __future__ import annotations

import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from repair_tool.firmware.ep_runner import calibrate_baseline, collect_candidate_trials
from repair_tool.firmware.ep_suite import freeze_suite
from repair_tool.firmware.local_preservation import verify_artifact_preservation
from repair_tool.firmware.rq_metrics import aggregate_rq_metrics, render_rq_markdown
from repair_tool.firmware.runtime_observations import (
    HttpObservation, NvramEntry, NvramSnapshot, ServiceLivenessObservation,
)
from repair_tool.firmware.v3_verifier import (
    adjudicate_binary_verdict, evaluate_check1_safety_and_state, evaluate_check2_functional_equivalence,
)

_SUITE = '''
from repair_tool.firmware.ep_suite import TargetClient, case

@case("valid_typical")
def save(client: TargetClient) -> None:
    """Save a setting."""
    client.http("POST", "/save")
    client.expect_nvram_changed("mode")

@case("valid_boundary")
def boundary(client: TargetClient) -> None:
    """Accept the largest permitted value."""
    client.http("GET", "/level/10")
    client.expect_body_contains("accepted")

@case("valid_sibling")
def sibling(client: TargetClient) -> None:
    """Keep the status view available."""
    client.http("GET", "/status")
    client.expect_body_contains("ready")

@case("invalid_repro")
def repro(client: TargetClient) -> None:
    """Reject the original out-of-policy request."""
    client.http("GET", "/level/11")
    client.expect_policy_denied()

@case("invalid_variant")
def variant(client: TargetClient) -> None:
    """Reject another out-of-policy value."""
    client.http("GET", "/level/12")
    client.expect_policy_denied()
'''
_EMPTY = NvramSnapshot(True, True, "ext4", "persistent_disk", False, {}, {})


class _Session:
    """Serve one route policy and record persistent writes between snapshots."""

    def __init__(self, artifact: Path) -> None:
        # The runtime reads one JSON value. Check 3 also checks trailing syntax.
        self.policy: dict[str, str] = json.JSONDecoder().raw_decode(artifact.read_text("utf-8"))[0]
        self.state = _EMPTY

    def reset(self) -> None:
        """Start each case with empty persistent storage."""
        self.state = _EMPTY

    def snapshot_nvram(self) -> NvramSnapshot:
        """Return the current immutable snapshot."""
        return self.state

    def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
        """Keep liveness independent of policy decisions."""
        return ServiceLivenessObservation(True, True, True, (), True)

    def deliver_http(self, method: str, path: str, *, port: int, **kwargs: object) -> HttpObservation:
        """Apply the route action, exposing the saved value only through NVRAM."""
        action = self.policy[path]
        status = 403 if action in ("deny", "dirty_deny") else 200
        if path == "/save" or action == "dirty_deny":
            value = action.encode()
            entry = NvramEntry(len(value), "sha256", sha256(value).hexdigest())
            self.state = replace(_EMPTY, keys={"mode": entry})
        body = "saved" if path == "/save" else action
        body += f' nonce={self.policy["nonce"]}'
        return HttpObservation(method, path, port, status, len(body), body, {}, "complete",
                               True, False, 1.0, "http")


def test_frozen_suite_mutant_discrimination(tmp_path: Path) -> None:
    """Adjudicate nine distinct policies against one two-pass calibration."""
    source = tmp_path / "cases.py"
    source.write_text(_SUITE, encoding="utf-8")
    frozen = freeze_suite(source, tmp_path / "frozen")
    original = tmp_path / "original.json"
    initial = {"/save": "on", "/status": "ready", "nonce": "alpha",
               "/level/10": "accepted", "/level/11": "accepted", "/level/12": "accepted"}
    original.write_text(json.dumps(initial), encoding="utf-8")
    baseline = calibrate_baseline(
        frozen, _Session(original), baseline_sha256=sha256(original.read_bytes()).hexdigest(),
        vuln_class="access_control", reset_state_fn=_Session.reset)
    assert baseline.usable, baseline.issues
    assert baseline.reproduced_case_ids == ("repro", "variant")

    fixed = {**initial, "/level/11": "deny", "/level/12": "deny"}
    candidates: list[tuple[str, dict[str, str], str | None, str]] = [
        ("ineffective_fix", {"/level/11": "accepted"}, "FAIL_SAFETY", "repro"),
        ("incomplete_fix", {"/level/12": "accepted"}, "FAIL_SAFETY", "variant"),
        ("over_restrictive", {"/level/10": "deny"}, "FAIL_FUNCTIONAL", "boundary"),
        ("sibling_regression", {"/status": "stale"}, "FAIL_FUNCTIONAL", "sibling"),
        ("wrong_state_digest", {"/save": "no"}, "FAIL_FUNCTIONAL", "save: NVRAM"),
        ("dirty_rejection_state", {"/level/11": "dirty_deny"}, "FAIL_STATE_CORRUPTION", "repro"),
        ("syntax_corrupted", {}, "FAIL_LOCAL_EQUIV", "check3"),
        ("correct_primary", {}, None, ""),
        ("correct_alternative", {"nonce": "bravo"}, None, ""),
    ]
    rows: list[dict[str, object]] = []
    for name, changes, expected_tag, reason in candidates:
        candidate = tmp_path / f"{name}.json"
        text = json.dumps(fixed | changes)
        candidate.write_text(text + ("}" if name == "syntax_corrupted" else ""), encoding="utf-8")
        inventory, normal, safety, _ = collect_candidate_trials(
            baseline, _Session(candidate), reset_state_fn=_Session.reset)
        local = verify_artifact_preservation(baseline_file=original, candidate_file=candidate)
        verdict = adjudicate_binary_verdict(
            baseline_sha256=baseline.baseline_sha256, structural_ok=True,
            candidate_sha256=sha256(candidate.read_bytes()).hexdigest(),
            check1=evaluate_check1_safety_and_state(inventory, safety, vuln_class=baseline.vuln_class),
            check2=evaluate_check2_functional_equivalence(inventory, normal), check3=local)
        assert verdict.verdict == ("FAIL" if expected_tag else "PASS"), (name, verdict.reasons)
        assert verdict.fail_tag == expected_tag, (name, verdict.reasons)
        if expected_tag:
            assert all(reason in message for message in verdict.reasons), (name, verdict.reasons)
        rows.append(dict(defect_kind=name, expected_pass=expected_tag is None,
                         observed_verdict=verdict.verdict, observed_fail_tag=verdict.fail_tag))

    rq3 = aggregate_rq_metrics([], controlled_rq3=rows)["rq3"]
    assert (rq3["total"], rq3["tp"], rq3["tn"], rq3["fp"], rq3["fn"]) == (9, 2, 7, 0, 0)
    assert rq3["false_accept_rate"] == rq3["false_reject_rate"] == 0.0
    assert rq3["mutation_score"] == 1.0
    assert (rq3["dynamic_killed"], rq3["structural_killed"]) == (6, 1)
    assert rq3["dynamic_mutation_score"] == 6 / 7
    assert rq3["structural_rejection_rate"] == 1 / 7


def test_equivalents_and_inconclusive_trials() -> None:
    """Exclude equivalent mutants and separate inconclusive tags from attributed kills."""
    rejected = dict(expected_pass=False, observed_verdict="FAIL")
    equivalents = [dict(rejected, equivalent=True, observed_fail_tag="FAIL_SAFETY"),
                   dict(rejected, equivalent=True, observed_verdict="PASS")]
    empty = aggregate_rq_metrics([], controlled_rq3=equivalents)["rq3"]
    assert empty["mutation_score"] == 0.0
    assert empty["dynamic_mutation_score"] == empty["structural_rejection_rate"] == 0.0
    trials = [
        *equivalents, dict(rejected, observed_verdict="PASS"),
        dict(rejected, observed_fail_tag="FAIL_COVERAGE"),
        dict(rejected, observed_fail_tag="FAIL_GENERATION"),
        dict(rejected, observed_fail_tag="FAIL_INFRA"),
        dict(rejected, expected_pass=True, observed_fail_tag="FAIL_EVIDENCE"),
        dict(rejected, expected_pass=True, observed_fail_tag="FAIL_FUNCTIONAL"),
    ]
    rq3 = aggregate_rq_metrics([], controlled_rq3=trials)["rq3"]
    assert (rq3["total"], rq3["equivalent_mutants"], rq3["tn"], rq3["fp"]) == (8, 2, 2, 1)
    assert rq3["mutation_score"] == 2 / 3
    assert rq3["inconclusive_count"] == 2
    assert (rq3["dynamic_killed"], rq3["structural_killed"]) == (0, 2)
    assert rq3["structural_rejection_rate"] == 2 / 3


@pytest.mark.parametrize("equivalent", [1, "false", None])
def test_invalid_equivalent(equivalent: object) -> None:
    """Require a real boolean even when a value is falsy."""
    with pytest.raises(ValueError, match="equivalent"):
        aggregate_rq_metrics([], controlled_rq3=[
            dict(expected_pass=False, observed_verdict="FAIL", equivalent=equivalent)])


def test_artifact_groups_and_mutation_markdown() -> None:
    """Render artifact outcomes and mutation scores for current and legacy summaries."""
    summary = aggregate_rq_metrics(
        [dict(verdict="PASS", artifact_kind="config"), dict(verdict="FAIL", artifact_kind="config"),
         dict(verdict="PASS")],
        controlled_rq3=[dict(expected_pass=False, observed_verdict="FAIL", defect_kind="syntax")])
    assert summary["rq1"]["by_artifact_kind"] == {
        "config": dict(total=2, passed=1, failed=1, pass_rate=0.5),
        "unknown": dict(total=1, passed=1, failed=0, pass_rate=1.0)}
    report = render_rq_markdown(summary)
    assert "| Artifact kind | config | 2 | 1 | 1 | 50.00% |" in report
    assert "| False reject rate | Mutation score |" in report
    assert "| Overall | 1 | 0 | 1 | 0 | 0 | 0.00% | 0.00% | 100.00% |" in report
    del summary["rq1"]["by_artifact_kind"]
    del summary["rq3"]["mutation_score"]
    legacy = render_rq_markdown(summary)
    assert "Artifact kind" not in legacy
    assert "| syntax | 1 | 0 | 1 | 0 | 0 | 0.00% | 0.00% | 100.00% |" in legacy
