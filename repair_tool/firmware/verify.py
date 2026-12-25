"""Verification: fixed functional checks, plan replay, redeploy re-check.

The verifier is independent of repair generation: it consumes the session,
the reproduction plan, the candidate bytes and the operator's fixed checks,
and judges from observations only.

1. fixed_checks  - operator-configured HTTP checks (never model-generated);
                   must pass on the ORIGINAL baseline before any repair and
                   on the candidate after deployment.
2. replay_plan   - the reproduction plan is replayed against the repaired
                   service: trigger requests must NOT produce new fatal exits
                   and the target identity (pid/sha256) must stay stable.
3. redeploy      - after acceptance the baseline is restored, then the
                   candidate redeployed in the SAME session; checks and
                   replay must pass again (proves the patch is reproducible,
                   not a leftover of a lucky session state).
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

from ..config import RepairError
from ..storage import save_json, sha
from .deployment import append_deployment_audit
from .http import http_status, parse_response
from .equivalence import run_equivalence_validation
from .http_multi_step import (execute_steps, marker_scenario_passed,
                              retryable_transport_failure)
from .protocol import (HTTP_ASCII_GET_HEAD_PORT80,
                       HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                       STEP_PROTOCOLS,
                       protocol_driver)
from .semantic_oracle import (is_semantic_violation_outcome,
                              semantic_scenario_passed)
from .rehost import (SessionControl, deliver_request, firmware_deadline_exceeded,
                     observe_exits, restore)
from .reproduce import reproduce_and_report
from .tests import delivery_complete, run_tests, verdict

REDEPLOY_WAIT = 1.0
FUNCTIONAL_REASONS = {
    "http_status_mismatch", "contains_mismatch", "missing_cookie",
    "too_many_cookies", "marker_not_created",
}


def _append_phase_restart(logs: Path, record: dict) -> None:
    """Persist each phase boundary as soon as it is established."""
    path = logs / "phase-restarts.json"
    records = []
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                records = loaded
        except (OSError, ValueError):
            records = []
    records.append(record)
    save_json(path, records)


def _same_candidate_restart(control: SessionControl, expected_sha: str,
                            phase: str,
                            logs: Path,
                            transaction: str | None = None) -> dict:
    """Restart a deployed candidate between verification phases.

    Fixed checks, marker replay and generated tests each establish their own
    service state.  A successful fixed check must not be followed by a replay
    through an authenticated connection or httpd state left over from that
    phase.  The restart is evidence-bearing, not a retry: the deployed bytes
    must remain identical and every restart is recorded for audit.
    """
    before = control.current_target()
    if before["sha256"] != expected_sha:
        raise RepairError(
            "integrity_failed",
            f"{phase} verification started with unexpected target bytes")
    control.restart(transaction=transaction)
    after = control.current_target()
    if after["sha256"] != expected_sha:
        raise RepairError(
            "integrity_failed",
            f"{phase} restart loaded bytes different from the candidate")
    record = {
        "phase": phase,
        "before": {key: before.get(key) for key in ("pid", "sha256")},
        "after": {key: after.get(key) for key in ("pid", "sha256")},
        "same_sha256": True,
    }
    _append_phase_restart(logs, record)
    return record


def _retryable_transport_failure(execution: dict) -> bool:
    """Recognize a pure response-transport hiccup after candidate startup."""
    return retryable_transport_failure(execution)


def run_fixed_checks(control: SessionControl, checks: list[dict], logs: Path, *,
                     exit_timeout: float = 1.0,
                     deadline: float | None = None,
                     default_protocol: str = HTTP_ASCII_GET_HEAD_PORT80) -> dict:
    """Operator checks: request -> expected statuses (+optional contains)."""
    results = []
    for index, check in enumerate(checks):
        # Case validation treats a missing per-check protocol as the
        # firmware-level protocol.  Execution must use the same default or a
        # valid HNAP check is sent through the GET driver and rejected before
        # reaching the target.
        protocol = check.get("protocol", default_protocol)
        if "steps" in check:
            steps = [dict(item) for item in check["steps"]]
            if steps:
                final = steps[-1]
                if check.get("statuses") and not final.get("statuses"):
                    final["statuses"] = check["statuses"]
                if check.get("contains") and not final.get("contains"):
                    final["contains"] = check["contains"]
            execution = execute_steps(
                control, steps, protocol=protocol, phase="fixed",
                exit_timeout=exit_timeout, deadline=deadline)
            last = execution["results"][-1] if execution["results"] else {}
            response_status = last.get("http_status")
            # Per-step assertions have already run.  The outer check provides
            # the operator's final-response acceptance contract.
            record = {"protocol": protocol, "steps": [
                      {key: item.get(key) for key in
                       ("id", "status", "reason", "http_status")}
                      for item in execution["results"]],
                      "http_status": response_status,
                      "receive": last.get("delivery", {}).get("receive")}
            complete = execution["passed"]
            contains = check.get("contains", "")
            ok_status = response_status in check.get("statuses", [])
            record.update(passed=bool(complete and ok_status),
                          expected_statuses=check.get("statuses"),
                          contains=contains or None,
                          response_complete=complete)
            results.append(record)
            save_json(logs / "fixed-checks-progress.json", results)
            if not record["passed"]:
                break
            continue
        request = check["request"]
        target = control.current_target()
        exits_before = len(control.target_exits())
        if protocol == HTTP_ASCII_GET_HEAD_PORT80:
            delivery = control.deliver(request)
        else:
            delivery = deliver_request(control, request, protocol=protocol)
        new_exits = observe_exits(control, exits_before, exit_timeout,
                                  deadline=deadline)
        response = bytes.fromhex(delivery["response_hex"])
        parsed = protocol_driver(protocol).parse_response(
            response, request.get("method", "GET"))
        status = parsed.status if parsed is not None else http_status(response)
        record = {"protocol": protocol, "request": request,
                  "http_status": status,
                  "receive": delivery["receive"]}
        ok_status = status in check.get("statuses", [])
        contains = check.get("contains", "")
        ok_contains = (not contains or
                       (parsed is not None and
                        contains.encode("utf-8") in parsed.body))
        complete = delivery_complete(delivery) and parsed is not None
        # A new exit already proves this check failed.  Do not query identity
        # after that point: a dead target would turn a functional verdict into
        # an infrastructure error before this function can classify it.
        stable = (control.current_target() == target) if not new_exits else False
        record.update(passed=bool(complete and stable and ok_status and ok_contains),
                      expected_statuses=check.get("statuses"),
                      contains=contains or None,
                      response_complete=complete,
                      exits=new_exits)
        results.append(record)
        save_json(logs / "fixed-checks-progress.json", results)
        if not record["passed"]:
            break
    save_json(logs / "fixed-checks.json", results)
    failed = [r for r in results if not r["passed"]]
    if failed:
        raise RepairError("functional_failed",
                          f"Fixed functional checks failed: {failed}")
    return {"passed": True, "checks": len(checks)}


def replay_plan(control: SessionControl, plan: dict, logs: Path, *,
                exit_timeout: float = 10.0,
                transaction: str | None = None,
                deadline: float | None = None) -> dict:
    """Post-repair replay of the reproduction plan.

    Success = every control request still gets a response, no request
    produces a NEW fatal exit, and the target identity is unchanged after
    the replay. This is the mirror of the reproduction gate: what crashed
    before must now survive."""
    target0 = control.current_target()
    plan_protocol = plan.get("protocol")
    if plan_protocol in STEP_PROTOCOLS:
        if (plan.get("outcome") not in {"command_injection_marker", "fatal_exit"}
                and not is_semantic_violation_outcome(plan.get("outcome"))):
            raise RepairError("preparation_failed", "Unsupported multi-step replay")
        marker = plan.get("marker") if plan.get("outcome") == "command_injection_marker" else None
        execution = execute_steps(
            control, plan["requests"],
            protocol=plan_protocol,
            phase="candidate", marker=marker,
            exit_timeout=exit_timeout, deadline=deadline)
        transport_retry = None
        diagnostic_execution = None
        if _retryable_transport_failure(execution):
            diagnostic_execution = execution
            save_json(logs / "replay-attempt-1.json", execution)
            try:
                restart = _same_candidate_restart(
                    control, target0["sha256"], "replay-transport-retry",
                    logs, transaction=transaction)
            except RepairError as restart_exc:
                if firmware_deadline_exceeded(restart_exc):
                    raise
                transport_retry = {
                    "attempted": True,
                    "restart_failed": str(restart_exc)[:1000],
                }
            else:
                second = execute_steps(
                    control, plan["requests"],
                    protocol=plan_protocol,
                    phase="candidate", marker=marker,
                    exit_timeout=exit_timeout, deadline=deadline)
                transport_retry = {
                    "attempted": True,
                    "restart": restart,
                    "first_attempt": "replay-attempt-1.json",
                }
                execution = second
        bad = [{"id": item["id"], "status": item["status"],
                "reason": item.get("reason")}
               for item in execution["results"] if item["status"] != "ok"]
        replay = {
            "stable_identity": execution["stable_identity"],
            "identity_confirmed": execution["stable_identity"],
            "outcome": plan["outcome"],
            "marker": marker,
            "results": execution["results"],
            "violations": bad,
        }
        if transport_retry is not None:
            replay["transport_retry"] = transport_retry
        save_json(logs / "replay.json", replay)
        marker_passed = (
            marker_scenario_passed(execution, phase="candidate")
            if marker is not None else True)
        semantic_passed = (
            semantic_scenario_passed(execution, phase="candidate")
            if is_semantic_violation_outcome(plan.get("outcome")) else True)
        if bad or not execution["passed"] or not marker_passed or not semantic_passed:
            reasons = [
                f"{item['id']}: {item['reason'] or item['status']}"
                for item in bad
            ]
            if not execution["passed"] and not reasons:
                reasons.append(
                    "marker replay did not complete" if marker is not None
                    else ("semantic violation replay did not complete"
                          if is_semantic_violation_outcome(plan.get("outcome"))
                          else "stateful crash replay did not complete"))
            failure = next(
                (item for item in (
                    (diagnostic_execution or execution)["results"])
                 if item.get("status") != "ok"), {})
            failure_id = failure.get("id")
            plan_steps = plan.get("requests", [])
            failure_index = next(
                (index for index, item in enumerate(plan_steps)
                 if item.get("id") == failure_id), None)
            trigger_index = next(
                (index for index, item in enumerate(plan_steps)
                 if item.get("expect") in {"marker_created", "fatal_exit"}), None)
            reason = failure.get("reason") or ""
            verification_class = None
            if reason == "unexpected_marker":
                verification_class = "marker_still_created"
            elif reason == "violation_persisted":
                verification_class = "semantic_violation_persisted"
            elif reason == "target_exited":
                verification_class = "trigger_still_crashes"
            elif (trigger_index is not None
                    and failure_index is not None
                    and failure_index < trigger_index):
                verification_class = (
                    "pre_trigger_transport_failure"
                    if reason == "incomplete_response"
                    else "pre_trigger_functional_failure")
            elif trigger_index is not None and failure_index == trigger_index:
                verification_class = (
                    "trigger_transport_failure"
                    if reason == "incomplete_response"
                    else "trigger_functional_failure")
            elif reason in FUNCTIONAL_REASONS \
                    or reason.startswith("missing_capture_fields:"):
                verification_class = "pre_trigger_functional_failure"
            error = RepairError("verification_failed", "; ".join(reasons))
            if verification_class is not None:
                error.verification_class = verification_class
            raise error
        return replay
    if plan.get("protocol") == HTTP_ASCII_HNAP_SOAPACTION_PORT80:
        if plan.get("outcome") != "fatal_exit":
            raise RepairError("preparation_failed", "Unsupported HNAP replay")
        results = []
        protocol = HTTP_ASCII_HNAP_SOAPACTION_PORT80
        for item in plan.get("requests", []):
            request = {key: value for key, value in item.items()
                       if key not in {"id", "expect"}}
            exits_before = len(control.target_exits())
            delivery = deliver_request(control, request, protocol=protocol)
            new_exits = observe_exits(
                control, exits_before, exit_timeout, deadline=deadline)
            record = {"id": item.get("id"), "expect": item.get("expect"),
                      "delivery": {key: delivery.get(key)
                                   for key in ("bytes", "sha256", "receive")}}
            if new_exits:
                record.update(status="new_fatal_exit", exits=new_exits)
            elif not delivery_complete(delivery):
                record.update(status="incomplete_response")
            elif http_status(
                    bytes.fromhex(delivery.get("response_hex", ""))) is None:
                record.update(status="no_response")
            else:
                record.update(status="ok")
            results.append(record)
            save_json(logs / "replay-progress.json", results)
        bad = [item for item in results if item["status"] != "ok"]
        stable = (not bad
                  and control.current_target().get("sha256") == target0["sha256"])
        replay = {"stable_identity": stable, "results": results,
                  "violations": [{"id": item["id"], "status": item["status"]}
                                  for item in bad]}
        save_json(logs / "replay.json", replay)
        if bad or not stable:
            reasons = [f"{item['id']}: {item['status']}" for item in bad]
            if not stable and not reasons:
                reasons.append("target identity changed during HNAP replay")
            error = RepairError("verification_failed", "; ".join(reasons))
            failure = bad[0] if bad else {}
            if failure.get("status") == "new_fatal_exit":
                error.verification_class = "trigger_still_crashes"
            elif failure.get("expect") == "fatal_exit":
                error.verification_class = (
                    "trigger_transport_failure"
                    if failure.get("status") == "incomplete_response"
                    else "trigger_functional_failure")
            else:
                error.verification_class = "pre_trigger_functional_failure"
            raise error
        return replay
    results = []
    for item in plan["requests"]:
        # A candidate that crashed on an earlier request leaves the service
        # dead; restart it (same bytes, same transaction) so later control
        # requests report real behaviour instead of cascading no_response.
        if results and results[-1]["status"] == "new_fatal_exit":
            try:
                control.restart(transaction=transaction)
            except RepairError as exc:
                if firmware_deadline_exceeded(exc):
                    raise
                # The observed crash is already a candidate verdict.  A failed
                # recovery restart must not disguise that verdict as adapter
                # infrastructure failure.
                replay = {
                    "stable_identity": False,
                    "identity_confirmed": False,
                    "results": results,
                    "violations": [{"id": item["id"], "status": item["status"]}
                                   for item in results if item["status"] != "ok"],
                }
                save_json(logs / "replay.json", replay)
                raise RepairError(
                    "verification_failed",
                    f"{results[-1]['id']}: new_fatal_exit; later requests "
                    "were not replayed because the candidate could not restart"
                ) from exc
            if control.target_sha() != target0["sha256"]:
                raise RepairError(
                    "integrity_failed",
                    "Replay restart loaded bytes different from the candidate")
        request = {"method": item.get("method", "GET"), "path": item["path"]}
        exits_before = len(control.target_exits())
        delivery = control.deliver(request)
        # Every candidate request gets the full observation window.  A
        # response followed by a delayed fatal exit is still a failed repair.
        new_exits = observe_exits(control, exits_before, exit_timeout,
                                  deadline=deadline)
        record = {"id": item["id"], "delivery": {
            k: delivery.get(k) for k in ("bytes", "sha256", "receive")}}
        if new_exits:
            record.update(status="new_fatal_exit", exits=new_exits)
        elif not delivery_complete(delivery):
            record.update(status="incomplete_response")
        elif http_status(bytes.fromhex(delivery["response_hex"])) is None:
            record.update(status="no_response")
        else:
            record.update(status="ok")
        results.append(record)
        save_json(logs / "replay-progress.json", results)
    bad = [r for r in results if r["status"] != "ok"]
    if bad:
        # The behavioural violation is already decisive.  The final request may
        # have killed the target; asking for a live identity must not promote
        # that candidate failure to an infrastructure failure.
        stable = False
    else:
        identity = control.current_target()
        # Candidate-phase stability is about BYTES, not the live pid: a
        # restart after an observed crash legitimately changes the pid, and
        # the loop's own restarts do too. What must never change is which
        # binary runs.
        stable = identity["sha256"] == target0["sha256"]
    replay = {"stable_identity": stable, "results": results,
              "violations": [{"id": r["id"], "status": r["status"]} for r in bad]}
    save_json(logs / "replay.json", replay)
    if bad or not stable:
        reasons = [f"{r['id']}: {r['status']}" for r in bad]
        if not stable and not bad:
            reasons.append("target identity changed during replay")
        raise RepairError("verification_failed", "; ".join(reasons) or "replay failed")
    return replay


def verify_patch_invariants(
    baseline: Path,
    candidate: Path,
    patch_record: dict | None = None,
) -> dict:
    """Validate structural integrity of candidate bytes and patch metadata against baseline."""
    if not baseline.is_file() or not candidate.is_file():
        raise RepairError("integrity_failed", "Baseline or candidate bytes missing for invariant check")
    base_bytes = baseline.read_bytes()
    cand_bytes = candidate.read_bytes()
    base_sha = sha(baseline)
    cand_sha = sha(candidate)
    if cand_sha == base_sha:
        raise RepairError("integrity_failed", "Candidate bytes are identical to baseline bytes")
    is_elf = base_bytes[:4] == b"\x7fELF"
    if is_elf:
        if cand_bytes[:4] != b"\x7fELF":
            raise RepairError("integrity_failed", "Patched candidate is missing ELF magic header")
        if len(base_bytes) >= 52 and len(cand_bytes) >= 52:
            if cand_bytes[:7] != base_bytes[:7] or cand_bytes[18:20] != base_bytes[18:20]:
                raise RepairError("integrity_failed", "Candidate ELF architecture or class differs from baseline")
    implants = []
    if isinstance(patch_record, dict):
        rec_cand = patch_record.get("candidate_sha256")
        if isinstance(rec_cand, str) and rec_cand and rec_cand != cand_sha:
            raise RepairError("integrity_failed", "Candidate SHA-256 disagrees with patch record")
        rec_base = patch_record.get("baseline_sha256")
        if isinstance(rec_base, str) and rec_base and rec_base != base_sha:
            raise RepairError("integrity_failed", "Baseline SHA-256 disagrees with patch record")
        raw_implants = patch_record.get("implants") or []
        if isinstance(raw_implants, list):
            for item in raw_implants:
                if not isinstance(item, dict):
                    continue
                vaddr = item.get("vaddr")
                size = item.get("size")
                if (isinstance(vaddr, int) and not isinstance(vaddr, bool) and vaddr > 0
                        and isinstance(size, int) and not isinstance(size, bool) and size > 0):
                    implants.append({"site": item.get("site"), "vaddr": vaddr, "size": size})
                else:
                    raise RepairError("integrity_failed", f"Invalid implant metadata in patch record: {item}")
    return {
        "passed": True,
        "elf_checked": is_elf,
        "baseline_sha256": base_sha,
        "candidate_sha256": cand_sha,
        "implant_count": len(implants),
    }


def run_stability_check(
    control: SessionControl,
    checks: list[dict],
    logs: Path,
    *,
    repeats: int = 3,
    exit_timeout: float = 1.0,
    deadline: float | None = None,
    default_protocol: str = HTTP_ASCII_GET_HEAD_PORT80,
) -> dict:
    """Run repeated consecutive health checks without restarts to catch stateful or leak regressions."""
    if not checks or repeats <= 0:
        return {"passed": True, "executed": 0, "skipped": "no_checks"}
    logs.mkdir(parents=True, exist_ok=True)
    expected_sha = control.target_sha()
    latencies_ms: list[float] = []
    probe_checks = [checks[0]]
    for idx in range(1, repeats + 1):
        started = time.monotonic()
        res = run_fixed_checks(
            control, probe_checks, logs / f"iter-{idx}",
            exit_timeout=exit_timeout, deadline=deadline,
            default_protocol=default_protocol,
        )
        if not res.get("passed"):
            raise RepairError("verification_failed", f"Stability check iteration {idx} failed")
        latencies_ms.append(round((time.monotonic() - started) * 1000.0, 2))
    if control.target_sha() != expected_sha:
        raise RepairError("integrity_failed", "Target bytes changed during stability check")
    sorted_lat = sorted(latencies_ms)
    report = {
        "passed": True,
        "executed": repeats,
        "latencies_ms": latencies_ms,
        "median_ms": sorted_lat[len(sorted_lat) // 2],
    }
    save_json(logs / "stability.json", report)
    return report


def verify_candidate(control: SessionControl, *, checks: list[dict],
                     plan: dict, tests: list[dict], logs: Path,
                     exit_timeout: float = 10.0,
                     transaction: str | None = None,
                     deadline: float | None = None,
                     default_protocol: str =
                     HTTP_ASCII_GET_HEAD_PORT80,
                     equivalence_evidence: dict | None = None,
                     baseline: Path | None = None,
                     candidate: Path | None = None,
                     target_rel: str | None = None,
                     patch_record: dict | None = None,
                     stability_repeats: int = 0) -> dict:
    """Full verification of a DEPLOYED candidate (already replaced+restarted):
    fixed checks, plan replay and the model-generated test set. Tests run in
    candidate phase: every one must survive (crash tests must no longer kill
    the service)."""
    candidate_sha = control.target_sha()
    invariants = (
        verify_patch_invariants(baseline, candidate, patch_record)
        if baseline is not None and candidate is not None
        and baseline.is_file() and candidate.is_file()
        else None
    )
    fixed = run_fixed_checks(control, checks, logs,
                             exit_timeout=exit_timeout, deadline=deadline,
                             default_protocol=default_protocol)
    fixed_restart = _same_candidate_restart(
        control, candidate_sha, "fixed-to-replay", logs,
        transaction=transaction)
    replay = replay_plan(control, plan, logs, exit_timeout=exit_timeout,
                         transaction=transaction, deadline=deadline)
    replay_restart = _same_candidate_restart(
        control, candidate_sha, "replay-to-tests", logs,
        transaction=transaction)
    results = run_tests(control, tests, logs / "tests", phase="candidate",
                        exit_timeout=exit_timeout, baseline_sha=candidate_sha,
                        transaction=transaction, deadline=deadline)
    outcome = verdict(results)
    if not outcome["passed"]:
        holdout_ids = {t["id"] for t in tests if t["kind"] == "independent"}
        if any(item["id"] in holdout_ids for item in outcome["failed"]):
            # Detailed results remain local; this status is terminal and
            # must never become feedback to the repair model.
            raise RepairError("independent_rejected",
                              "Independent firmware evaluation rejected the candidate")
        raise RepairError("verification_failed",
                          f"Generated tests failed: {outcome['failed']}")
    equivalence = None
    if equivalence_evidence is not None:
        tests_restart = _same_candidate_restart(
            control, candidate_sha, "tests-to-equivalence", logs,
            transaction=transaction)
        equivalence = run_equivalence_validation(
            control,
            plan=plan,
            logs=logs / "equivalence",
            capacity=equivalence_evidence.get("capacity"),
            capacity_status=equivalence_evidence.get("capacity_status"),
            sibling_fields=equivalence_evidence.get("sibling_fields"),
            trigger_field=equivalence_evidence.get("trigger_field"),
            baseline=baseline,
            candidate=candidate,
            target_rel=target_rel,
            transaction=transaction,
            exit_timeout=exit_timeout,
            deadline=deadline,
            **{
                key: equivalence_evidence[key]
                for key in (
                    "length_tolerance",
                    "baseline_repeats",
                    "mutation_budget_seconds",
                    "mutation_max_requests",
                    "mutation_batch_size",
                    "baseline_normal_signatures",
                    "skip_mutation",
                )
                if key in equivalence_evidence
            },
        )
    effective_stability = (
        stability_repeats if stability_repeats > 0
        else int((equivalence_evidence or {}).get("stability_repeats", 3))
        if equivalence_evidence is not None else 0
    )
    stability = (
        run_stability_check(
            control, checks, logs / "stability",
            repeats=effective_stability,
            exit_timeout=exit_timeout, deadline=deadline,
            default_protocol=default_protocol,
        )
        if effective_stability > 0 and checks else None
    )
    summary = {"fixed": fixed,
               "phase_restarts": [fixed_restart, replay_restart],
               "replay": {"stable_identity": replay["stable_identity"]},
               "tests": outcome}
    if invariants is not None:
        summary["invariants"] = invariants
    if equivalence is not None:
        summary["equivalence"] = equivalence
    if stability is not None:
        summary["stability"] = stability
    save_json(logs / "candidate-verification.json", summary)
    result = {"fixed": fixed,
              "phase_restarts": [fixed_restart, replay_restart],
              "replay": replay, "tests": outcome}
    if invariants is not None:
        result["invariants"] = invariants
    if equivalence is not None:
        result["equivalence"] = equivalence
    if stability is not None:
        result["stability"] = stability
    return result


def redeploy_and_verify(control: SessionControl, *, baseline: Path,
                        candidate: Path, checks: list[dict], plan: dict,
                        tests: list[dict], logs: Path, target_rel: str,
                        transaction: str | None = None,
                        exit_timeout: float = 10.0,
                        deadline: float | None = None,
                        progress: Callable[[str], None] | None = None,
                        default_protocol: str =
                        HTTP_ASCII_GET_HEAD_PORT80,
                        equivalence_evidence: dict | None = None,
                        patch_record: dict | None = None) -> dict:
    """Acceptance-grade re-verification: roll back to the baseline bytes,
    re-verify the baseline still works (and the fault is still gone only
    after redeploying the candidate), then redeploy the candidate and run
    the full verification once more in the same session."""
    logs.mkdir(parents=True, exist_ok=True)
    # 1. Roll back to baseline bytes; service must work again.
    if progress is not None:
        progress("rollback-bytes")
    restore(control, baseline, target_rel, transaction=transaction)
    try:
        if progress is not None:
            progress("rollback-fixed-checks")
        rollback_checks = run_fixed_checks(
            control, checks, logs / "rollback", exit_timeout=exit_timeout,
            deadline=deadline, default_protocol=default_protocol)
    except RepairError as exc:
        # The candidate already passed this gate. A degraded restored
        # baseline is session/environment failure, not repair feedback.
        raise RepairError(
            "infrastructure_failed",
            "Restored baseline failed final fixed checks") from exc
    # Re-establish the causal baseline in the fresh verification session.
    # A changed rootfs/config can otherwise make the old trigger disappear and
    # let an unrelated candidate look successful.
    try:
        if progress is not None:
            progress("baseline-reproduction")
        for attempt in range(2):
            try:
                baseline_reproduction = reproduce_and_report(
                    control, plan, logs / "rollback" / "reproduction",
                    exit_timeout=exit_timeout, transaction=transaction,
                    deadline=deadline)
                break
            except RepairError as exc:
                if exc.status != "reproduction_failed" or attempt == 1:
                    raise
                control.restart(transaction=transaction)
    except RepairError as exc:
        raise RepairError(
            "infrastructure_failed",
            "Restored baseline no longer reproduces the confirmed fault") from exc
    control.restart(transaction=transaction)
    if progress is not None:
        progress("baseline-restart-check")
    if control.target_sha() != sha(baseline):
        raise RepairError(
            "integrity_failed",
            "Baseline restart after fault reproduction changed target bytes")
    save_json(logs / "rollback" / "rollback.json",
              {"restored_sha256": sha(baseline), "checks": rollback_checks,
               "reproduction_confirmed": baseline_reproduction["confirmed"]})
    # 2. Redeploy the candidate; verification must pass again.
    redeploy_wait = REDEPLOY_WAIT
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RepairError("infrastructure_failed",
                              "firmware.total_timeout_seconds exceeded")
        redeploy_wait = min(redeploy_wait, remaining)
    time.sleep(redeploy_wait)
    if progress is not None:
        progress("candidate-redeploy")
    candidate_sha = sha(candidate)
    replacement = control.replace_target(
        candidate, transaction=transaction, target_rel=target_rel)
    append_deployment_audit(logs / "deployment-audit.jsonl", {
        "time": time.time(), "event": "final_candidate_replacement",
        "expected_sha256": candidate_sha,
        **replacement,
    })
    if progress is not None:
        progress("candidate-verification")
    eq_kwargs = {}
    if equivalence_evidence is not None:
        eq_kwargs = {
            "equivalence_evidence": equivalence_evidence,
            "baseline": baseline,
            "candidate": candidate,
            "target_rel": target_rel,
        }
    verification = verify_candidate(control, checks=checks, plan=plan,
                                    tests=tests, logs=logs / "redeploy",
                                    exit_timeout=exit_timeout,
                                    transaction=transaction, deadline=deadline,
                                    default_protocol=default_protocol,
                                    patch_record=patch_record,
                                    **eq_kwargs)
    save_json(logs / "redeploy.json",
              {"candidate_sha256": sha(candidate), "baseline_sha256": sha(baseline),
               **verification})
    if progress is not None:
        progress("complete")
    return verification
