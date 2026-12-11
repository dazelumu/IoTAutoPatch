"""Hypothesis lifecycle accounting for firmware repair strategies.

The ledger is intentionally offline and deterministic.  It consumes events
already recorded by a run (or a replay of that run), separates controller
observation failures from runtime outcomes, and prevents a contradicted
strategy from being revived merely by changing its address.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from ..config import RepairError


REPAIR_STRATEGY_LEDGER_SCHEMA = "repair-strategy-ledger-v1"
STRATEGY_LIFECYCLES = ("open", "evidence_pending", "closed", "accepted")
CLOSE_REASONS = {
    "contradicted_by_runtime",
    "capacity_contradicted",
    "semantic_failure",
    "two_investigations_exhausted",
    "superseded",
}
MAX_INVESTIGATIONS_PER_STRATEGY = 2
MAX_EVENTS = 4096


_CONTROLLER_FAILURE_KINDS = {
    "probe_infrastructure_failed",
    "probe_control_incomplete",
    "probe_redirect_contract_failed",
    "probe_wrapper_contract_failed",
    "controller_connection_failure",
}
_RUNTIME_MISS_KINDS = {"not_observed", "runtime_miss"}
_CONTRADICTION_KINDS = {
    "hit_but_unfixed",
    "non_dominating",
    "capacity_contradicted",
    "semantic_failure",
}


def _fail(message: str, **details: Any) -> RepairError:
    error = RepairError("repair_strategy_ledger_invalid", message)
    error.details = details or None
    return error


def _strategy(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 120:
        raise _fail("event.strategy must be a 1..120 character string")
    return value


def _event_id(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 200:
        raise _fail("event.event_id must be a 1..200 character string")
    return value


def _normalize_event(value: Any, index: int) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _fail(f"events[{index}] must be an object")
    required = {"event_id", "strategy", "outcome"}
    optional = {
        "site", "reason", "evidence", "missing_evidence", "missing_primitives"
    }
    if not set(value).issubset(required | optional) or set(required) - set(value):
        raise _fail(
            f"events[{index}] requires {sorted(required)} and may only contain "
            f"{sorted(optional)}", actual=sorted(value)
        )
    outcome = value["outcome"]
    if outcome not in (
        "evidence_added", "property_blocked", "controller_probe_failed",
        "runtime_miss", "runtime_contradicted", "candidate_rejected",
        "accepted", "strategy_superseded", "source_observation_conflict",
    ):
        raise _fail(f"events[{index}].outcome is unsupported", outcome=outcome)
    site = value.get("site")
    if site is not None and (type(site) is not int or not 0 < site < 0x100000000):
        raise _fail(f"events[{index}].site must be a 32-bit address or null")
    evidence = value.get("evidence", [])
    if not isinstance(evidence, list) or len(evidence) > 64:
        raise _fail(f"events[{index}].evidence must contain at most 64 ids")
    if any(not isinstance(item, str) or not item or len(item) > 200
           for item in evidence):
        raise _fail(f"events[{index}].evidence contains an invalid id")
    if len(set(evidence)) != len(evidence):
        raise _fail(f"events[{index}].evidence repeats an id")
    missing_evidence = value.get("missing_evidence", [])
    missing_primitives = value.get("missing_primitives", [])
    for field in ("missing_evidence", "missing_primitives"):
        items = value.get(field, [])
        if not isinstance(items, list) or len(items) > 64:
            raise _fail(f"events[{index}].{field} must contain at most 64 strings")
        if any(not isinstance(item, str) or not item or len(item) > 200
               for item in items):
            raise _fail(f"events[{index}].{field} contains an invalid string")
    return {
        "event_id": _event_id(value["event_id"]),
        "strategy": _strategy(value["strategy"]),
        "outcome": outcome,
        "site": site,
        "reason": value.get("reason") if isinstance(
            value.get("reason"), str) else None,
        "evidence": evidence,
        "missing_evidence": missing_evidence,
        "missing_primitives": missing_primitives,
    }


def _close_reason(outcome: str, event: dict[str, Any]) -> str:
    if outcome == "runtime_contradicted":
        if "capacity" in (event.get("reason") or ""):
            return "capacity_contradicted"
        if event.get("missing_primitives"):
            return "semantic_failure"
        return "contradicted_by_runtime"
    if outcome == "candidate_rejected":
        return "semantic_failure"
    if outcome == "strategy_superseded":
        return "superseded"
    return "two_investigations_exhausted"


def _runtime_continuations(
    events: list[dict[str, Any]], *, from_index: int,
) -> list[dict[str, Any]]:
    """Find later runtime evidence that changes the terminal decision.

    Historical offline replay merges report probes with the evidence ledger;
    records without round ordering can appear after a contradiction.  Only a
    different runtime outcome invalidates that merged sequence.  Repeated
    misses or another contradiction preserve the stronger contradiction.
    """
    return [
        event for event in events[from_index:]
        if event["outcome"] == "accepted"
    ]


def build_repair_strategy_ledger(events: Iterable[Any]) -> dict[str, Any]:
    """Build a deterministic strategy lifecycle ledger from bounded events."""
    normalized = [_normalize_event(item, index) for index, item in enumerate(events)]
    if len(normalized) > MAX_EVENTS:
        raise _fail(f"events must contain at most {MAX_EVENTS} records")

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in normalized:
        grouped[event["strategy"]].append(event)

    records: dict[str, dict[str, Any]] = {}
    accepted = False
    for strategy in sorted(grouped):
        strategy_events = grouped[strategy]
        first_investigation_seen = False
        investigations = 0
        controller_failures = 0
        runtime_misses = 0
        contradictions = 0
        evidence: list[str] = []
        missing_evidence: list[str] = []
        missing_primitives: list[str] = []
        close_reason: str | None = None
        status = "open"

        terminal_event_index: int | None = None
        for event_index, event in enumerate(strategy_events):
            outcome = event["outcome"]
            if outcome == "accepted":
                status = "accepted"
                accepted = True
                evidence.extend(item for item in event["evidence"]
                                if item not in evidence)
                continue
            if status == "closed":
                if terminal_event_index is None:
                    terminal_event_index = event_index
                continue

            for item in event["evidence"]:
                if item not in evidence:
                    evidence.append(item)
            for item in event["missing_evidence"]:
                if item not in missing_evidence:
                    missing_evidence.append(item)
            for item in event["missing_primitives"]:
                if item not in missing_primitives:
                    missing_primitives.append(item)

            if outcome == "evidence_added":
                status = "evidence_pending" if status == "open" else status
                continue
            if outcome == "property_blocked":
                status = "evidence_pending"
                continue
            if outcome == "controller_probe_failed":
                controller_failures += 1
                status = "evidence_pending"
                continue

            # This is a runtime-tested outcome.
            if not first_investigation_seen:
                first_investigation_seen = True
                investigations = 1
            elif outcome in {"runtime_miss", "runtime_contradicted",
                             "candidate_rejected"}:
                investigations += 1

            if outcome == "runtime_miss":
                runtime_misses += 1
            elif outcome == "runtime_contradicted":
                contradictions += 1
                close_reason = _close_reason(outcome, event)
                status = "closed"
                terminal_event_index = event_index
            elif outcome == "candidate_rejected":
                contradictions += 1
                close_reason = _close_reason(outcome, event)
                status = "closed"
                terminal_event_index = event_index
            elif outcome == "strategy_superseded":
                close_reason = _close_reason(outcome, event)
                status = "closed"
                terminal_event_index = event_index

            if (status != "closed" and investigations >=
                    MAX_INVESTIGATIONS_PER_STRATEGY):
                close_reason = _close_reason(outcome, event)
                status = "closed"
                terminal_event_index = event_index

        if terminal_event_index is not None:
            continued = _runtime_continuations(
                strategy_events, from_index=terminal_event_index + 1,
            )
        else:
            continued = []
        if continued:
            raise _fail(
                "closed strategy cannot continue with a runtime-tested event",
                strategy=strategy,
                event_id=continued[0]["event_id"],
            )

        records[strategy] = {
            "strategy": strategy,
            "status": status,
            "investigations": investigations,
            "controller_probe_failures": controller_failures,
            "runtime_misses": runtime_misses,
            "runtime_contradictions": contradictions,
            "evidence": evidence,
            "missing_evidence": missing_evidence,
            "missing_primitives": missing_primitives,
            "close_reason": close_reason,
            "sites_observed": sorted({
                event["site"] for event in strategy_events
                if event["site"] is not None
            }),
            "event_ids": [event["event_id"] for event in strategy_events],
        }

    all_closed = bool(records) and all(
        record["status"] == "closed" for record in records.values()
    )
    capability_insufficient = (
        not accepted and all_closed
        and any(
            record["missing_evidence"] or record["missing_primitives"]
            for record in records.values()
        )
    )
    terminal = {
        "status": "capability_insufficient" if capability_insufficient else (
            "accepted" if accepted else "strategy_search_incomplete"
        ),
        "all_strategies_closed": all_closed,
        "missing_evidence": sorted({
            item for record in records.values()
            for item in record["missing_evidence"]
        }),
        "missing_primitives": sorted({
            item for record in records.values()
            for item in record["missing_primitives"]
        }),
    }
    return {
        "schema": REPAIR_STRATEGY_LEDGER_SCHEMA,
        "max_investigations_per_strategy": MAX_INVESTIGATIONS_PER_STRATEGY,
        "strategy_count": len(records),
        "strategies": records,
        "terminal": terminal,
    }


def can_reopen_strategy(
    ledger: dict[str, Any], strategy: str, *, new_strategy: str,
) -> bool:
    """A closed strategy cannot be revived by moving the same idea elsewhere."""
    if ledger.get("schema") != REPAIR_STRATEGY_LEDGER_SCHEMA:
        raise _fail("ledger.schema must be repair-strategy-ledger-v1")
    return ledger["strategies"].get(new_strategy, {}).get("status") != "closed"
