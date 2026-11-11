from __future__ import annotations

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.repair_strategies import (
    build_repair_strategy_ledger,
    can_reopen_strategy,
)


def event(strategy: str, outcome: str, **kwargs):
    return {
        "event_id": f"{strategy}-{outcome}-{kwargs.get('site', 0)}",
        "strategy": strategy,
        "outcome": outcome,
        **kwargs,
    }


def test_controller_failure_is_not_runtime_miss() -> None:
    ledger = build_repair_strategy_ledger([
        event("source-boundary", "controller_probe_failed", site=0x4122E0),
        event("source-boundary", "controller_probe_failed", site=0x4122E0),
        event("source-boundary", "controller_probe_failed", site=0x4122E0),
    ])
    record = ledger["strategies"]["source-boundary"]
    assert record["status"] == "evidence_pending"
    assert record["investigations"] == 0
    assert record["controller_probe_failures"] == 3
    assert record["runtime_misses"] == 0
    assert ledger["terminal"]["status"] == "strategy_search_incomplete"


def test_two_runtime_misses_close_but_cannot_revive_by_address() -> None:
    ledger = build_repair_strategy_ledger([
        event("block-only-wrapper", "runtime_miss", site=0x4122E0),
        event("block-only-wrapper", "runtime_miss", site=0x413B6C),
    ])
    record = ledger["strategies"]["block-only-wrapper"]
    assert record["status"] == "closed"
    assert record["investigations"] == 2
    assert record["close_reason"] == "two_investigations_exhausted"
    reopened = can_reopen_strategy(
        ledger, "block-only-wrapper", new_strategy="block-only-wrapper",
    )
    assert reopened is False
    assert can_reopen_strategy(
        ledger, "block-only-wrapper", new_strategy="source-boundary-normalizer",
    ) is True


def test_runtime_contradiction_closes_immediately_with_required_evidence() -> None:
    ledger = build_repair_strategy_ledger([
        event(
            "in-place-normalizer", "runtime_contradicted", site=0x4122E0,
            reason="capacity contradicted",
            missing_evidence=["capacity oracle for HTTP_SOAPACTION"],
            missing_primitives=["request-owned source boundary template"],
        ),
    ])
    record = ledger["strategies"]["in-place-normalizer"]
    assert record["status"] == "closed"
    assert record["close_reason"] == "capacity_contradicted"
    assert ledger["terminal"]["status"] == "capability_insufficient"
    assert ledger["terminal"]["missing_evidence"] == [
        "capacity oracle for HTTP_SOAPACTION"
    ]
    assert ledger["terminal"]["missing_primitives"] == [
        "request-owned source boundary template"
    ]


def test_closed_strategy_rejects_more_events() -> None:
    ledger = build_repair_strategy_ledger([
        event("block-only-wrapper", "runtime_contradicted", site=0x4122E0),
    ])
    assert ledger["strategies"]["block-only-wrapper"]["status"] == "closed"
    with pytest.raises(RepairError) as exc_info:
        build_repair_strategy_ledger([
            event("block-only-wrapper", "runtime_contradicted", site=0x4122E0),
            event("block-only-wrapper", "accepted", site=0x413B6C),
        ])
    assert exc_info.value.status == "repair_strategy_ledger_invalid"


def test_capability_insufficient_requires_all_closed_and_gaps() -> None:
    ledger = build_repair_strategy_ledger([
        event(
            "block-only-wrapper", "runtime_contradicted", site=0x4122E0,
            missing_primitives=["multi-site transaction"],
        ),
        event("source-boundary", "evidence_added", evidence=["source-1"]),
    ])
    assert ledger["terminal"]["status"] == "strategy_search_incomplete"
    assert ledger["terminal"]["all_strategies_closed"] is False

    closed = build_repair_strategy_ledger([
        event(
            "block-only-wrapper", "runtime_contradicted", site=0x4122E0,
            missing_primitives=["multi-site transaction"],
        ),
        event(
            "source-boundary", "candidate_rejected", site=0x4122E0,
            missing_evidence=["request-owned storage"],
        ),
    ])
    assert closed["terminal"]["status"] == "capability_insufficient"
    assert closed["terminal"]["all_strategies_closed"] is True
    assert closed["terminal"]["missing_primitives"] == ["multi-site transaction"]


def test_accepted_strategy_wins_over_open_work() -> None:
    ledger = build_repair_strategy_ledger([
        event("wrapper", "accepted", evidence=["candidate-1"]),
        event("source-boundary", "property_blocked", site=0x4122E0),
    ])
    assert ledger["terminal"]["status"] == "accepted"
    assert ledger["strategies"]["wrapper"]["status"] == "accepted"


def test_event_validation_rejects_duplicate_evidence_and_bad_site() -> None:
    with pytest.raises(RepairError):
        build_repair_strategy_ledger([
            event("wrapper", "evidence_added", evidence=["same", "same"]),
        ])
    with pytest.raises(RepairError):
        build_repair_strategy_ledger([
            event("wrapper", "runtime_miss", site="0x4122e0"),
        ])
