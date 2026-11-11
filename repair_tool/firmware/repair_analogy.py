"""Deterministic retrieval of repair analogies from confirmed case patterns.

The index is intentionally local and rule-based: it maps observable facts
(protocol, request source, fault outcome, callee class) to repair-layer
lessons.  It never returns an address and never authorizes an edit.
"""
from __future__ import annotations

from typing import Any, Iterable


ANALOGY_SCHEMA = "repair-analogy-index-v1"

_ANALOGIES: tuple[dict[str, Any], ...] = (
    {
        "analogy_id": "hnap-long-header-source-boundary",
        "match": {"protocol": "http-ascii-hnap-soapaction-port80",
                  "outcome": "fatal_exit"},
        "lesson": (
            "Long request headers can flow through several format/copy calls. "
            "A blocked downstream copy is non-dominating when the fault "
            "remains; prefer the earliest confirmed input lookup on the "
            "actual crash route and prove return capacity before truncation."),
        "preferred_layer": "input_lookup_return",
        "avoid": ["downstream_copy_noop", "sink_replacement"],
    },
    {
        "analogy_id": "form-command-injection-wrapper",
        "match": {"outcome": "command_injection_marker"},
        "lesson": (
            "A command sink may be required for valid behavior. Prefer a "
            "wrapper that rejects only hostile input and calls the original "
            "callee for valid requests."),
        "preferred_layer": "behavior_critical_sink_wrapper",
        "avoid": ["block_only_wrapper"],
    },
    {
        "analogy_id": "request-field-memory-overflow",
        "match": {"outcome": "fatal_exit", "source": "request_field"},
        "lesson": (
            "For memory faults, separate crash sink, downstream copy, and "
            "input boundary. Runtime hit alone does not prove a dominating "
            "cut; preserve normal control while removing the trigger."),
        "preferred_layer": "dominating_boundary_first",
        "avoid": ["crash_site_only_repair"],
    },
)


def _matches(facts: dict[str, Any], match: dict[str, Any]) -> bool:
    return all(facts.get(key) == value for key, value in match.items())


def retrieve_repair_analogies(facts: Iterable[Any] | dict[str, Any] | None,
                              *, limit: int = 4) -> dict[str, Any]:
    """Return bounded advisory lessons for the current observed facts."""
    fact_map = facts if isinstance(facts, dict) else {}
    records = [
        {key: value for key, value in item.items() if key != "match"}
        for item in _ANALOGIES if _matches(fact_map, item["match"])
    ][:max(0, limit)]
    return {
        "schema": ANALOGY_SCHEMA,
        "status": "advisory",
        "analogies": records,
        "notice": (
            "Analogies are prior-case patterns only. They do not identify an "
            "address, prove ownership, or authorize an edit."),
    }
