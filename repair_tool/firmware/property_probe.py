"""Property-level classification for firmware repair candidates.

Phase 4 separates four independent observations: request taint, capacity,
cut dominance, and semantic blast radius.  The classifier is deliberately
read-only: it interprets existing graph/evidence records and never turns a
controller failure into a runtime miss or a marker hit into a repair verdict.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from ..config import RepairError


PROPERTY_PROBE_SCHEMA = "property-probe-report-v1"
TAINT_STATES = {"request_owned", "derived", "unknown", "contradicted"}
CAPACITY_STATES = {"known_safe", "unknown", "contradicted", "probe_failed"}
DOMINANCE_STATES = {
    "not_observed",
    "path_hit_only",
    "path_relevant_non_dominating",
    "dominating",
    "probe_failed",
}
BLAST_RADIUS_STATES = {"single_caller", "shared", "unknown"}
CONTROLLER_FAILURE_KINDS = {
    "probe_infrastructure_failed",
    "probe_control_incomplete",
    "probe_redirect_contract_failed",
    "probe_wrapper_contract_failed",
}


def _fail(message: str, **details: Any) -> RepairError:
    error = RepairError("property_probe_invalid", message)
    error.details = details or None
    return error


def _records_for_site(ledger: Iterable[Any], site: int, kind: str) -> list[dict]:
    return [
        record for record in ledger
        if isinstance(record, dict) and record.get("kind") == kind
        and record.get("site") == site
    ]


def _latest(records: list[dict]) -> dict | None:
    if not records:
        return None
    return max(
        records,
        key=lambda item: (
            item.get("time", 0),
            str(item.get("id", "")),
        ),
    )


def _taint_state(candidate: dict[str, Any]) -> str:
    states = set(candidate.get("taint_states") or [])
    if "contradicted" in states:
        return "contradicted"
    if "probe_failed" in states:
        # Taint does not have a dedicated runtime transport yet; preserve the
        # observation gap without inventing a contradiction.
        return "unknown"
    if "confirmed" in states:
        return "request_owned" if candidate.get("origin_class") == "direct" else "derived"
    if "unconfirmed" in states:
        return "derived"
    return "unknown"


def _capacity_state(candidate: dict[str, Any]) -> str:
    state = candidate.get("capacity_state")
    return {
        "confirmed": "known_safe",
        "unknown": "unknown",
        "contradicted": "contradicted",
        "probe_failed": "probe_failed",
    }.get(state, "unknown")


def _dominance_state(
    probes: list[dict], runtime_failures: list[dict],
) -> tuple[str, dict[str, Any]]:
    latest_probe = _latest(probes)
    if any(item.get("status") == "hit_but_unfixed" for item in runtime_failures):
        return "path_relevant_non_dominating", {
            "evidence": runtime_failures[0].get("evidence")
                        or runtime_failures[0].get("id"),
            "reason": "runtime_hit_but_unfixed",
        }
    if latest_probe is None:
        return "not_observed", {"reason": "no_patch_site_probe"}
    failure_kind = latest_probe.get("failure_kind")
    if failure_kind in CONTROLLER_FAILURE_KINDS:
        return "probe_failed", {
            "evidence": latest_probe.get("id"),
            "failure_kind": failure_kind,
            "claim_kind": latest_probe.get("claim_kind", "controller_probe_failure"),
            "affects_site_fact": latest_probe.get("affects_site_fact", False),
        }
    if latest_probe.get("outcome") == "hit":
        return "path_hit_only", {
            "evidence": latest_probe.get("id"),
            "marker_found": latest_probe.get("marker_found", True),
            "reason": "marker_hit_without_cut_differential",
        }
    if latest_probe.get("outcome") == "not_observed":
        return "not_observed", {
            "evidence": latest_probe.get("id"),
            "reason": "runtime_not_observed",
        }
    return "probe_failed", {
        "evidence": latest_probe.get("id"),
        "reason": "probe_inconclusive",
        "failure_kind": failure_kind,
    }


def _semantic_blast_radius(
    candidate: dict[str, Any], graph: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    node_id = candidate.get("node")
    if not isinstance(node_id, str):
        return "unknown", {"reason": "candidate_node_missing"}
    callers: set[str] = set()
    for edge in graph.get("edges", []):
        if (edge.get("target") == node_id
                and edge.get("relation") in {"contains-call", "contains-copy"}):
            source_node = next(
                (node for node in graph.get("nodes", [])
                 if node.get("id") == edge.get("source")),
                None,
            )
            if source_node is not None:
                callers.add(source_node.get("id"))
    if not callers:
        return "unknown", {
            "reason": "caller_coverage_missing",
            "covered_callers": [],
        }
    state = "shared" if len(callers) > 1 else "single_caller"
    return state, {
        "covered_caller_count": len(callers),
        "covered_callers": sorted(callers)[:32],
        "coverage": "observed_graph_window_only",
    }


def _recommended_next(candidate: dict[str, Any], dimensions: dict[str, Any]) -> list[str]:
    actions: list[str] = []
    capacity = dimensions["capacity"]
    dominance = dimensions["dominance"]
    blast = dimensions["semantic_blast_radius"]
    if dimensions["taint"] == "unknown":
        actions.append("taint_prefix_probe")
    if capacity == "probe_failed":
        actions.append("retry_capacity_oracle_once")
    elif capacity == "unknown":
        actions.append("capacity_oracle")
    elif capacity == "contradicted":
        actions.append("close_inplace_write_strategy")
    if dominance == "probe_failed":
        actions.append("retry_cut_dominance_once")
    elif dominance == "path_hit_only":
        actions.append("cut_dominance_probe")
    elif dominance == "path_relevant_non_dominating":
        actions.append("expand_to_source_or_multi_site_plan")
    if blast == "shared":
        actions.append("semantic_blast_radius_probe")
    if not actions:
        actions.append("plan_deployable_property_review")
    return actions


def classify_property_probe(
    candidate: dict[str, Any], *, graph: dict[str, Any], ledger: Iterable[Any],
    runtime_failures: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Classify one graph candidate using existing observations only."""
    if not isinstance(candidate, dict) or not isinstance(graph, dict):
        raise _fail("candidate and graph must be objects")
    if graph.get("schema") != "repair-graph-v1":
        raise _fail("graph schema must be repair-graph-v1")
    site = candidate.get("site")
    if type(site) is not int:
        raise _fail("candidate.site must be an integer address")
    if not any(item.get("site") == site for item in graph.get("candidate_index", [])):
        raise _fail("candidate is not present in graph candidate_index", site=site)

    records = [record for record in ledger if isinstance(record, dict)]
    probes = _records_for_site(records, site, "patch_site_probe")
    failures = [
        item for item in runtime_failures
        if isinstance(item, dict) and item.get("site") == site
    ]
    taint = _taint_state(candidate)
    capacity = _capacity_state(candidate)
    dominance, dominance_details = _dominance_state(probes, failures)
    blast, blast_details = _semantic_blast_radius(candidate, graph)
    if taint not in TAINT_STATES:
        raise _fail("invalid taint state", state=taint)
    if capacity not in CAPACITY_STATES:
        raise _fail("invalid capacity state", state=capacity)
    if dominance not in DOMINANCE_STATES:
        raise _fail("invalid dominance state", state=dominance)
    if blast not in BLAST_RADIUS_STATES:
        raise _fail("invalid blast radius state", state=blast)

    dimensions = {
        "taint": taint,
        "capacity": capacity,
        "dominance": dominance,
        "semantic_blast_radius": blast,
    }
    blockers: list[str] = []
    if taint in {"unknown", "contradicted"}:
        blockers.append("taint_not_request_owned")
    if capacity != "known_safe":
        blockers.append(f"capacity_{capacity}")
    if dominance != "dominating":
        blockers.append(f"dominance_{dominance}")
    if blast != "single_caller":
        blockers.append(f"blast_radius_{blast}")
    return {
        "schema": PROPERTY_PROBE_SCHEMA,
        "site": site,
        "node": candidate.get("node"),
        "layer": candidate.get("layer"),
        "taint": taint,
        "capacity": capacity,
        "dominance": dominance,
        "semantic_blast_radius": blast,
        "details": {
            "dominance": dominance_details,
            "semantic_blast_radius": blast_details,
        },
        "deployment_blockers": blockers,
        "recommended_next": _recommended_next(candidate, dimensions),
        "claim": "read_only_property_classification",
    }


def classify_graph_property_probes(
    graph: dict[str, Any], ledger: Iterable[Any],
    runtime_failures: Iterable[dict[str, Any]] = (),
    *, limit: int = 64,
) -> list[dict[str, Any]]:
    """Classify up to limit graph candidates using the recorded evidence.

    Raises:
        RepairError: The requested limit is outside the supported range.
    """
    if not 1 <= limit <= 256:
        raise _fail("limit must be 1..256")
    failures = [item for item in runtime_failures if isinstance(item, dict)]
    return [
        classify_property_probe(candidate, graph=graph, ledger=ledger,
                                runtime_failures=failures)
        for candidate in graph.get("candidate_index", [])[:limit]
    ]
