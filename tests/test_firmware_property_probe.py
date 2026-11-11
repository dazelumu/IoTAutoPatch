from __future__ import annotations

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.property_probe import (
    classify_graph_property_probes,
    classify_property_probe,
)


def candidate(**overrides):
    base = {
        "site": 0x4122E0,
        "node": "sink:4268768:sprintf",
        "layer": "L1_protocol_driver",
        "taint_states": ["unconfirmed"],
        "origin_class": "derived",
        "capacity_state": "contradicted",
    }
    base.update(overrides)
    return base


def graph_with_candidate(item):
    return {
        "schema": "repair-graph-v1",
        "nodes": [
            {"id": "buffer:function:4267904", "kind": "buffer"},
            {"id": item["node"], "kind": "sink"},
            {"id": "buffer:function:4252332", "kind": "buffer"},
        ],
        "edges": [
            {"source": "buffer:function:4267904", "target": item["node"],
             "relation": "contains-call", "state": "confirmed"},
            {"source": "buffer:function:4252332", "target": item["node"],
             "relation": "contains-call", "state": "confirmed"},
        ],
        "candidate_index": [item],
    }


def test_goert_upstream_candidate_is_non_dominating_and_capacity_contradicted() -> None:
    item = candidate()
    ledger = [{
        "id": "e30", "kind": "patch_site_probe", "site": item["site"],
        "outcome": "hit", "failure_kind": None, "time": 1,
    }]
    failures = [{"site": item["site"], "status": "hit_but_unfixed",
                 "evidence": "e31"}]
    report = classify_property_probe(
        item, graph=graph_with_candidate(item), ledger=ledger,
        runtime_failures=failures)

    assert report["schema"] == "property-probe-report-v1"
    assert report["taint"] == "derived"
    assert report["capacity"] == "contradicted"
    assert report["dominance"] == "path_relevant_non_dominating"
    assert report["semantic_blast_radius"] == "shared"
    assert "close_inplace_write_strategy" in report["recommended_next"]
    assert "expand_to_source_or_multi_site_plan" in report["recommended_next"]
    assert "semantic_blast_radius_probe" in report["recommended_next"]
    assert report["deployment_blockers"]


def test_marker_hit_without_cut_is_not_a_repair_verdict() -> None:
    item = candidate(site=0x413B38, node="sink:4275000:sobj_add_string",
                     capacity_state="unknown")
    ledger = [{
        "id": "e55", "kind": "patch_site_probe", "site": item["site"],
        "outcome": "hit", "failure_kind": None, "time": 2,
    }]
    report = classify_property_probe(
        item, graph=graph_with_candidate(item), ledger=ledger)
    assert report["dominance"] == "path_hit_only"
    assert report["capacity"] == "unknown"
    assert "cut_dominance_probe" in report["recommended_next"]
    assert "capacity_oracle" in report["recommended_next"]
    assert report["deployment_blockers"]


def test_controller_failure_is_never_runtime_miss() -> None:
    item = candidate(site=0x4123C0, node="sink:4268992:sobj_add_string",
                     capacity_state="unknown")
    ledger = [{
        "id": "e82", "kind": "patch_site_probe", "site": item["site"],
        "outcome": "inconclusive", "failure_kind": "probe_infrastructure_failed",
        "claim_kind": "controller_probe_failure", "affects_site_fact": False,
        "time": 3,
    }]
    report = classify_property_probe(
        item, graph=graph_with_candidate(item), ledger=ledger)
    assert report["dominance"] == "probe_failed"
    assert report["details"]["dominance"]["claim_kind"] == "controller_probe_failure"
    assert report["details"]["dominance"]["affects_site_fact"] is False
    assert "retry_cut_dominance_once" in report["recommended_next"]
    assert report["deployment_blockers"]


def test_deployable_candidate_requires_all_four_properties() -> None:
    item = candidate(
        site=0x4121A4,
        node="sink:4268452:xmldbc_set",
        taint_states=["confirmed"],
        origin_class="direct",
        capacity_state="confirmed",
    )
    graph = graph_with_candidate(item)
    # Remove the second caller so this synthetic node is single-caller.
    graph["edges"] = graph["edges"][:1]
    ledger = [{
        "id": "e-ok", "kind": "patch_site_probe", "site": item["site"],
        "outcome": "hit", "failure_kind": None, "time": 4,
    }]
    report = classify_property_probe(item, graph=graph, ledger=ledger)
    assert report["taint"] == "request_owned"
    assert report["capacity"] == "known_safe"
    assert report["dominance"] == "path_hit_only"
    assert report["semantic_blast_radius"] == "single_caller"
    assert "cut_dominance_probe" in report["recommended_next"]
    assert report["deployment_blockers"] == ["dominance_path_hit_only"]


def test_graph_classifier_bounds_and_unknown_candidate() -> None:
    graph = graph_with_candidate(candidate())
    reports = classify_graph_property_probes(graph, [], [], limit=1)
    assert len(reports) == 1
    assert reports[0]["dominance"] == "not_observed"
    with pytest.raises(RepairError):
        classify_graph_property_probes(graph, [], [], limit=0)
    with pytest.raises(RepairError):
        classify_property_probe(
            candidate(site=0x999999), graph=graph, ledger=[])
