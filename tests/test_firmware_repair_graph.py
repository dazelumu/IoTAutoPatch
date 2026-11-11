from __future__ import annotations

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.repair_graph import build_repair_graph


def query_record(record_id: str, op: str, **values):
    return {
        "id": record_id,
        "kind": "controller_query",
        "status": "answered",
        "query": {"op": op, **values.pop("query", {})},
        "answer": {"op": op, **values.pop("answer", {})},
        **values,
    }


def test_builds_source_copy_sink_and_capacity_from_real_shapes() -> None:
    source = query_record(
        "e7", "request_source_dataflow",
        query={"field": "HTTP_SOAPACTION"},
        answer={
            "field": "HTTP_SOAPACTION",
            "decision": "direct_source_available",
            "input_lookups": [{
                "site": 0x40E328,
                "callee": "getenv",
                "function": {"start": 0x40E2AC, "end": 0x40E5E8,
                             "name": "soapcgi_main"},
                "redirectable": True,
            }],
            "direct_source_consumers": [{
                "site": 0x40E3DC,
                "callee": "strlen",
                "function": {"start": 0x40E2AC, "end": 0x40E5E8,
                             "name": "soapcgi_main"},
                "redirectable": True,
                "origin_class": "direct",
            }],
            "derived_source_consumers": [{
                "site": 0x4121C4,
                "callee": "sprintf",
                "function": {"start": 0x411F80, "end": 0x412490,
                             "name": "hnap_main"},
                "redirectable": True,
                "origin_class": "derived",
                "argument": {"kind": "register_offset", "offset": 1},
            }],
        })
    calls = query_record(
        "e50", "function_calls",
        query={"address": 0x411F80, "limit": 30},
        answer={
            "address": 0x411F80,
            "function": {"start": 0x411F80, "end": 0x412490,
                         "name": "hnap_main"},
            "offset": 0, "total": 1, "returned": 1, "truncated": False,
            "calls": [{
                "vaddr": 0x4121C4, "callee": "sprintf",
                "sequence": "split_t9_jalr", "redirectable": True,
            }],
        })
    capacity = {
        "id": "e31", "kind": "runtime_capacity_observation",
        "site": 0x4122E0,
        "decision": {
            "status": "not_established", "reason": "runtime_argument_mismatch",
            "safe_to_write": False,
        },
    }
    graph = build_repair_graph([source, calls, capacity],
                               source_field="HTTP_SOAPACTION")

    assert graph["schema"] == "repair-graph-v1"
    assert graph["record_counts"]["request_source_dataflow"] == 1
    node_ids = {node["id"] for node in graph["nodes"]}
    assert "source:HTTP_SOAPACTION" in node_ids
    assert "sink:4268484:sprintf" in node_ids
    assert "capacity:runtime:4268768" in node_ids
    edges = {(edge["source"], edge["target"], edge["relation"])
             for edge in graph["edges"]}
    assert ("source:HTTP_SOAPACTION", "sink:4268484:sprintf", "taint") in edges
    assert graph["candidate_index"]
    derived = next(item for item in graph["candidate_index"]
                   if item["site"] == 4268484)
    assert derived["capacity_state"] == "unknown"
    assert derived["origin_class"] == "derived"


def test_inline_copy_is_evidence_only_and_capacity_not_established() -> None:
    source = query_record(
        "e1", "request_source_dataflow",
        query={"field": "SOAPACTION"},
        answer={
            "field": "SOAPACTION",
            "decision": "direct_source_available",
            "input_lookups": [],
            "direct_source_consumers": [],
            "derived_source_consumers": [{
                "site": 0x413AE8, "callee": "sobj_add_string",
                "function": {"start": 0x413AE8, "end": 0x413BAC,
                             "name": "sobj_add_string"},
                "origin_class": "derived", "redirectable": False,
            }],
        })
    inline = query_record(
        "e2", "inline_copy_sequence",
        query={"address": 0x413AE8, "max_instructions": 64},
        answer={
            "address": 0x413AE8,
            "function": {"start": 0x413AE8, "end": 0x413BAC,
                         "name": "sobj_add_string"},
            "window": {"truncated": False}, "store_count": 7,
            "loop_backedge_count": 1, "truncated": False,
        })
    graph = build_repair_graph([source, inline], source_field="SOAPACTION")
    sink = next(node for node in graph["nodes"]
                if node["kind"] == "sink" and node["properties"]["site"] == 0x413AE8)
    assert sink["label"] == "sobj_add_string"
    inline_nodes = [node for node in graph["nodes"]
                    if node["id"].startswith("copy:inline:")]
    assert inline_nodes
    candidate = graph["candidate_index"][0]
    assert candidate["capacity_state"] == "unknown"
    assert candidate["blast_radius"] == "unknown"


def test_failed_query_does_not_become_confirmed_edge() -> None:
    source = query_record(
        "e1", "request_source_dataflow",
        query={"field": "X"},
        answer={"field": "X", "decision": "direct_source_available",
                "input_lookups": [], "direct_source_consumers": [],
                "derived_source_consumers": []})
    failed = query_record(
        "e2", "function_calls", query={"address": 0x400000},
        answer={"address": 0x400000, "calls": []})
    failed["status"] = "failed"
    graph = build_repair_graph([source, failed], source_field="X")
    assert all(edge["state"] != "confirmed" for edge in graph["edges"])


def test_missing_source_and_bounds_are_rejected() -> None:
    with pytest.raises(RepairError):
        build_repair_graph([], source_field="HTTP_SOAPACTION")
    record = query_record(
        "e1", "request_source_dataflow",
        query={"field": "OTHER"}, answer={"field": "OTHER"})
    with pytest.raises(RepairError):
        build_repair_graph([record], source_field="HTTP_SOAPACTION")
