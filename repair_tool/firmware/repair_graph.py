"""Bounded Source-Copy-Sink-Capacity graph built from existing evidence."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..config import RepairError


GRAPH_SCHEMA = "repair-graph-v1"
MAX_NODES = 2048
MAX_EDGES = 4096
GRAPH_OPS = {
    "request_source_dataflow",
    "function_calls",
    "inline_copy_sequence",
    "argument_flow",
}
SOURCE_EDGE_STATES = {"confirmed", "unconfirmed", "contradicted", "probe_failed"}
SINK_CALLEES = {
    "sprintf", "strcpy", "strncpy", "memcpy", "sobj_add_string", "xmldbc_set"
}
SOURCE_CONSUMER_CALLEES = {"strlen", "strchr", "strrchr", "strcmp"}
COPY_CALLEES = {"sprintf", "strcpy", "strncpy", "memcpy"}


def _fail(message: str, **details: Any) -> RepairError:
    error = RepairError("repair_graph_invalid", message)
    error.details = details or None
    return error


def _valid_record(record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    query = record.get("query")
    answer = record.get("answer")
    return (
        isinstance(query, dict)
        and isinstance(answer, dict)
        and query.get("op") in GRAPH_OPS
        and isinstance(record.get("id"), str)
        and record.get("status") in {"answered", "failed"}
    )


@dataclass
class GraphNode:
    """A typed, identified graph entity with its supporting evidence."""
    kind: str
    identity: str
    label: str
    evidence: set[str] = field(default_factory=set)
    properties: dict[str, Any] = field(default_factory=dict)

    def payload(self) -> dict[str, Any]:
        """Return the serializable node including its qualified identifier."""
        return {
            "id": f"{self.kind}:{self.identity}",
            "kind": self.kind,
            "identity": self.identity,
            "label": self.label,
            "evidence": sorted(self.evidence),
            "properties": self.properties,
        }


@dataclass
class GraphEdge:
    """A directed relationship with evidence and an assessment state."""
    source: str
    target: str
    relation: str
    state: str
    evidence: set[str] = field(default_factory=set)
    properties: dict[str, Any] = field(default_factory=dict)

    def payload(self) -> dict[str, Any]:
        """Return the relationship endpoints, state and provenance."""
        return {
            "source": self.source,
            "target": self.target,
            "relation": self.relation,
            "state": self.state,
            "evidence": sorted(self.evidence),
            "properties": self.properties,
        }


class RepairGraphBuilder:
    """Collect graph entities and deduplicate their evidence while processing a ledger."""
    def __init__(self, *, max_nodes: int = MAX_NODES,
                 max_edges: int = MAX_EDGES) -> None:
        self.max_nodes = max_nodes
        self.max_edges = max_edges
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[tuple[str, str, str], GraphEdge] = {}
        self.warnings: list[str] = []
        self.record_counts: dict[str, int] = defaultdict(int)

    def node(self, kind: str, identity: str, label: str | None = None,
             evidence: str | None = None, **properties: Any) -> str:
        """Add or update an entity and return its qualified identifier."""
        node_id = f"{kind}:{identity}"
        node = self.nodes.setdefault(
            node_id,
            GraphNode(kind=kind, identity=identity, label=label or node_id))
        if evidence:
            node.evidence.add(evidence)
        for key, value in properties.items():
            if value is None:
                continue
            if key == "evidence":
                continue
            node.properties[key] = value
        if len(self.nodes) > self.max_nodes:
            raise _fail(
                f"repair graph exceeds node bound {self.max_nodes}",
                nodes=len(self.nodes), bound=self.max_nodes)
        return node_id

    def edge(self, source: str, target: str, relation: str, state: str,
             evidence: str | None = None, **properties: Any) -> str | None:
        """Register a relationship when its endpoints are available and return its identifier."""
        if source not in self.nodes or target not in self.nodes:
            return None
        key = (source, target, relation)
        edge = self.edges.setdefault(
            key, GraphEdge(source=source, target=target, relation=relation,
                           state=state))
        if evidence:
            edge.evidence.add(evidence)
        for key_name, value in properties.items():
            if value is None:
                continue
            edge.properties[key_name] = value
        if len(self.edges) > self.max_edges:
            raise _fail(
                f"repair graph exceeds edge bound {self.max_edges}",
                edges=len(self.edges), bound=self.max_edges)
        return f"{source}->{target}:{relation}"


def _argument_has_source(argument: Any, source_field: str) -> bool:
    if not isinstance(argument, dict):
        return False
    if argument.get("ascii") == source_field:
        return True
    return any(
        _argument_has_source(item, source_field)
        for item in argument.get("arguments", [])
        if isinstance(item, (dict, list))
    ) or any(
        _argument_has_source(item, source_field)
        for item in argument.get("alternatives", [])
        if isinstance(item, (dict, list))
    )


def _function_name(function: Any) -> str | None:
    if not isinstance(function, dict):
        return None
    name = function.get("name")
    return name if isinstance(name, str) else None


def _add_request_source(builder: RepairGraphBuilder, record: dict[str, Any]) -> None:
    answer = record["answer"]
    evidence = record["id"]
    field_name = answer.get("field")
    if not isinstance(field_name, str):
        return
    source = builder.node(
        "source", field_name, label=field_name, evidence=evidence,
        origin="request-field")
    for lookup in answer.get("input_lookups", []):
        if not isinstance(lookup, dict):
            continue
        function = _function_name(lookup.get("function"))
        site = lookup.get("site")
        if function is None or site is None:
            continue
        site_id = builder.node(
            "copy", f"lookup:{site}", label=f"{function} lookup",
            evidence=evidence, site=site, site_hex=lookup.get("site_hex"),
            function=function, redirectable=lookup.get("redirectable"))
        builder.edge(source, site_id, "field-read", "confirmed", evidence)
    for origin_class, key in (
        ("direct", "direct_source_consumers"),
        ("derived", "derived_source_consumers"),
    ):
        for consumer in answer.get(key, []):
            if not isinstance(consumer, dict):
                continue
            callee = consumer.get("callee")
            site = consumer.get("site")
            function = _function_name(consumer.get("function"))
            if site is None or function is None:
                continue
            state = "confirmed" if origin_class == "direct" else "unconfirmed"
            kind = "sink" if callee in SINK_CALLEES else "copy"
            node = builder.node(
                kind, f"{site}:{callee or function}", label=callee or function,
                evidence=evidence, site=site, site_hex=consumer.get("site_hex"),
                function=function, origin_class=origin_class,
                redirectable=consumer.get("redirectable"))
            builder.edge(
                source, node, "taint", state, evidence,
                origin_class=origin_class)


def _add_function_calls(builder: RepairGraphBuilder, record: dict[str, Any]) -> None:
    answer = record["answer"]
    evidence = record["id"]
    if record.get("status") != "answered":
        return
    function = answer.get("function")
    function_name = _function_name(function)
    function_start = (function or {}).get("start")
    if function_name is None or function_start is None:
        return
    owner = builder.node(
        "buffer", f"function:{function_start}", label=function_name,
        evidence=evidence, function_start=function_start,
        function_end=(function or {}).get("end"))
    pagination = record.get("pagination") or {}
    complete = (
        answer.get("truncated") is False
        and pagination.get("truncated") is False
        and answer.get("returned") == answer.get("total")
    )
    for call in answer.get("calls", []):
        if not isinstance(call, dict):
            continue
        callee = call.get("callee")
        site = call.get("vaddr") or call.get("redirect_vaddr")
        if site is None:
            continue
        kind = "sink" if callee in SINK_CALLEES else "copy"
        node = builder.node(
            kind, f"{site}:{callee or 'direct'}", label=callee or "direct call",
            evidence=evidence, site=site, site_hex=call.get("vaddr_hex"),
            sequence=call.get("sequence"), redirectable=call.get("redirectable"),
            target=call.get("target"))
        builder.edge(
            owner, node, "contains-call",
            "confirmed" if complete else "unconfirmed", evidence,
            page_complete=complete)


def _add_inline_copy(builder: RepairGraphBuilder, record: dict[str, Any]) -> None:
    answer = record["answer"]
    evidence = record["id"]
    function = answer.get("function")
    function_name = _function_name(function)
    function_start = (function or {}).get("start")
    if function_name is None or function_start is None:
        return
    owner = builder.node(
        "copy", f"inline:{function_start}", label=f"inline sequence in {function_name}",
        evidence=evidence, function=function_name, function_start=function_start,
        store_count=answer.get("store_count"),
        loop_backedge_count=answer.get("loop_backedge_count"),
        truncated=answer.get("truncated"))
    window = answer.get("window") or {}
    if window.get("truncated") is True or answer.get("truncated") is True:
        state = "unconfirmed"
    else:
        state = "confirmed"
    # Inline copies are represented as evidence nodes. They cannot become
    # writable patches without the Phase 4 capacity oracle.
    inline_sink = builder.node(
        "sink", f"inline-window:{function_start}",
        label=f"inline stores in {function_name}", evidence=evidence,
        store_count=answer.get("store_count"))
    builder.edge(owner, inline_sink, "contains-copy", state, evidence)


def _add_argument_flow(builder: RepairGraphBuilder, record: dict[str, Any]) -> None:
    answer = record["answer"]
    evidence = record["id"]
    site = answer.get("address")
    if site is None:
        return
    node = builder.node(
        "copy", f"argument-flow:{site}", label=f"argument flow at {site:#x}",
        evidence=evidence, site=site, ownership=answer.get("ownership"),
        capacity_status=answer.get("capacity_status"),
        safe_to_write=answer.get("safe_to_write"))
    capacity = builder.node(
        "capacity", f"argument-capacity:{site}", label=f"capacity at {site:#x}",
        evidence=evidence, status=answer.get("capacity_status"),
        safe_to_write=answer.get("safe_to_write"))
    builder.edge(node, capacity, "capacity",
                 "confirmed" if answer.get("safe_to_write") else "unconfirmed",
                 evidence)


def _add_capacity(builder: RepairGraphBuilder, record: dict[str, Any]) -> None:
    if record.get("kind") != "runtime_capacity_observation":
        return
    evidence = record.get("id")
    site = record.get("site")
    if not isinstance(evidence, str) or site is None:
        return
    decision = record.get("decision") or {}
    safe = decision.get("safe_to_write") is True
    state = "confirmed" if safe else "contradicted"
    if decision.get("reason") in {"probe_failed", "controller_failure"}:
        state = "probe_failed"
    node_id = builder.node(
        "capacity", f"runtime:{site}", label=f"runtime capacity at {site:#x}",
        evidence=evidence, status=decision.get("status"),
        reason=decision.get("reason"), safe_to_write=safe,
        safe_max_offset=decision.get("safe_max_offset"))
    for existing in list(builder.nodes.values()):
        if (existing.kind in {"copy", "sink"}
                and existing.properties.get("site") == site):
            builder.edge(
                f"{existing.kind}:{existing.identity}",
                node_id, "capacity", state, evidence)


def build_repair_graph(
    ledger: Iterable[Any], *, source_field: str = "HTTP_SOAPACTION",
    crash_pc: int | None = None,
) -> dict[str, Any]:
    """Summarize ledger observations as a graph with counts and warnings."""
    records = [item for item in ledger if _valid_record(item)]
    if not records:
        raise _fail("No valid graph query records were supplied")
    builder = RepairGraphBuilder()
    for record in records:
        op = record["query"]["op"]
        builder.record_counts[op] += 1
        if record["query"].get("op") == "request_source_dataflow":
            _add_request_source(builder, record)
        elif op == "function_calls":
            _add_function_calls(builder, record)
        elif op == "inline_copy_sequence":
            _add_inline_copy(builder, record)
        elif op == "argument_flow":
            _add_argument_flow(builder, record)
    capacity_records = [item for item in ledger if isinstance(item, dict)
                        and item.get("kind") == "runtime_capacity_observation"]
    for record in capacity_records:
        _add_capacity(builder, record)

    if crash_pc is not None:
        crash_node = builder.node(
            "sink", f"crash:{crash_pc}", label=f"crash PC {crash_pc:#x}",
            evidence="crash-context", pc=crash_pc)
        for node in builder.nodes.values():
            if node.kind in {"copy", "sink"} and node.properties.get("site") == crash_pc:
                builder.edge(
                    f"{node.kind}:{node.identity}", crash_node,
                    "crash-context", "confirmed")

    nodes = [node.payload() for node in builder.nodes.values()]
    edges = [edge.payload() for edge in builder.edges.values()]
    source_nodes = [
        node for node in nodes
        if node["kind"] == "source" and node["identity"] == source_field
    ]
    if not source_nodes:
        raise _fail(
            f"Requested source {source_field!r} is not confirmed by records")
    source_id = source_nodes[0]["id"]
    reachable = _reachable_from(edges, source_id)
    candidate_index = _candidate_index(nodes, edges, reachable)
    canonical = json_canonical({
        "schema": GRAPH_SCHEMA,
        "source": source_id,
        "nodes": sorted(nodes, key=lambda item: item["id"]),
        "edges": sorted(edges, key=lambda item: (
            item["source"], item["target"], item["relation"])),
    })
    return {
        "schema": GRAPH_SCHEMA,
        "source": source_id,
        "record_counts": dict(builder.record_counts),
        "warnings": builder.warnings,
        "nodes": sorted(nodes, key=lambda item: item["id"]),
        "edges": sorted(edges, key=lambda item: (
            item["source"], item["target"], item["relation"])),
        "candidate_index": candidate_index,
        "graph_id": hashlib.sha256(canonical).hexdigest(),
    }


def json_canonical(value: Any) -> bytes:
    """Encode JSON with sorted keys and compact separators for stable hashing."""
    import json
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _reachable_from(edges: list[dict[str, Any]], source_id: str) -> set[str]:
    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        adjacency[edge["source"]].add(edge["target"])
    seen: set[str] = set()
    pending = [source_id]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(adjacency[current] - seen)
        if len(seen) > MAX_NODES:
            raise _fail("Reachability traversal exceeded graph node bound")
    return seen


def _candidate_index(
    nodes: list[dict[str, Any]], edges: list[dict[str, Any]],
    reachable: set[str],
) -> list[dict[str, Any]]:
    incoming: dict[str, list[dict[str, Any]]] = defaultdict(list)
    outgoing: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        incoming[edge["target"]].append(edge)
        outgoing[edge["source"]].append(edge)
    candidates: list[dict[str, Any]] = []
    for node in nodes:
        if node["id"] not in reachable or node["kind"] not in {"copy", "sink"}:
            continue
        site = node["properties"].get("site")
        if site is None:
            continue
        taint_edges = [edge for edge in incoming[node["id"]]
                       if edge["relation"] == "taint"]
        if not taint_edges:
            continue
        capacity_edges = [edge for edge in outgoing[node["id"]]
                          if edge["relation"] == "capacity"]
        if any(edge["state"] == "probe_failed" for edge in capacity_edges):
            capacity_state = "probe_failed"
        elif any(edge["state"] == "contradicted" for edge in capacity_edges):
            capacity_state = "contradicted"
        elif any(edge["state"] == "confirmed" for edge in capacity_edges):
            capacity_state = "confirmed"
        else:
            capacity_state = "unknown"
        candidates.append({
            "site": site,
            "node": node["id"],
            "kind": node["kind"],
            "function": node["properties"].get("function"),
            "origin_class": node["properties"].get("origin_class"),
            "redirectable": node["properties"].get("redirectable"),
            "taint_states": sorted({edge["state"] for edge in taint_edges}),
            "capacity_state": capacity_state,
            "blast_radius": "unknown",
            "layer": _layer(node),
        })
    priority = {
        "confirmed": 0,
        "probe_failed": 1,
        "unknown": 2,
        "contradicted": 3,
    }
    candidates.sort(key=lambda item: (
        0 if item["kind"] == "sink" else 1,
        priority.get(item["capacity_state"], 9),
        item["site"], item["node"]))
    return candidates[:128]


def _layer(node: dict[str, Any]) -> str:
    function = str(node["properties"].get("function") or "").lower()
    kind = node["properties"].get("origin_class")
    if "hnap_main" in function or "cgi" in function:
        return "L1_protocol_driver"
    if kind == "direct":
        return "L3_string_copy"
    if kind == "derived":
        return "L2_handler_entry"
    if node["kind"] == "sink":
        return "L4_shared_sink"
    return "L5_crash_neighborhood"
