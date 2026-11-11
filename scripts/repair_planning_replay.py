#!/usr/bin/env python3
"""Build a read-only repair-planning diagnosis from firmware run reports."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from repair_tool.firmware.repair_graph import build_repair_graph
from repair_tool.firmware.property_probe import classify_graph_property_probes
from repair_tool.firmware.repair_plan import property_gate
from repair_tool.firmware.repair_strategies import build_repair_strategy_ledger


def read_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def site_value(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def crash_context(report: dict[str, Any]) -> dict[str, Any]:
    for round_data in report.get("rounds", []):
        signature = (round_data.get("failure_triage") or {}).get("baseline_signature") or {}
        context = signature.get("debug_context") or {}
        if context:
            return {
                "pc": context.get("pc"),
                "ra": context.get("ra"),
                "signal": signature.get("signal"),
            }
    return {}


def infer_strategy(text: str) -> str:
    lowered = text.lower()
    if "normalization" in lowered and ("safe_to_write=false" in lowered or "capacity" in lowered):
        return "in_place_normalization_denied"
    if "block-only" in lowered or "blocking" in lowered:
        return "block_only_wrapper"
    if "leaf replacement" in lowered or "leaf cannot" in lowered:
        return "leaf_replacement"
    if "shared" in lowered and ("sink" in lowered or "append" in lowered):
        return "shared_sink"
    if "no confirmed runtime hit" in lowered or "unproven" in lowered:
        return "unproven_site"
    if "localization_failed" in lowered:
        return "localization_failure"
    return "unknown"


def rejection_events(run: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for path in sorted((run / "rounds").glob("*/proposal.json")):
        try:
            data = read_json(path)
        except (OSError, ValueError):
            continue
        rejection = data.get("rejection_reason")
        if not isinstance(rejection, str):
            continue
        events.append({
            "round": path.parent.name,
            "kind": "semantic_rejection",
            "strategy": infer_strategy(rejection),
            "reason_excerpt": rejection[:240],
        })
    return events


def probe_events(report: dict[str, Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for round_data in report.get("rounds", []):
        probe = round_data.get("patch_site_hit_probe") or {}
        site = site_value(probe.get("site"))
        if site is None:
            continue
        runtime_failure = round_data.get("runtime_site_failure") or {}
        events.append({
            "site": site,
            "site_hex": probe.get("site_hex"),
            "outcome": probe.get("outcome"),
            "failure_kind": probe.get("failure_kind"),
            "marker_found": probe.get("marker_found", probe.get("found")),
            "runtime_status": runtime_failure.get("status"),
        })
    return events


def ledger_probe_events(run: Path) -> list[dict[str, Any]]:
    ledger_path = run / "evidence" / "evidence-ledger.json"
    if not ledger_path.exists():
        return []
    try:
        ledger = read_json(ledger_path)
    except (OSError, ValueError):
        return []
    events: list[dict[str, Any]] = []
    for record in ledger if isinstance(ledger, list) else []:
        if not isinstance(record, dict) or record.get("kind") != "patch_site_probe":
            continue
        events.append({
            "site": site_value(record.get("site")),
            "site_hex": record.get("site_hex"),
            "outcome": record.get("outcome"),
            "failure_kind": record.get("failure_kind"),
            "marker_found": None,
            "runtime_status": None,
            "source": "evidence-ledger",
        })
    return events


def recommend_layers(diagnosis: dict[str, Any]) -> list[str]:
    findings = {item["kind"] for item in diagnosis.get("findings", [])}
    if "accepted_run" in findings:
        return ["compatibility"]
    layers = ["L0_source_boundary", "L1_protocol_driver"]
    if "strategy_contradicted" in findings:
        layers.extend(["L4_shared_sink", "L6_capacity_lifecycle"])
    if "observation_gap" in findings:
        layers.append("property_probe")
    return layers


def strategy_events(
    probes: list[dict[str, Any]], rejections: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Convert existing run facts into conservative strategy-lifecycle events."""
    probe_events_out: list[dict[str, Any]] = []
    rejection_events_out: list[dict[str, Any]] = []
    seen_probes: set[tuple[Any, ...]] = set()
    for item in probes:
        site = item.get("site")
        outcome = item.get("outcome")
        failure_kind = item.get("failure_kind")
        key = (site, outcome, failure_kind, item.get("runtime_status"))
        if key in seen_probes:
            continue
        seen_probes.add(key)
        if failure_kind in {
            "probe_infrastructure_failed", "probe_control_incomplete",
            "probe_redirect_contract_failed", "probe_wrapper_contract_failed",
        }:
            probe_events_out.append({
                "event_id": f"probe-{len(probe_events_out)}",
                "strategy": "patch-site-observation",
                "outcome": "controller_probe_failed",
                "site": site,
                "reason": failure_kind,
            })
        elif item.get("runtime_status") == "hit_but_unfixed":
            probe_events_out.append({
                "event_id": f"runtime-{len(probe_events_out)}",
                "strategy": "patch-site-capability",
                "outcome": "runtime_contradicted",
                "site": site,
                "reason": "hit_but_unfixed",
                "missing_evidence": ["cut dominance coverage"],
                "missing_primitives": ["source boundary or multi-site template"],
            })
        elif outcome == "not_observed":
            probe_events_out.append({
                "event_id": f"runtime-{len(probe_events_out)}",
                "strategy": "patch-site-capability",
                "outcome": "runtime_miss",
                "site": site,
            })

    for index, item in enumerate(rejections):
        rejection_events_out.append({
            "event_id": f"rejection-{index}",
            "strategy": item["strategy"],
            "outcome": "candidate_rejected",
            "reason": item.get("reason_excerpt"),
            "missing_evidence": ["strategy-specific property evidence"],
        })
    return probe_events_out + rejection_events_out


def diagnose_run(run: Path) -> dict[str, Any]:
    report = read_json(run / "final" / "report.json")
    probes = probe_events(report) + ledger_probe_events(run)
    rejections = rejection_events(run)
    site_counts = Counter(item["site"] for item in probes if item["site"] is not None)
    strategy_counts = Counter(item["strategy"] for item in rejections)
    infrastructure_failures = sum(
        item.get("failure_kind") == "probe_infrastructure_failed" for item in probes
    )
    hit_but_unfixed = sum(
        item.get("runtime_status") == "hit_but_unfixed" for item in probes
    )
    repeated_sites = [
        {"site": site, "count": count}
        for site, count in sorted(site_counts.items()) if count > 1
    ]
    findings: list[dict[str, str]] = []
    if report.get("status") == "validated_candidate":
        findings.append({
            "kind": "accepted_run",
            "message": "Run already reached validated_candidate; replay preserves compatibility.",
        })
    if hit_but_unfixed:
        findings.append({
            "kind": "non_dominating_patch",
            "message": "A runtime-hit site did not remove the original trigger signature.",
        })
    if infrastructure_failures:
        findings.append({
            "kind": "observation_gap",
            "message": "Controller probe failures must remain observation failures, not runtime misses.",
        })
    if repeated_sites:
        findings.append({
            "kind": "address_loop",
            "message": "A site was observed repeatedly; strategy state should be considered instead.",
        })
    if strategy_counts.get("block_only_wrapper") and hit_but_unfixed:
        findings.append({
            "kind": "strategy_contradicted",
            "message": "Block-only wrapper is path-relevant but non-dominating for this fault.",
        })
    diagnosis = {
        "schema": "repair-planning-diagnosis-v1",
        "run_id": run.name,
        "status": report.get("status"),
        "stage": report.get("stage"),
        "seconds": report.get("seconds"),
        "model_calls": len(report.get("model_calls", [])),
        "rounds": len(report.get("rounds", [])),
        "crash": crash_context(report),
        "probe_summary": {
            "events": len(probes),
            "infrastructure_failures": infrastructure_failures,
            "hit_but_unfixed": hit_but_unfixed,
        },
        "rejection_summary": {
            "events": len(rejections),
            "strategies": dict(strategy_counts),
        },
        "repeated_sites": repeated_sites,
        "strategy_timeline": [
            {"round": item["round"], "strategy": item["strategy"]}
            for item in rejections
        ],
        "events": {"probes": probes, "rejections": rejections},
        "findings": findings,
    }
    diagnosis["recommended_layers"] = recommend_layers(diagnosis)
    diagnosis["strategy_ledger"] = build_repair_strategy_ledger(
        strategy_events(probes, rejections)
    )
    try:
        ledger = read_json(run / "evidence" / "evidence-ledger.json")
        diagnosis["repair_graph"] = build_repair_graph(
            ledger,
            source_field=_source_field(ledger),
            crash_pc=diagnosis["crash"].get("pc"),
        )
        diagnosis["property_probe_reports"] = classify_graph_property_probes(
            diagnosis["repair_graph"],
            ledger,
            runtime_failures=_runtime_site_failures(diagnosis),
            limit=64,
        )
        diagnosis["property_gate"] = property_gate(
            {
                "schema": "repair-plan-v1",
                "target_sha256": _target_sha256(ledger),
                "fault_signature": _fault_signature(diagnosis),
                "strategy": "guard-insertion",
                "status": "proposed",
                "actions": [{
                    "id": "graph-candidate",
                    "strategy": "guard-insertion",
                    "site": _priority_site(diagnosis),
                    "evidence": [{
                        "id": _priority_evidence(diagnosis), "role": "action-site"
                    }],
                    "parameters": {"candidate": _priority_node(diagnosis)},
                }],
                "coverage_claim": {
                    "scope": "trigger-path",
                    "status": "unknown",
                    "covered_paths": [],
                    "uncovered_paths": [],
                    "evidence": [{
                        "id": _priority_evidence(diagnosis), "role": "coverage"
                    }],
                },
                "rationale": "Offline graph candidate used only to expose evidence gaps.",
            },
            diagnosis["property_probe_reports"],
        )
    except Exception as exc:
        # A graph is analytical context, never a replacement for the run facts.
        if getattr(exc, "status", None) != "repair_graph_invalid":
            raise
        diagnosis["repair_graph_error"] = {
            "status": getattr(exc, "status", "repair_graph_invalid"),
            "message": str(exc),
        }
    return diagnosis


def _source_field(ledger: Any) -> str:
    for record in ledger if isinstance(ledger, list) else []:
        if not isinstance(record, dict):
            continue
        answer = record.get("answer")
        query = record.get("query", {})
        if (query.get("op") == "request_source_dataflow"
                and isinstance(answer, dict)
                and isinstance(answer.get("field"), str)):
            return answer["field"]
    return "HTTP_SOAPACTION"


def _runtime_site_failures(diagnosis: dict[str, Any]) -> list[dict[str, Any]]:
    probes = diagnosis.get("events", {}).get("probes", [])
    runtime_statuses: dict[int, dict[str, Any]] = {}
    for probe in probes:
        site = probe.get("site")
        status = probe.get("runtime_status")
        if isinstance(site, int) and status == "hit_but_unfixed":
            runtime_statuses[site] = probe
    return [
        {"site": site, "status": "hit_but_unfixed", "evidence": None}
        for site in runtime_statuses
    ]


def _target_sha256(ledger: list[dict[str, Any]]) -> str:
    for record in ledger:
        if isinstance(record, dict) and isinstance(
                record.get("target_sha256"), str):
            return record["target_sha256"]
    return "0" * 64


def _fault_signature(diagnosis: dict[str, Any]) -> str:
    crash = diagnosis.get("crash") or {}
    if not crash:
        return "confirmed fault"
    return (
        f"{crash.get('signal', 'fault')} "
        f"pc={crash.get('pc')} ra={crash.get('ra')}"
    )


def _property_reports_by_site(diagnosis: dict[str, Any]) -> dict[int, dict]:
    return {
        item.get("site"): item
        for item in diagnosis.get("property_probe_reports", [])
        if isinstance(item, dict) and isinstance(item.get("site"), int)
    }


def _priority_site(diagnosis: dict[str, Any]) -> int:
    graph = diagnosis.get("repair_graph") or {}
    for candidate in graph.get("candidate_index", []):
        if isinstance(candidate, dict) and isinstance(candidate.get("site"), int):
            return candidate["site"]
    raise ValueError("No graph candidate available")


def _priority_node(diagnosis: dict[str, Any]) -> str | None:
    graph = diagnosis.get("repair_graph") or {}
    for candidate in graph.get("candidate_index", []):
        if isinstance(candidate, dict) and isinstance(candidate.get("node"), str):
            return candidate["node"]
    return None


def _priority_evidence(diagnosis: dict[str, Any]) -> str:
    reports = _property_reports_by_site(diagnosis)
    site = _priority_site(diagnosis)
    report = reports.get(site)
    if report is not None:
        evidence = ((report.get("details") or {}).get("dominance") or {}).get("evidence")
        if isinstance(evidence, str):
            return evidence
    graph = diagnosis.get("repair_graph") or {}
    for node in graph.get("nodes", []):
        if isinstance(node, dict) and node.get("id") == _priority_node(diagnosis):
            evidence = node.get("evidence", [])
            if evidence:
                return str(evidence[0])
    return "offline-replay"


def aggregate(runs: list[dict[str, Any]], source: str) -> dict[str, Any]:
    status_counts = Counter(item["status"] or "unknown" for item in runs)
    finding_counts = Counter(
        finding["kind"] for item in runs for finding in item.get("findings", [])
    )
    strategy_counts = Counter(
        strategy
        for item in runs
        for strategy in item.get("rejection_summary", {}).get("strategies", {})
    )
    return {
        "schema": "repair-planning-diagnosis-aggregate-v1",
        "source": source,
        "run_count": len(runs),
        "status_counts": dict(status_counts),
        "finding_counts": dict(finding_counts),
        "strategy_counts": dict(strategy_counts),
        "runs": runs,
    }


def write_output(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path, help="Firmware run directories")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    diagnoses = [diagnose_run(run.resolve()) for run in args.runs]
    result = aggregate(diagnoses, str(args.runs[0].parent))
    write_output(args.output, result)
    digest = hashlib.sha256(args.output.read_bytes()).hexdigest()
    print(json.dumps({
        "output": str(args.output),
        "run_count": result["run_count"],
        "status_counts": result["status_counts"],
        "finding_counts": result["finding_counts"],
        "sha256": digest,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
