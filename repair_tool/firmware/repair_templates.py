"""Controller-owned template compilation for Repair IR v2 plans.

Phase 5 starts deliberately with the existing, already-proven structured
``bounded_normalization`` Patch IR.  The planner cannot emit arbitrary C or
assembly; it may only compile a narrow input-boundary strategy into a legacy
edit when the plan and property reports prove the write and semantic boundary.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

from ..config import RepairError
from .repair_plan import (
    validate_plan_property_gate,
    validate_repair_plan,
)


TEMPLATE_SCHEMA = "repair-template-intent-v1"
PLAN_STRATEGY_TEMPLATES: dict[str, Any] = {}
MAX_NORMALIZATION_OFFSET = 64
MAX_CAPACITY_GUARD_OFFSET = 64
MAX_BOUNDED_COPY_BYTES = 64
MAX_VERIFIED_BOUND = 65536
MAX_ALLOCATION_EXPAND_BYTES = 4096


def _fail(message: str, **details: Any) -> RepairError:
    error = RepairError("repair_template_invalid", message)
    error.details = details or None
    return error


def _check_bound(name: str, value: int, legacy_limit: int,
                 max_verified_bound: int | None, claim: dict | None) -> None:
    limit = legacy_limit
    if max_verified_bound is not None:
        if type(max_verified_bound) is not int or not 1 <= max_verified_bound <= MAX_VERIFIED_BOUND:
            raise _fail(f"max_verified_bound must be 1..{MAX_VERIFIED_BOUND}")
        safe_limit = claim.get("safe_write_limit") if claim else None
        if type(safe_limit) is not int or max_verified_bound > safe_limit:
            raise _fail("plan capacity claim does not authorize max_verified_bound",
                        max_verified_bound=max_verified_bound, safe_write_limit=safe_limit)
        limit = max_verified_bound
    if type(value) is not int or not 1 <= value <= limit:
        raise _fail(f"{name} must be 1..{limit}")


def _report_by_site(reports: Iterable[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    for report in reports:
        if not isinstance(report, dict):
            raise _fail("property report must be an object")
        if report.get("schema") != "property-probe-report-v1":
            raise _fail("property report schema must be property-probe-report-v1")
        site = report.get("site")
        if type(site) is not int:
            raise _fail("property report site must be an integer")
        if site in result:
            raise _fail("property report site repeated", site=site)
        result[site] = report
    return result


def _transaction_report(
    reports: Iterable[dict[str, Any]],
) -> dict[str, Any] | None:
    for report in reports:
        if not isinstance(report, dict):
            raise _fail("property report must be an object")
        if report.get("schema") == "transaction-property-report-v1":
            return _validate_transaction_report(report)
    return None


def _validate_transaction_report(report: dict[str, Any]) -> dict[str, Any]:
    required = {
        "schema", "normal_behavior", "union_coverage", "minimal_cover",
        "atomic_rollback", "action_sites", "action_effects", "evidence",
    }
    if set(report) != required:
        raise _fail(
            "transaction property report requires exactly "
            f"{sorted(required)}", actual=sorted(report))
    if report["normal_behavior"] != "preserved":
        raise _fail("transaction normal behavior is not preserved")
    if report["union_coverage"] != "full_observed_trigger_path":
        raise _fail(
            "transaction union coverage is incomplete",
            union_coverage=report.get("union_coverage"))
    if report["minimal_cover"] is not True:
        raise _fail("transaction is not a minimal cover")
    if report["atomic_rollback"] is not True:
        raise _fail("transaction must guarantee atomic rollback")
    sites = report["action_sites"]
    if (not isinstance(sites, list) or len(sites) < 2
            or len(sites) != len(set(sites))
            or any(type(site) is not int for site in sites)):
        raise _fail("transaction action_sites must be at least two unique ints")
    effects = report["action_effects"]
    if not isinstance(effects, dict):
        raise _fail("transaction action_effects must be an object")
    if set(effects) != {f"0x{site:08x}" for site in sites}:
        raise _fail("transaction action_effects do not match action_sites")
    if any(not isinstance(value, dict)
           or value.get("standalone_dominance") not in {
               "dominating", "transaction_component"}
           for value in effects.values()):
        raise _fail("transaction action effect is invalid")
    evidence = report["evidence"]
    if (not isinstance(evidence, list) or not evidence
            or not all(isinstance(item, str) and item for item in evidence)):
        raise _fail("transaction evidence must be a non-empty id list")
    return dict(report)


def compile_input_boundary_normalizer(
    plan: dict[str, Any], property_reports: Iterable[dict[str, Any]], *,
    expected_hex: str, evidence: list[str], argument_index: int,
    max_offset: int, capacity_evidence: str, mode: str = "argument",
    max_verified_bound: int | None = None,
) -> dict[str, Any]:
    """Compile one proven input-boundary plan to a legacy structured edit."""
    clean_plan = validate_repair_plan(plan)
    if clean_plan["strategy"] not in PLAN_STRATEGY_TEMPLATES:
        raise _fail(
            "template only supports input-boundary-normalizer plans",
            strategy=clean_plan["strategy"])
    if len(clean_plan["actions"]) != 1:
        raise _fail("input-boundary template requires exactly one action")
    action = clean_plan["actions"][0]
    if action["strategy"] not in PLAN_STRATEGY_TEMPLATES:
        raise _fail(
            "action strategy does not match the template",
            strategy=action["strategy"])
    if action["strategy"] != "input-boundary-normalizer":
        raise _fail(
            "this entrypoint only accepts input-boundary-normalizer actions",
            strategy=action["strategy"])
        raise _fail(
            "action strategy does not match the template",
            strategy=action["strategy"])
    validate_plan_property_gate(clean_plan, property_reports)

    reports = _report_by_site(property_reports)
    report = reports.get(action["site"])
    if report is None:
        raise _fail("action has no property report", site=action["site"])
    if report.get("capacity") != "known_safe":
        raise _fail(
            "input-boundary normalization requires known-safe capacity",
            capacity=report.get("capacity"))
    if report.get("dominance") != "dominating":
        raise _fail(
            "input-boundary normalization requires dominating cut",
            dominance=report.get("dominance"))
    if report.get("semantic_blast_radius") != "single_caller":
        raise _fail(
            "input-boundary normalization requires single-caller blast radius",
            blast_radius=report.get("semantic_blast_radius"))
    if report.get("taint") != "request_owned":
        raise _fail(
            "normalization target must be request-owned",
            taint=report.get("taint"))

    if not isinstance(evidence, list) or not evidence \
            or not all(isinstance(item, str) and item for item in evidence):
        raise _fail("evidence must be a non-empty string list")
    action_evidence = {item["id"] for item in action["evidence"]}
    missing = sorted(action_evidence - set(evidence))
    if missing:
        raise _fail(
            "template evidence drops plan evidence", missing_evidence=missing)
    if not isinstance(capacity_evidence, str) or not capacity_evidence:
        raise _fail("capacity_evidence must be a non-empty id")
    if capacity_evidence not in evidence:
        raise _fail("capacity_evidence is not cited by the template")
    if mode not in {"argument", "return_value"}:
        _fail("input-boundary normalization mode is unsupported", mode=mode)
    if mode == "argument":
        if type(argument_index) is not int or not 0 <= argument_index <= 3:
            raise _fail("argument_index must be one of $a0-$a3")
    elif argument_index is not None:
        raise _fail("return-value normalization must not bind an argument index")
    capacity_claim = action.get("capacity_claim")
    _check_bound("max_offset", max_offset, MAX_NORMALIZATION_OFFSET,
                 max_verified_bound, capacity_claim)
    if capacity_claim is None or capacity_claim.get("safe_write_limit", 0) < max_offset:
        raise _fail(
            "plan capacity claim does not authorize max_offset",
            max_offset=max_offset,
            safe_write_limit=None if capacity_claim is None
            else capacity_claim.get("safe_write_limit"))
    if not isinstance(expected_hex, str) or len(expected_hex) % 8 != 0:
        raise _fail("expected_hex must be complete word-aligned site bytes")
    expected_hex = expected_hex.lower()
    if any(char not in "0123456789abcdef" for char in expected_hex):
        raise _fail("expected_hex must use lowercase hexadecimal")

    effect_evidence = [
        item for item in evidence
        if item not in action_evidence or item == capacity_evidence
    ]
    if mode == "return_value":
        effect = {
            "kind": "return_normalization",
            "max_offset": max_offset,
            "termination": 0,
            "fallback": "return_original",
            "evidence": effect_evidence or [capacity_evidence],
        }
        contract = {
            "abi": "MIPS o32 input-lookup return value; controller gate",
            "bounds": (
                "write one NUL to the returned request-owned pointer at "
                f"offset < {max_offset}; capacity evidence {capacity_evidence}"
            ),
            "preserve": (
                "bounded values call the original lookup and return its result"
            ),
            "invalid": (
                "an overlong lookup result is truncated before it is returned"
            ),
        }
    else:
        effect = {
            "kind": "bounded_normalization",
            "argument": argument_index,
            "max_offset": max_offset,
            "termination": 0,
            "fallback": "call_original",
            "evidence": effect_evidence or [capacity_evidence],
        }
        contract = {
            "abi": "MIPS o32 call-site arguments; controller-generated gate",
            "bounds": (
                "write one NUL to request-owned $a"
                f"{argument_index} at offset < {max_offset}; capacity "
                f"evidence {capacity_evidence}"
            ),
            "preserve": "bounded values call the original target unchanged",
            "invalid": (
                "overlong request-owned value receives one NUL before original call"
            ),
        }
    edit = {
        "site": action["site"],
        "expected_hex": expected_hex,
        "evidence": sorted(action_evidence | {capacity_evidence}),
        "mode": "wrapper",
        "contract": contract,
        "effect": effect,
    }
    if "source" in edit:
        raise _fail("internal error: generated edit must not contain model C source")
    proof = {
        "schema": TEMPLATE_SCHEMA,
        "plan_id": clean_plan["plan_id"],
        "site": action["site"],
        "strategy": action["strategy"],
        "property_report": {
            key: report.get(key)
            for key in ("taint", "capacity", "dominance",
                        "semantic_blast_radius")
        },
        "transaction_component": report.get("transaction_component", False),
        "transaction_evidence": report.get("transaction_evidence"),
        "capacity_claim": capacity_claim,
        "operation": (
            "return_normalization_gate"
            if mode == "return_value" else "bounded_normalization_gate"),
        "argument_index": argument_index,
        "max_offset": max_offset,
        "termination": 0,
        "fallback": "call_original",
        "writes": [
            {
                "register": (
                    "$v0"
                    if mode == "return_value" else f"$a{argument_index}"),
                "offset": max_offset - 1,
                "value": 0,
                "bytes": 1,
            }
        ],
        "preserves_original_call": True,
        "preserves_original_return": mode == "return_value",
        "controller_generated": True,
        "model_source": False,
    }
    proof_id = hashlib.sha256(json.dumps(
        proof, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    proof["template_id"] = proof_id
    return {"schema": TEMPLATE_SCHEMA, "edit": edit, "proof": proof}


def compile_capacity_aware_sink(
    plan: dict[str, Any], property_reports: Iterable[dict[str, Any]], *,
    expected_hex: str, evidence: list[str], argument_index: int,
    max_offset: int, capacity_evidence: str,
    max_verified_bound: int | None = None,
) -> dict[str, Any]:
    """Compile a read-only call-site guard for a proven capacity bound."""
    clean_plan = validate_repair_plan(plan)
    if clean_plan["strategy"] != "capacity-aware-sink":
        raise _fail(
            "template only supports capacity-aware-sink plans",
            strategy=clean_plan["strategy"])
    if len(clean_plan["actions"]) != 1:
        raise _fail("capacity-aware-sink template requires exactly one action")
    action = clean_plan["actions"][0]
    if action["strategy"] != "capacity-aware-sink":
        raise _fail("action strategy does not match the template")
    validate_plan_property_gate(clean_plan, property_reports)

    reports = _report_by_site(property_reports)
    report = reports.get(action["site"])
    if report is None:
        raise _fail("action has no property report", site=action["site"])
    if report.get("taint") != "request_owned":
        raise _fail("capacity guard target must be request-owned")
    if report.get("capacity") != "known_safe":
        raise _fail("capacity guard requires known-safe capacity")
    if report.get("dominance") != "dominating":
        raise _fail("capacity guard requires a dominating cut")
    if report.get("semantic_blast_radius") != "single_caller":
        raise _fail("capacity guard requires single-caller blast radius")

    if not isinstance(evidence, list) or not evidence \
            or not all(isinstance(item, str) and item for item in evidence):
        raise _fail("evidence must be a non-empty string list")
    action_evidence = {item["id"] for item in action["evidence"]}
    missing = sorted(action_evidence - set(evidence))
    if missing:
        raise _fail(
            "template evidence drops plan evidence", missing_evidence=missing)
    if not isinstance(capacity_evidence, str) or not capacity_evidence:
        raise _fail("capacity_evidence must be a non-empty id")
    if capacity_evidence not in evidence:
        raise _fail("capacity_evidence is not cited by the template")
    if type(argument_index) is not int or not 0 <= argument_index <= 3:
        raise _fail("argument_index must be one of $a0-$a3")
    capacity_claim = action.get("capacity_claim")
    _check_bound("max_offset", max_offset, MAX_CAPACITY_GUARD_OFFSET,
                 max_verified_bound, capacity_claim)
    if (capacity_claim is None
            or capacity_claim.get("safe_write_limit", 0) < max_offset):
        raise _fail(
            "plan capacity claim does not authorize max_offset",
            max_offset=max_offset,
            safe_write_limit=None if capacity_claim is None
            else capacity_claim.get("safe_write_limit"))
    if not isinstance(expected_hex, str) or len(expected_hex) % 8 != 0:
        raise _fail("expected_hex must be complete word-aligned site bytes")
    expected_hex = expected_hex.lower()
    if any(char not in "0123456789abcdef" for char in expected_hex):
        raise _fail("expected_hex must use lowercase hexadecimal")

    effect_evidence = [
        item for item in evidence
        if item not in action_evidence or item == capacity_evidence
    ]
    effect = {
        "kind": "capacity_guard",
        "argument": argument_index,
        "max_offset": max_offset,
        "fallback": "skip_original",
        "evidence": effect_evidence or [capacity_evidence],
    }
    edit = {
        "site": action["site"],
        "expected_hex": expected_hex,
        "evidence": sorted(action_evidence | {capacity_evidence}),
        "mode": "wrapper",
        "contract": {
            "abi": "MIPS o32 call-site arguments; controller-generated gate",
            "bounds": (
                f"read request-owned $a{argument_index} through offset "
                f"< {max_offset}; no writes; capacity evidence "
                f"{capacity_evidence}"
            ),
            "preserve": "bounded values call the original target unchanged",
            "invalid": "overlong request-owned value skips the original call",
        },
        "effect": effect,
    }
    proof = {
        "schema": TEMPLATE_SCHEMA,
        "plan_id": clean_plan["plan_id"],
        "site": action["site"],
        "strategy": action["strategy"],
        "property_report": {
            key: report.get(key)
            for key in ("taint", "capacity", "dominance",
                        "semantic_blast_radius")
        },
        "capacity_claim": capacity_claim,
        "operation": "capacity_guard_gate",
        "argument_index": argument_index,
        "max_offset": max_offset,
        "fallback": "skip_original",
        "writes": [],
        "reads": {
            "register": f"$a{argument_index}",
            "maximum_offset_exclusive": max_offset,
        },
        "preserves_original_call_for_bounded_values": True,
        "controller_generated": True,
        "model_source": False,
    }
    template_id = hashlib.sha256(json.dumps(
        proof, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    proof["template_id"] = template_id
    return {"schema": TEMPLATE_SCHEMA, "edit": edit, "proof": proof}



def compile_bounded_copy_transform(
    plan: dict[str, Any], property_reports: Iterable[dict[str, Any]], *,
    expected_hex: str, evidence: list[str], source_index: int,
    destination_index: int, max_bytes: int, capacity_evidence: str,
    max_verified_bound: int | None = None,
) -> dict[str, Any]:
    """Compile a fixed-capacity source-to-destination byte copy."""
    clean_plan = validate_repair_plan(plan)
    if clean_plan["strategy"] != "bounded-copy-transform":
        raise _fail(
            "template only supports bounded-copy-transform plans",
            strategy=clean_plan["strategy"])
    if len(clean_plan["actions"]) != 1:
        raise _fail("bounded-copy template requires exactly one action")
    action = clean_plan["actions"][0]
    if action["strategy"] != "bounded-copy-transform":
        raise _fail("action strategy does not match bounded-copy template")
    validate_plan_property_gate(clean_plan, property_reports)

    reports = _report_by_site(property_reports)
    report = reports.get(action["site"])
    if report is None:
        raise _fail("action has no property report", site=action["site"])
    if report.get("taint") != "request_owned":
        raise _fail("bounded-copy source must be request-owned")
    if report.get("capacity") != "known_safe":
        raise _fail("bounded-copy destination capacity must be known-safe")
    if report.get("dominance") != "dominating":
        raise _fail("bounded-copy transform requires a dominating cut")
    if report.get("semantic_blast_radius") != "single_caller":
        raise _fail("bounded-copy transform requires single-caller blast radius")

    if not isinstance(evidence, list) or not evidence \
            or not all(isinstance(item, str) and item for item in evidence):
        raise _fail("evidence must be a non-empty string list")
    action_evidence = {item["id"] for item in action["evidence"]}
    missing = sorted(action_evidence - set(evidence))
    if missing:
        raise _fail(
            "bounded-copy evidence drops plan evidence", missing_evidence=missing)
    if not isinstance(capacity_evidence, str) or not capacity_evidence:
        raise _fail("capacity_evidence must be a non-empty id")
    if capacity_evidence not in evidence:
        raise _fail("capacity_evidence is not cited by bounded-copy template")
    for name, index in (("source_index", source_index),
                        ("destination_index", destination_index)):
        if type(index) is not int or not 0 <= index <= 3:
            raise _fail(f"{name} must be one of $a0-$a3")
    if source_index == destination_index:
        raise _fail("source and destination arguments must differ")
    capacity_claim = action.get("capacity_claim")
    _check_bound("max_bytes", max_bytes, MAX_BOUNDED_COPY_BYTES,
                 max_verified_bound, capacity_claim)
    if capacity_claim is None:
        raise _fail("bounded-copy action has no capacity claim")
    if capacity_claim.get("safe_write_limit", 0) != max_bytes:
        raise _fail(
            "bounded copy writes exactly safe_write_limit bytes",
            max_bytes=max_bytes,
            safe_write_limit=capacity_claim.get("safe_write_limit"))
    if not isinstance(expected_hex, str) or len(expected_hex) % 8 != 0:
        raise _fail("expected_hex must be complete word-aligned site bytes")
    expected_hex = expected_hex.lower()
    if any(char not in "0123456789abcdef" for char in expected_hex):
        raise _fail("expected_hex must use lowercase hexadecimal")

    effect_evidence = [
        item for item in evidence
        if item not in action_evidence or item == capacity_evidence
    ]
    effect = {
        "kind": "bounded_copy",
        "source": source_index,
        "destination": destination_index,
        "max_bytes": max_bytes,
        "termination": "NUL",
        "evidence": effect_evidence or [capacity_evidence],
    }
    edit = {
        "site": action["site"],
        "expected_hex": expected_hex,
        "evidence": sorted(action_evidence | {capacity_evidence}),
        "mode": "wrapper",
        "contract": {
            "abi": "MIPS o32 call-site arguments; controller-generated gate",
            "bounds": (
                f"copy request-owned $a{source_index} to $a"
                f"{destination_index} for at most {max_bytes} bytes; "
                f"capacity evidence {capacity_evidence}"
            ),
            "preserve": "the original target is called after state restoration",
            "invalid": "overlong source is truncated at the final authorized byte",
        },
        "effect": effect,
    }
    proof = {
        "schema": TEMPLATE_SCHEMA,
        "plan_id": clean_plan["plan_id"],
        "site": action["site"],
        "strategy": action["strategy"],
        "property_report": {
            key: report.get(key)
            for key in ("taint", "capacity", "dominance",
                        "semantic_blast_radius")
        },
        "capacity_claim": capacity_claim,
        "operation": "bounded_copy_gate",
        "source_index": source_index,
        "destination_index": destination_index,
        "max_bytes": max_bytes,
        "termination": "NUL",
        "writes": [{
            "register": f"$a{destination_index}",
            "maximum_offset_inclusive": max_bytes - 1,
            "bytes": max_bytes,
        }],
        "reads": {
            "register": f"$a{source_index}",
            "maximum_offset_inclusive": max_bytes - 1,
        },
        "always_calls_original_target": True,
        "controller_generated": True,
        "model_source": False,
    }
    template_id = hashlib.sha256(json.dumps(
        proof, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    proof["template_id"] = template_id
    return {"schema": TEMPLATE_SCHEMA, "edit": edit, "proof": proof}


def compile_multi_site_transaction(
    plan: dict[str, Any], property_reports: Iterable[dict[str, Any]], *,
    expected_hex_by_site: dict[int, str], evidence_by_site: dict[int, list[str]],
    parameters_by_site: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    """Compile an all-or-nothing transaction from already-proven templates.

    This orchestrator never invents an edit.  Each action must resolve to a
    Phase 5 single-site template and pass the same property gate in isolation.
    A failure in any action prevents the transaction from returning edits, so
    ``build_candidate()`` never deploys a partial patch.
    """
    clean_plan = validate_repair_plan(plan)
    if clean_plan["strategy"] != "multi-site-transaction":
        raise _fail(
            "multi-site template only supports multi-site-transaction plans",
            strategy=clean_plan["strategy"])
    if len(clean_plan["actions"]) < 2:
        raise _fail("multi-site transaction requires at least two actions")
    transaction_report = _transaction_report(property_reports)
    site_reports = [
        report for report in property_reports
        if isinstance(report, dict)
        and report.get("schema") == "property-probe-report-v1"
    ]
    validate_plan_property_gate(clean_plan, site_reports)

    supported = {
        "input-boundary-normalizer": compile_input_boundary_normalizer,
        "capacity-aware-sink": compile_capacity_aware_sink,
        "bounded-copy-transform": compile_bounded_copy_transform,
        "allocation-expander": compile_allocation_expander,
    }
    intents: list[dict[str, Any]] = []
    seen_sites: set[int] = set()
    for action in clean_plan["actions"]:
        strategy = action["strategy"]
        if strategy not in supported:
            raise _fail(
                "multi-site action has no controller template",
                strategy=strategy, action=action["id"])
        site = action["site"]
        if site in seen_sites:
            raise _fail("multi-site transaction repeats an action site", site=site)
        seen_sites.add(site)
        if type(site) is not int or site not in expected_hex_by_site:
            raise _fail(
                "multi-site action is missing expected site bytes", site=site)
        if site not in evidence_by_site:
            raise _fail("multi-site action is missing evidence", site=site)
        if site not in parameters_by_site:
            raise _fail("multi-site action is missing template parameters", site=site)
        action_plan = dict(clean_plan)
        action_plan["strategy"] = strategy
        action_plan["actions"] = [action]
        action_plan.pop("missing_evidence", None)
        action_plan.pop("missing_primitives", None)
        action_plan.pop("plan_id", None)
        # Recompute the single-action plan id so the nested proof is bound to
        # exactly the action deployed at this site.
        from .repair_plan import compute_plan_id
        action_plan["plan_id"] = compute_plan_id(action_plan)
        parameters = dict(parameters_by_site[site])
        expected_hex = expected_hex_by_site[site]
        nested_reports = list(site_reports)
        if transaction_report is not None:
            action_effect = transaction_report["action_effects"].get(
                f"0x{site:08x}")
            if not isinstance(action_effect, dict):
                raise _fail(
                    "transaction report has no effect for action", site=site)
            nested_reports = [
                {**report, "dominance": "dominating",
                 "transaction_component": True,
                 "transaction_evidence": transaction_report["evidence"]}
                if report.get("site") == site else report
                for report in nested_reports
            ]
        if strategy in {"bounded-copy-transform", "allocation-expander"}:
            capacity_evidence = parameters.pop("capacity_evidence", None)
            if not isinstance(capacity_evidence, str) or not capacity_evidence:
                raise _fail(
                    "action requires capacity_evidence", site=site)
            intent = supported[strategy](
                action_plan, nested_reports,
                expected_hex=expected_hex,
                evidence=list(evidence_by_site[site]),
                capacity_evidence=capacity_evidence, **parameters)
        else:
            capacity_evidence = parameters.pop("capacity_evidence", None)
            if not isinstance(capacity_evidence, str) or not capacity_evidence:
                raise _fail(
                    "action requires capacity_evidence", site=site)
            intent = supported[strategy](
                action_plan, nested_reports,
                expected_hex=expected_hex,
                evidence=list(evidence_by_site[site]),
                capacity_evidence=capacity_evidence, **parameters)
        intents.append(intent)

    action_ids = [action["id"] for action in clean_plan["actions"]]
    transaction = {
        "schema": TEMPLATE_SCHEMA,
        "plan_id": clean_plan["plan_id"],
        "strategy": "multi-site-transaction",
        "action_ids": action_ids,
        "edits": [intent["edit"] for intent in intents],
        "proofs": [intent["proof"] for intent in intents],
        "atomic_deployment": True,
        "atomic_rollback": True,
        "partial_deployment_allowed": False,
        "controller_generated": True,
        "model_source": False,
    }
    digest_payload = {
        key: value for key, value in transaction.items()
        if key != "transaction_id"
    }
    transaction["transaction_id"] = hashlib.sha256(json.dumps(
        digest_payload, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    return transaction


def compile_allocation_expander(
    plan: dict[str, Any], property_reports: Iterable[dict[str, Any]], *,
    expected_hex: str, evidence: list[str], argument_index: int,
    old_size: int, new_size: int, capacity_evidence: str,
) -> dict[str, Any]:
    """Compile a conservative doubled allocation-size argument rewrite."""
    clean_plan = validate_repair_plan(plan)
    if clean_plan["strategy"] != "allocation-expander":
        raise _fail(
            "template only supports allocation-expander plans",
            strategy=clean_plan["strategy"])
    if len(clean_plan["actions"]) != 1:
        raise _fail("allocation-expander template requires exactly one action")
    action = clean_plan["actions"][0]
    if action["strategy"] != "allocation-expander":
        raise _fail("action strategy does not match allocation-expander template")
    validate_plan_property_gate(clean_plan, property_reports)

    reports = _report_by_site(property_reports)
    report = reports.get(action["site"])
    if report is None:
        raise _fail("action has no property report", site=action["site"])
    if report.get("capacity") != "known_safe":
        raise _fail("allocation expansion requires known-safe capacity")
    if report.get("dominance") != "dominating":
        raise _fail("allocation expansion requires a dominating cut")
    if report.get("semantic_blast_radius") != "single_caller":
        raise _fail("allocation expansion requires single-caller blast radius")
    if report.get("taint") != "request_owned":
        raise _fail("allocation size argument must be request-owned")

    if not isinstance(evidence, list) or not evidence \
            or not all(isinstance(item, str) and item for item in evidence):
        raise _fail("evidence must be a non-empty string list")
    action_evidence = {item["id"] for item in action["evidence"]}
    missing = sorted(action_evidence - set(evidence))
    if missing:
        raise _fail(
            "allocation-expander evidence drops plan evidence",
            missing_evidence=missing)
    if not isinstance(capacity_evidence, str) or not capacity_evidence:
        raise _fail("capacity_evidence must be a non-empty id")
    if capacity_evidence not in evidence:
        raise _fail("capacity_evidence is not cited by allocation-expander")
    if type(argument_index) is not int or not 0 <= argument_index <= 3:
        raise _fail("argument_index must be one of $a0-$a3")
    if type(old_size) is not int or type(new_size) is not int:
        raise _fail("allocation sizes must be integers")
    if not 1 <= old_size <= MAX_ALLOCATION_EXPAND_BYTES:
        raise _fail(
            f"old_size must be 1..{MAX_ALLOCATION_EXPAND_BYTES}")
    if new_size != old_size * 2:
        raise _fail("first-stage allocation expansion must double old_size")
    if new_size > MAX_ALLOCATION_EXPAND_BYTES:
        raise _fail(
            f"new_size must not exceed {MAX_ALLOCATION_EXPAND_BYTES}")
    claim = action.get("capacity_claim")
    if claim is None or claim.get("capacity_bytes", 0) != new_size \
            or claim.get("safe_write_limit", 0) > new_size:
        raise _fail(
            "plan capacity claim does not authorize the expanded object",
            capacity_bytes=None if claim is None else claim.get("capacity_bytes"),
            safe_write_limit=None if claim is None else claim.get("safe_write_limit"))
    if not isinstance(expected_hex, str) or len(expected_hex) % 8 != 0:
        raise _fail("expected_hex must be complete word-aligned site bytes")
    expected_hex = expected_hex.lower()
    if any(char not in "0123456789abcdef" for char in expected_hex):
        raise _fail("expected_hex must use lowercase hexadecimal")

    effect = {
        "kind": "allocation_expansion",
        "argument": argument_index,
        "old_size": old_size,
        "new_size": new_size,
        "evidence": [
            item for item in evidence
            if item not in action_evidence or item == capacity_evidence
        ] or [capacity_evidence],
    }
    edit = {
        "site": action["site"],
        "expected_hex": expected_hex,
        "evidence": sorted(action_evidence | {capacity_evidence}),
        "mode": "wrapper",
        "contract": {
            "abi": "MIPS o32 call-site arguments; controller-generated gate",
            "bounds": (
                f"replace $a{argument_index} allocation size "
                f"{old_size} with proven {new_size}"
            ),
            "preserve": "call the original allocator with the expanded size",
            "invalid": "the allocator never receives the undersized request",
        },
        "effect": effect,
    }
    proof = {
        "schema": TEMPLATE_SCHEMA,
        "plan_id": clean_plan["plan_id"],
        "site": action["site"],
        "strategy": action["strategy"],
        "property_report": {
            key: report.get(key)
            for key in ("taint", "capacity", "dominance",
                        "semantic_blast_radius")
        },
        "capacity_claim": claim,
        "operation": "allocation_expander_gate",
        "argument_index": argument_index,
        "old_size": old_size,
        "new_size": new_size,
        "writes": [],
        "argument_rewrites": [{
            "register": f"$a{argument_index}",
            "old_size": old_size,
            "new_size": new_size,
        }],
        "always_calls_original_target": True,
        "controller_generated": True,
        "model_source": False,
    }
    template_id = hashlib.sha256(json.dumps(
        proof, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    proof["template_id"] = template_id
    return {"schema": TEMPLATE_SCHEMA, "edit": edit, "proof": proof}


PLAN_STRATEGY_TEMPLATES["input-boundary-normalizer"] = (
    compile_input_boundary_normalizer)
PLAN_STRATEGY_TEMPLATES["capacity-aware-sink"] = compile_capacity_aware_sink
PLAN_STRATEGY_TEMPLATES["bounded-copy-transform"] = (
    compile_bounded_copy_transform)
PLAN_STRATEGY_TEMPLATES["multi-site-transaction"] = (
    compile_multi_site_transaction)
PLAN_STRATEGY_TEMPLATES["allocation-expander"] = compile_allocation_expander
