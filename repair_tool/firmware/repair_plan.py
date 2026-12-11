"""Strict repair-plan contract for firmware repair planning.

The planning layer is intentionally independent from proposal execution.  A
plan explains *what repair strategy* should be attempted and what evidence is
still missing; an accepted legacy proposal can be normalized to a compatibility
plan without gaining new authority.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..config import RepairError


PLAN_SCHEMA = "repair-plan-v1"
PLAN_STATUSES = (
    "proposed",
    "evidence_required",
    "deployable",
    "rejected",
    "closed",
    "capability_insufficient",
)
STRATEGY_TYPES = (
    "input-boundary-normalizer",
    "bounded-copy-transform",
    "capacity-aware-sink",
    "allocation-expander",
    "guard-insertion",
    "multi-site-transaction",
    "capability-insufficient",
    "compatibility-leaf",
    "compatibility-wrapper",
    "compatibility-inplace",
)
COMPATIBILITY_STRATEGIES = {
    "compatibility-leaf",
    "compatibility-wrapper",
    "compatibility-inplace",
}
CAPACITY_SOURCES = {
    "static-immediate",
    "allocation-site",
    "stack-frame-boundary",
    "object-header",
    "runtime-probe",
    "runtime-probe-and-static-action-inventory",
    "property-probe",
}
EVIDENCE_ROLES = {
    "action-site",
    "capacity",
    "coverage",
    "normal-behavior",
    "fault",
    "strategy-rejection",
}
COVERAGE_SCOPES = {"trigger-path", "all-paths"}
COVERAGE_STATUSES = {"unknown", "partial", "full", "contradicted"}

MAX_ACTIONS = 8
MAX_RATIONALE_CHARS = 4000
PLAN_ID_PATTERN = re.compile(r"[0-9a-f]{64}")


def _fail(message: str, *, category: str = "repair_plan_invalid", **details: Any) -> RepairError:
    error = RepairError(category, message)
    error.details = details or None
    return error


def _clean_string(value: Any, field: str, *, maximum: int,
                  allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise _fail(f"{field} must be a string")
    minimum = 0 if allow_empty else 1
    if not minimum <= len(value) <= maximum:
        raise _fail(f"{field} length must be {minimum}..{maximum}")
    return value


def _validate_evidence_refs(value: Any, field: str) -> list[dict[str, str]]:
    if not isinstance(value, list) or not value:
        raise _fail(f"{field} must be a non-empty evidence reference list")
    refs: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {"id", "role"}:
            raise _fail(f"{field} entries must contain exactly id and role")
        evidence_id = _clean_string(item["id"], f"{field}.id", maximum=200)
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", evidence_id):
            raise _fail(f"{field}.id contains unsupported characters")
        if evidence_id in seen:
            raise _fail(f"{field} repeats evidence id {evidence_id!r}")
        seen.add(evidence_id)
        role = item["role"]
        if role not in EVIDENCE_ROLES:
            raise _fail(f"{field}.role must be one of {sorted(EVIDENCE_ROLES)}")
        refs.append({"id": evidence_id, "role": role})
    return refs


def _validate_site(value: Any, field: str = "action.site") -> int:
    if type(value) is not int or not 0x1000 < value < 0x80000000 or value % 4:
        raise _fail(f"{field} must be a word-aligned 32-bit virtual address")
    return value


def _validate_capacity_claim(value: Any, field: str = "action.capacity_claim") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _fail(f"{field} is required for this strategy")
    required = {
        "object", "capacity_bytes", "safe_write_limit", "source", "evidence"
    }
    optional = {
        "normal_runtime_samples",
        "static_hnap_action_count",
        "max_static_action_length",
        "trailing_slash_variant_observed",
        "residual_risks",
    }
    if not set(value).issubset(required | optional) or not required.issubset(value):
        raise _fail(
            f"{field} requires {sorted(required)} and only supported fields",
            expected=sorted(required),
            actual=sorted(value),
        )
    clean: dict[str, Any] = {
        "object": _clean_string(value["object"], f"{field}.object", maximum=300),
        "capacity_bytes": value["capacity_bytes"],
        "safe_write_limit": value["safe_write_limit"],
        "source": value["source"],
        "evidence": _validate_evidence_refs(
            value["evidence"], f"{field}.evidence"),
    }
    for name in ("capacity_bytes", "safe_write_limit"):
        number = clean[name]
        if type(number) is not int or not 1 <= number <= 0x10000000:
            raise _fail(f"{field}.{name} must be an integer in 1..0x10000000")
    if clean["safe_write_limit"] > clean["capacity_bytes"]:
        raise _fail(f"{field}.safe_write_limit exceeds capacity_bytes")
    if clean["source"] not in CAPACITY_SOURCES:
        raise _fail(
            f"{field}.source must be one of {sorted(CAPACITY_SOURCES)}")
    if any(ref["role"] != "capacity" for ref in clean["evidence"]):
        raise _fail(f"{field}.evidence roles must be capacity")
    for name in ("normal_runtime_samples", "static_hnap_action_count",
                 "max_static_action_length"):
        if name in value:
            number = value[name]
            if type(number) is not int or number < 0:
                raise _fail(f"{field}.{name} must be a non-negative integer")
            clean[name] = number
    if "trailing_slash_variant_observed" in value:
        flag = value["trailing_slash_variant_observed"]
        if type(flag) is not bool:
            raise _fail(
                f"{field}.trailing_slash_variant_observed must be boolean")
        clean["trailing_slash_variant_observed"] = flag
    if "residual_risks" in value:
        risks = value["residual_risks"]
        if (not isinstance(risks, list) or len(risks) > 16
                or any(not isinstance(item, str) or not item
                       or len(item) > 300 for item in risks)):
            raise _fail(f"{field}.residual_risks must contain short strings")
        clean["residual_risks"] = list(risks)
    return clean


def _validate_coverage(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _fail("coverage_claim must be an object")
    required = {"scope", "status", "covered_paths", "uncovered_paths", "evidence"}
    if set(value) != required:
        raise _fail(
            "coverage_claim requires exactly "
            f"{sorted(required)}", expected=sorted(required),
            actual=sorted(value))
    clean = {
        "scope": value["scope"],
        "status": value["status"],
        "covered_paths": value["covered_paths"],
        "uncovered_paths": value["uncovered_paths"],
        "evidence": _validate_evidence_refs(
            value["evidence"], "coverage_claim.evidence"),
    }
    if clean["scope"] not in COVERAGE_SCOPES:
        raise _fail(f"coverage_claim.scope must be one of {sorted(COVERAGE_SCOPES)}")
    if clean["status"] not in COVERAGE_STATUSES:
        raise _fail(
            f"coverage_claim.status must be one of {sorted(COVERAGE_STATUSES)}")
    for name in ("covered_paths", "uncovered_paths"):
        paths = value[name]
        if not isinstance(paths, list) or len(paths) > 64:
            raise _fail(f"coverage_claim.{name} must contain at most 64 strings")
        clean[name] = [
            _clean_string(path, f"coverage_claim.{name}", maximum=400)
            for path in paths
        ]
    if any(ref["role"] != "coverage" for ref in clean["evidence"]):
        raise _fail("coverage_claim.evidence roles must be coverage")
    if clean["status"] == "full":
        if not clean["covered_paths"] or clean["uncovered_paths"]:
            raise _fail(
                "full coverage must cite at least one covered path and no uncovered path")
    if clean["status"] == "contradicted" and not clean["uncovered_paths"]:
        raise _fail("contradicted coverage must name an uncovered path")
    return clean


def _validate_action(value: Any, index: int) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _fail(f"actions[{index}] must be an object")
    required = {"id", "strategy", "site", "evidence", "parameters"}
    optional = {"capacity_claim"}
    if not set(value).issubset(required | optional) or set(required) - set(value):
        raise _fail(
            f"actions[{index}] requires {sorted(required)} and may only add "
            f"{sorted(optional)}", actual=sorted(value))
    action_id = _clean_string(value["id"], f"actions[{index}].id", maximum=100)
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,99}", action_id):
        raise _fail(f"actions[{index}].id has unsupported characters")
    strategy = value["strategy"]
    if strategy not in STRATEGY_TYPES:
        raise _fail(f"actions[{index}].strategy is not a Repair IR v2 type")
    if strategy in {"multi-site-transaction", "capability-insufficient"}:
        raise _fail(
            f"actions[{index}].strategy cannot be used as a single action; "
            "set it at plan.strategy")
    clean: dict[str, Any] = {
        "id": action_id,
        "strategy": strategy,
        "site": _validate_site(value["site"], f"actions[{index}].site"),
        "evidence": _validate_evidence_refs(
            value["evidence"], f"actions[{index}].evidence"),
        "parameters": value["parameters"],
    }
    if not isinstance(clean["parameters"], dict) or not clean["parameters"]:
        raise _fail(f"actions[{index}].parameters must be a non-empty object")
    if strategy == "bounded-copy-transform":
        clean["capacity_claim"] = _validate_capacity_claim(
            value.get("capacity_claim"), f"actions[{index}].capacity_claim")
    elif value.get("capacity_claim") is not None:
        clean["capacity_claim"] = _validate_capacity_claim(
            value["capacity_claim"], f"actions[{index}].capacity_claim")
    return clean


def canonical_plan_payload(plan: dict[str, Any]) -> bytes:
    """Serialize the identity-bearing plan fields deterministically as UTF-8."""
    payload = {key: value for key, value in plan.items() if key != "plan_id"}
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def compute_plan_id(plan: dict[str, Any]) -> str:
    """Return the SHA-256 hex digest of the canonical plan payload."""
    return hashlib.sha256(canonical_plan_payload(plan)).hexdigest()


def validate_repair_plan(plan: Any) -> dict[str, Any]:
    """Validate and sanitize a repair plan without mutating its evidence."""
    if not isinstance(plan, dict):
        raise _fail("Repair plan must be an object")
    required = {
        "schema", "target_sha256", "fault_signature", "strategy", "status",
        "actions", "coverage_claim", "rationale",
    }
    optional = {
        "plan_id", "missing_evidence", "missing_primitives", "transaction_id",
    }
    if not set(plan).issubset(required | optional) or set(required) - set(plan):
        raise _fail(
            f"Repair plan requires {sorted(required)}; optional fields are "
            f"{sorted(optional)}", actual=sorted(plan))
    if plan["schema"] != PLAN_SCHEMA:
        raise _fail(f"schema must be {PLAN_SCHEMA}")
    target_sha = _clean_string(
        plan["target_sha256"], "target_sha256", maximum=64)
    if not re.fullmatch(r"[0-9a-f]{64}", target_sha):
        raise _fail("target_sha256 must be a lowercase SHA-256")
    fault_signature = _clean_string(
        plan["fault_signature"], "fault_signature", maximum=1000)
    strategy = plan["strategy"]
    if strategy not in STRATEGY_TYPES:
        raise _fail(f"strategy must be one of {sorted(STRATEGY_TYPES)}")
    status = plan["status"]
    if status not in PLAN_STATUSES:
        raise _fail(f"status must be one of {sorted(PLAN_STATUSES)}")
    rationale = _clean_string(
        plan["rationale"], "rationale", maximum=MAX_RATIONALE_CHARS)
    coverage = _validate_coverage(plan["coverage_claim"])

    raw_actions = plan["actions"]
    if not isinstance(raw_actions, list):
        raise _fail("actions must be a list")
    actions = [_validate_action(item, index) for index, item in enumerate(raw_actions)]
    action_ids = [action["id"] for action in actions]
    if len(action_ids) != len(set(action_ids)):
        raise _fail("action ids must be unique")
    sites = [action["site"] for action in actions]
    if len(sites) != len(set(sites)):
        raise _fail("an address cannot be repeated in one plan")
    if len(actions) > MAX_ACTIONS:
        raise _fail(f"a plan can contain at most {MAX_ACTIONS} actions")

    missing_evidence: list[str] = []
    if plan.get("missing_evidence") is not None:
        raw_missing = plan["missing_evidence"]
        if not isinstance(raw_missing, list) or not raw_missing:
            raise _fail("missing_evidence must be a non-empty list when present")
        missing_evidence = [
            _clean_string(item, "missing_evidence[]", maximum=400)
            for item in raw_missing
        ]
    missing_primitives: list[str] = []
    if plan.get("missing_primitives") is not None:
        raw_missing = plan["missing_primitives"]
        if not isinstance(raw_missing, list) or not raw_missing:
            raise _fail("missing_primitives must be a non-empty list when present")
        missing_primitives = [
            _clean_string(item, "missing_primitives[]", maximum=300)
            for item in raw_missing
        ]

    if strategy == "capability-insufficient":
        if actions:
            raise _fail("capability-insufficient plan cannot contain actions")
        if not missing_evidence or not missing_primitives:
            raise _fail(
                "capability-insufficient plan must list missing evidence and primitives")
    elif strategy == "multi-site-transaction":
        if len(actions) < 2:
            raise _fail("multi-site-transaction requires at least two actions")
    elif strategy in COMPATIBILITY_STRATEGIES:
        if len(actions) != 1:
            raise _fail("compatibility plans must preserve the old single-edit shape")
        expected = {
            "compatibility-leaf": "compatibility-leaf",
            "compatibility-wrapper": "compatibility-wrapper",
            "compatibility-inplace": "compatibility-inplace",
        }[strategy]
        if actions[0]["strategy"] != expected:
            raise _fail("compatibility plan action does not match its strategy")
    elif len(actions) != 1:
        raise _fail("non-transaction Repair IR plans require exactly one action")

    clean: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "target_sha256": target_sha,
        "fault_signature": fault_signature,
        "strategy": strategy,
        "status": status,
        "actions": actions,
        "coverage_claim": coverage,
        "rationale": rationale,
    }
    if missing_evidence:
        clean["missing_evidence"] = missing_evidence
    if missing_primitives:
        clean["missing_primitives"] = missing_primitives
    if plan.get("transaction_id") is not None:
        clean["transaction_id"] = _clean_string(
            plan["transaction_id"], "transaction_id", maximum=64)
        if not re.fullmatch(r"[0-9a-f]{64}", clean["transaction_id"]):
            raise _fail("transaction_id must be a lowercase SHA-256 digest")
    clean["plan_id"] = compute_plan_id(clean)
    supplied_id = plan.get("plan_id")
    if supplied_id is not None and not (
            isinstance(supplied_id, str) and PLAN_ID_PATTERN.fullmatch(supplied_id)):
        raise _fail("plan_id must be a lowercase SHA-256 digest")
    if supplied_id is not None and supplied_id != clean["plan_id"]:
        raise _fail(
            "plan_id does not match canonical plan content",
            expected=clean["plan_id"], actual=supplied_id)

    if status == "deployable" and _deployment_blockers(clean):
        raise _fail(
            "deployable plan has unresolved deployment blockers",
            blockers=_deployment_blockers(clean))
    if status == "capability_insufficient" and strategy != "capability-insufficient":
        raise _fail("capability_insufficient status requires capability-insufficient strategy")
    return clean


def _deployment_blockers(plan: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if plan["strategy"] == "capability-insufficient":
        blockers.append("capability_insufficient_strategy")
    if plan["coverage_claim"]["status"] in {"unknown", "partial", "contradicted"}:
        blockers.append("coverage_not_full")
    if plan["strategy"] == "multi-site-transaction":
        action_count = len(plan["actions"])
        if action_count < 2:
            blockers.append("multi_site_requires_two_actions")
        if action_count and action_count != len({
            action["site"] for action in plan["actions"]
        }):
            blockers.append("duplicate_action_site")
    for action in plan["actions"]:
        if action["strategy"] == "bounded-copy-transform":
            if "capacity_claim" not in action:
                blockers.append(f"{action['id']}:missing_capacity_claim")
    return blockers


def normalize_compatibility_plan(
    proposal: dict[str, Any], *, target_sha256: str, fault_signature: str,
) -> dict[str, Any]:
    """Turn a validated legacy proposal into an explicit compatibility plan."""
    if not isinstance(proposal, dict) or not isinstance(proposal.get("edits"), list):
        raise _fail("legacy proposal must contain an edits list")
    edits = proposal["edits"]
    if not edits or len(edits) != 1 or not isinstance(edits[0], dict):
        raise _fail("compatibility normalization currently supports one edit")
    edit = edits[0]
    if edit.get("effect") is not None:
        strategy = "compatibility-inplace"
    else:
        strategy = "compatibility-wrapper" if edit.get("mode", "leaf") == "wrapper" else "compatibility-leaf"
    evidence_ids = edit.get("evidence", [])
    if not isinstance(evidence_ids, list) or not evidence_ids:
        raise _fail("legacy edit evidence is missing")
    refs = [
        {"id": evidence_id, "role": "action-site"}
        for evidence_id in evidence_ids
        if isinstance(evidence_id, str)
    ]
    if len(refs) != len(evidence_ids):
        raise _fail("legacy edit contains a non-string evidence id")
    # Legacy proposals were already accepted by their historical workflow;
    # their coverage remains explicitly unknown in the new planning ledger.
    plan = {
        "schema": PLAN_SCHEMA,
        "target_sha256": target_sha256,
        "fault_signature": fault_signature,
        "strategy": strategy,
        "status": "proposed",
        "actions": [{
            "id": "legacy-edit",
            "strategy": strategy,
            "site": edit.get("site"),
            "evidence": refs,
            "parameters": {
                "mode": edit.get("mode", "leaf"),
                "expected_hex": edit.get("expected_hex"),
            },
        }],
        "coverage_claim": {
            "scope": "trigger-path",
            "status": "unknown",
            "covered_paths": [],
            "uncovered_paths": [],
            "evidence": [{"id": refs[0]["id"], "role": "coverage"}],
        },
        "rationale": proposal.get("rationale") or "Legacy validated proposal compatibility plan.",
    }
    return validate_repair_plan(plan)


PLAN_TRANSITIONS = {
    "proposed": {"evidence_required", "rejected", "closed"},
    "evidence_required": {"evidence_required", "deployable", "rejected", "closed"},
    "deployable": {"deployable", "rejected", "closed"},
    "rejected": {"closed"},
    "closed": set(),
    "capability_insufficient": {"closed"},
}


def validate_plan_transition(current: dict[str, Any], next_plan: dict[str, Any]) -> dict[str, Any]:
    """Validate a successor against the current plan and return the normalized successor."""
    current = validate_repair_plan(current)
    next_payload = dict(next_plan)
    next_payload.pop("plan_id", None)
    following = validate_repair_plan(next_payload)
    if following["plan_id"] != current["plan_id"] and following["status"] == current["status"]:
        raise _fail(
            "a status-preserving plan update must not change canonical content")
    if following["status"] not in PLAN_TRANSITIONS[current["status"]]:
        raise _fail(
            f"invalid plan transition {current['status']} -> {following['status']}",
            current=current["status"], following=following["status"])
    if following["status"] == "deployable" and _deployment_blockers(following):
        raise _fail(
            "transition target is not deployable",
            blockers=_deployment_blockers(following))
    return following


def strategy_key(plan: dict[str, Any]) -> str:
    """Return the identity used to prevent closed-strategy address hopping."""
    payload = dict(plan)
    payload.pop("plan_id", None)
    validated = validate_repair_plan(payload)
    if validated["strategy"] == "multi-site-transaction":
        return "multi-site-transaction:" + ",".join(
            sorted(action["strategy"] for action in validated["actions"]))
    return validated["strategy"]


def validate_not_closed_strategy(
    plan: dict[str, Any], closed_strategy_keys: set[str] | list[str]
) -> None:
    """Raise RepairError if the plan reuses a closed strategy."""
    key = strategy_key(plan)
    if key in set(closed_strategy_keys):
        raise _fail(
            "This repair strategy is closed and cannot be revived by changing address",
            strategy_key=key)


def validate_proposal_plan_binding(proposal: Any, plan: dict[str, Any]) -> dict[str, Any]:
    """Bind a future proposal to one validated plan without executing it.

    Legacy proposals do not carry ``plan_id`` and therefore continue through the
    historical proposal validator.  Once the planner is online, this function is
    the strict gate that prevents a proposal from borrowing a plan while editing
    unrelated sites or dropping capacity/coverage evidence.
    """
    if not isinstance(proposal, dict) or not isinstance(proposal.get("edits"), list):
        raise _fail("A plan-bound proposal must contain an edits list")
    clean_plan = validate_repair_plan(plan)
    supplied_plan_id = proposal.get("plan_id")
    if not isinstance(supplied_plan_id, str):
        raise _fail("A plan-bound proposal requires plan_id")
    if supplied_plan_id != clean_plan["plan_id"]:
        raise _fail(
            "proposal plan_id does not match the selected plan",
            expected=clean_plan["plan_id"], actual=supplied_plan_id)
    edits = proposal["edits"]
    if not edits or len(edits) != len(clean_plan["actions"]):
        raise _fail(
            "proposal edit count must match plan action count",
            expected=len(clean_plan["actions"]), actual=len(edits))

    compatible_modes = {
        "compatibility-leaf": {"leaf"},
        "compatibility-wrapper": {"wrapper"},
        "compatibility-inplace": {"leaf", "wrapper"},
        "input-boundary-normalizer": {"wrapper"},
        "bounded-copy-transform": {"leaf", "wrapper"},
        "capacity-aware-sink": {"leaf", "wrapper"},
        "allocation-expander": {"leaf", "wrapper"},
        "guard-insertion": {"wrapper"},
    }
    for index, (edit, action) in enumerate(zip(edits, clean_plan["actions"])):
        if not isinstance(edit, dict):
            raise _fail(f"edits[{index}] must be an object")
        if edit.get("site") != action["site"]:
            raise _fail(
                f"edits[{index}].site does not match its plan action",
                expected=action["site"], actual=edit.get("site"))
        mode = edit.get("mode", "leaf")
        allowed_modes = compatible_modes.get(action["strategy"])
        if allowed_modes is None or mode not in allowed_modes:
            raise _fail(
                f"edits[{index}].mode is incompatible with action strategy",
                strategy=action["strategy"], mode=mode)
        if action["strategy"] == "compatibility-inplace" and edit.get("effect") is None:
            raise _fail(f"edits[{index}] must preserve the structured in-place effect")
        cited = edit.get("evidence")
        if not isinstance(cited, list):
            raise _fail(f"edits[{index}].evidence must be a list")
        cited_ids = {item for item in cited if isinstance(item, str)}
        missing = [ref["id"] for ref in action["evidence"] if ref["id"] not in cited_ids]
        if missing:
            raise _fail(
                f"edits[{index}] drops plan action evidence", missing_evidence=missing)

    return {
        "plan_id": clean_plan["plan_id"],
        "strategy": clean_plan["strategy"],
        "status": clean_plan["status"],
        "action_sites": [action["site"] for action in clean_plan["actions"]],
        **({"transaction_id": clean_plan["transaction_id"]}
           if isinstance(clean_plan.get("transaction_id"), str) else {}),
    }


def property_gate(
    plan: dict[str, Any], property_reports: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Derive the Phase 4 evidence requirement for a validated plan.

    Compatibility strategies are the historical DIR-825 execution path and are
    exempt from the new gate.  Every new Repair IR action must have a property
    report and all four property blockers must be resolved before a plan can be
    marked deployable.
    """
    clean_plan = validate_repair_plan(plan)
    if clean_plan["strategy"] in COMPATIBILITY_STRATEGIES:
        return {
            "schema": "repair-plan-property-gate-v1",
            "required": False,
            "reason": "compatibility_strategy",
            "action_sites": [action["site"] for action in clean_plan["actions"]],
            "missing_sites": [],
            "blockers": [],
            "required_evidence": [],
            "allowed_status": clean_plan["status"],
        }

    reports: dict[int, dict[str, Any]] = {}
    for report in property_reports:
        if not isinstance(report, dict):
            raise _fail("property report must be an object")
        if report.get("schema") != "property-probe-report-v1":
            raise _fail("property report schema must be property-probe-report-v1")
        site = report.get("site")
        if type(site) is not int:
            raise _fail("property report site must be an integer")
        if site in reports:
            raise _fail("property report site is repeated", site=site)
        reports[site] = report

    action_sites = [action["site"] for action in clean_plan["actions"]]
    missing_sites = [site for site in action_sites if site not in reports]
    blockers: list[str] = []
    required_evidence: list[str] = []
    for site in action_sites:
        report = reports.get(site)
        if report is None:
            blockers.append(f"site:{site:#x}:property_report_missing")
            required_evidence.extend((
                f"site {site:#x}: taint prefix property report",
                f"site {site:#x}: capacity oracle property report",
                f"site {site:#x}: cut dominance property report",
                f"site {site:#x}: semantic blast radius property report",
            ))
            continue
        for blocker in report.get("deployment_blockers", []):
            blockers.append(f"site:{site:#x}:{blocker}")
        for item in report.get("recommended_next", []):
            evidence_name = f"site {site:#x}: {item}"
            if evidence_name not in required_evidence:
                required_evidence.append(evidence_name)
    allowed_status = clean_plan["status"]
    if blockers and clean_plan["status"] == "deployable":
        allowed_status = "evidence_required"
    return {
        "schema": "repair-plan-property-gate-v1",
        "required": True,
        "action_sites": action_sites,
        "missing_sites": missing_sites,
        "blockers": blockers,
        "required_evidence": required_evidence,
        "allowed_status": allowed_status,
    }


def validate_plan_property_gate(
    plan: dict[str, Any], property_reports: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Reject a new-strategy deployable plan that still has property blockers."""
    clean_plan = validate_repair_plan(plan)
    gate = property_gate(clean_plan, property_reports)
    if gate["required"] and clean_plan["status"] == "deployable" and gate["blockers"]:
        raise _fail(
            "deployable plan has unresolved property blockers",
            blockers=gate["blockers"],
            required_evidence=gate["required_evidence"],
            allowed_status="evidence_required",
        )
    if (gate["required"]
            and clean_plan["status"] == "evidence_required"
            and gate["required_evidence"]):
        existing = set(clean_plan.get("missing_evidence", []))
        missing = [item for item in gate["required_evidence"] if item not in existing]
        if missing:
            raise _fail(
                "evidence_required plan omits property gate evidence",
                missing=missing)
    return gate
