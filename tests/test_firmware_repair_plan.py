from __future__ import annotations

import copy
from pathlib import Path

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.repair_plan import (
    compute_plan_id,
    normalize_compatibility_plan,
    property_gate,
    strategy_key,
    validate_proposal_plan_binding,
    validate_not_closed_strategy,
    validate_plan_property_gate,
    validate_plan_transition,
    validate_repair_plan,
)


TARGET_SHA = "a" * 64


def coverage(status: str = "full") -> dict:
    return {
        "scope": "trigger-path",
        "status": status,
        "covered_paths": ["source:header:SOAPAction"] if status == "full" else [],
        "uncovered_paths": [] if status == "full" else ["source:header:SOAPAction"],
        "evidence": [{"id": "e-coverage-1", "role": "coverage"}],
    }


def capacity_claim() -> dict:
    return {
        "object": "stack:name[64]",
        "capacity_bytes": 64,
        "safe_write_limit": 63,
        "source": "stack-frame-boundary",
        "evidence": [{"id": "e-capacity-1", "role": "capacity"}],
    }


def plan(*, strategy: str = "guard-insertion", action_strategy: str | None = None,
         status: str = "proposed", claim: dict | None = None,
         cov: dict | None = None, actions: list[dict] | None = None) -> dict:
    if actions is None:
        actions = [{
            "id": "cut-input",
            "strategy": action_strategy or strategy,
            "site": 0x004122E0,
            "evidence": [{"id": "e-site-1", "role": "action-site"}],
            "parameters": {"limit": 1024},
        }]
        if claim is not None:
            actions[0]["capacity_claim"] = claim
    result = {
        "schema": "repair-plan-v1",
        "target_sha256": TARGET_SHA,
        "fault_signature": "SIGSEGV pc=0x413ae8 ra=0x412890 a1=0x41414141",
        "strategy": strategy,
        "status": status,
        "actions": actions,
        "coverage_claim": cov or coverage(),
        "rationale": "Cut the request-owned value before all downstream copies.",
    }
    return result


def test_valid_guard_plan_is_sanitized_and_hash_bound() -> None:
    clean = validate_repair_plan(plan())
    assert clean["schema"] == "repair-plan-v1"
    assert clean["plan_id"] == compute_plan_id(clean)
    assert clean["actions"][0]["site"] == 0x004122E0


def test_bounded_copy_requires_capacity_evidence() -> None:
    raw = plan(strategy="bounded-copy-transform", claim=None)
    with pytest.raises(RepairError) as exc_info:
        validate_repair_plan(raw)
    assert "capacity_claim" in str(exc_info.value)


def test_capacity_claim_can_record_static_inventory_boundary() -> None:
    claim = {
        **capacity_claim(),
        "source": "runtime-probe-and-static-action-inventory",
        "normal_runtime_samples": 1,
        "static_hnap_action_count": 1,
        "max_static_action_length": 47,
        "trailing_slash_variant_observed": False,
        "residual_risks": [
            "unobserved_trailing_slash_or_longer_client_action_may_be_truncated",
        ],
    }
    clean = validate_repair_plan(
        plan(strategy="bounded-copy-transform", claim=claim))

    saved = clean["actions"][0]["capacity_claim"]
    assert saved["source"] == "runtime-probe-and-static-action-inventory"
    assert saved["normal_runtime_samples"] == 1
    assert saved["static_hnap_action_count"] == 1
    assert saved["trailing_slash_variant_observed"] is False
    assert saved["residual_risks"]


def test_full_coverage_cannot_claim_an_uncovered_path() -> None:
    cov = coverage("full")
    cov["uncovered_paths"] = ["source:header:SOAPAction"]
    with pytest.raises(RepairError):
        validate_repair_plan(plan(cov=cov))


def test_partial_coverage_cannot_be_deployable() -> None:
    raw = plan(cov=coverage("partial"), status="deployable")
    with pytest.raises(RepairError) as exc_info:
        validate_repair_plan(raw)
    assert exc_info.value.details
    assert "coverage_not_full" in exc_info.value.details.get("blockers", [])


def test_tampered_plan_id_is_rejected() -> None:
    raw = plan()
    raw["plan_id"] = "0" * 64
    with pytest.raises(RepairError):
        validate_repair_plan(raw)


def test_plan_id_digest_shape_is_enforced() -> None:
    raw = plan()
    clean = validate_repair_plan(raw)
    raw = {**raw, "plan_id": clean["plan_id"].upper()}
    with pytest.raises(RepairError):
        validate_repair_plan(raw)


def test_capability_insufficient_requires_missing_evidence_and_primitive() -> None:
    raw = plan(strategy="capability-insufficient", actions=[], status="capability_insufficient")
    with pytest.raises(RepairError):
        validate_repair_plan(raw)
    raw["missing_evidence"] = ["destination allocation size"]
    with pytest.raises(RepairError):
        validate_repair_plan(raw)
    raw["missing_primitives"] = ["capacity-aware string object sink"]
    clean = validate_repair_plan(raw)
    assert clean["actions"] == []


def test_multi_site_transaction_requires_multiple_unique_actions() -> None:
    first = {
        "id": "normalize-source",
        "strategy": "input-boundary-normalizer",
        "site": 0x004122E0,
        "evidence": [{"id": "e-site-1", "role": "action-site"}],
        "parameters": {"limit": 1024},
    }
    second = {
        "id": "bound-copy",
        "strategy": "bounded-copy-transform",
        "site": 0x004122F0,
        "evidence": [{"id": "e-site-2", "role": "action-site"}],
        "parameters": {"terminator": "NUL"},
        "capacity_claim": capacity_claim(),
    }
    raw = plan(strategy="multi-site-transaction", actions=[first, second])
    clean = validate_repair_plan(raw)
    assert len(clean["actions"]) == 2

    duplicate = copy.deepcopy(second)
    duplicate["id"] = "duplicate-site"
    duplicate["site"] = first["site"]
    with pytest.raises(RepairError):
        validate_repair_plan(
            plan(strategy="multi-site-transaction", actions=[first, duplicate]))


def test_legacy_proposals_normalize_without_claiming_new_authority() -> None:
    proposal = {
        "edits": [{
            "site": 0x004131EC,
            "expected_hex": "8f998094000000000320f80927a40018",
            "evidence": ["e-site-1"],
            "mode": "wrapper",
        }],
        "rationale": "Preserve valid PIN handling and reject shell metacharacters.",
    }
    clean = normalize_compatibility_plan(
        proposal,
        target_sha256=TARGET_SHA,
        fault_signature="marker /Q created by command injection",
    )
    assert clean["strategy"] == "compatibility-wrapper"
    assert clean["status"] == "proposed"
    assert clean["coverage_claim"]["status"] == "unknown"

    proposal["edits"][0]["mode"] = "leaf"
    del proposal["edits"][0]["expected_hex"]
    clean = normalize_compatibility_plan(
        proposal, target_sha256=TARGET_SHA, fault_signature="stack overflow")
    assert clean["strategy"] == "compatibility-leaf"


def test_plan_transition_and_closed_strategy_guard() -> None:
    proposed = plan()
    evidence_required = copy.deepcopy(proposed)
    evidence_required["status"] = "evidence_required"
    evidence_required["missing_evidence"] = ["normal value distribution"]
    first = validate_plan_transition(proposed, evidence_required)

    deployable = copy.deepcopy(first)
    deployable["status"] = "deployable"
    clean = validate_plan_transition(first, deployable)
    assert clean["status"] == "deployable"

    closed = copy.deepcopy(clean)
    closed["status"] = "closed"
    validate_plan_transition(clean, closed)

    changed_address = copy.deepcopy(closed)
    changed_address["status"] = "closed"
    changed_address["actions"][0]["site"] = 0x004122F0
    with pytest.raises(RepairError):
        validate_plan_transition(closed, changed_address)

    revived = copy.deepcopy(changed_address)
    revived["status"] = "deployable"
    with pytest.raises(RepairError) as exc_info:
        validate_not_closed_strategy(
            plan(actions=[{
                "id": "same-strategy-new-site",
                "strategy": "guard-insertion",
                "site": 0x004122F0,
                "evidence": [{"id": "e-site-2", "role": "action-site"}],
                "parameters": {"limit": 1024},
            }]), {strategy_key(closed)})
    assert "closed" in str(exc_info.value)


def test_plan_bound_proposal_must_match_action_sites_and_evidence() -> None:
    raw = plan()
    clean_plan = validate_repair_plan(raw)
    edit = {
        "site": 0x004122E0,
        "expected_hex": "8f998094000000000320f80927a40018",
        "evidence": ["e-site-1"],
        "mode": "wrapper",
    }
    proposal = {"plan_id": clean_plan["plan_id"], "edits": [edit]}
    bound = validate_proposal_plan_binding(proposal, clean_plan)
    assert bound["strategy"] == "guard-insertion"

    wrong_site = {**edit, "site": 0x004122F0}
    with pytest.raises(RepairError):
        validate_proposal_plan_binding(
            {"plan_id": clean_plan["plan_id"], "edits": [wrong_site]}, clean_plan)

    dropped_evidence = {**edit, "evidence": ["e-other-1"]}
    with pytest.raises(RepairError):
        validate_proposal_plan_binding(
            {"plan_id": clean_plan["plan_id"], "edits": [dropped_evidence]},
            clean_plan)

    with pytest.raises(RepairError):
        validate_proposal_plan_binding(
            {"edits": [edit]}, clean_plan)


def property_report(site: int, *, capacity: str = "known_safe",
                    dominance: str = "dominating",
                    blast: str = "single_caller",
                    taint: str = "request_owned") -> dict:
    return {
        "schema": "property-probe-report-v1",
        "site": site,
        "taint": taint,
        "capacity": capacity,
        "dominance": dominance,
        "semantic_blast_radius": blast,
        "deployment_blockers": [],
        "recommended_next": [],
    }


def test_property_gate_keeps_unproven_new_plan_evidence_required() -> None:
    raw = plan(status="evidence_required")
    gate = property_gate(raw, [])
    assert gate["required"] is True
    assert gate["missing_sites"] == [0x004122E0]
    assert gate["allowed_status"] == "evidence_required"

    raw["missing_evidence"] = gate["required_evidence"]
    validate_plan_property_gate(raw, [])


def test_property_gate_rejects_marker_only_or_capacity_unknown_deployment() -> None:
    report = property_report(
        0x004122E0,
        capacity="unknown",
        dominance="path_hit_only",
        blast="unknown",
    )
    report["deployment_blockers"] = [
        "capacity_unknown", "dominance_path_hit_only", "blast_radius_unknown"
    ]
    report["recommended_next"] = [
        "capacity_oracle", "cut_dominance_probe"
    ]
    raw = plan(status="deployable")
    with pytest.raises(RepairError) as exc_info:
        validate_plan_property_gate(raw, [report])
    assert exc_info.value.details["allowed_status"] == "evidence_required"
    assert any("capacity_oracle" in item for item in
               exc_info.value.details["required_evidence"])


def test_property_gate_accepts_four_property_clean_plan() -> None:
    raw = plan(status="deployable")
    gate = validate_plan_property_gate(raw, [property_report(raw["actions"][0]["site"])])
    assert gate["blockers"] == []
    assert gate["allowed_status"] == "deployable"


def test_compatibility_strategy_is_exempt_from_property_gate() -> None:
    proposal = {
        "edits": [{
            "site": 0x004131EC,
            "expected_hex": "8f998094000000000320f80927a40018",
            "evidence": ["e-site-1"],
            "mode": "wrapper",
        }],
    }
    raw = normalize_compatibility_plan(
        proposal, target_sha256=TARGET_SHA,
        fault_signature="marker /Q created by command injection")
    gate = validate_plan_property_gate(raw, [])
    assert gate["required"] is False
    assert gate["reason"] == "compatibility_strategy"
    assert gate["blockers"] == []
