"""Static validation of authorized firmware repair edits."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from itertools import combinations

from ..errors import RepairError


def minimal_transaction_covers(
        effects: dict[int, set[str]], *, required_paths: set[str],
        max_actions: int) -> list[tuple[int, ...]]:
    """Return all smallest multi-action covers, ordered by site address.

    Each entry in effects maps a site to the paths covered by that action.
    Return an empty list when no group of two to max_actions sites suffices.
    """
    sites = sorted(effects)
    for size in range(2, min(max_actions, len(sites)) + 1):
        covers = [
            group for group in combinations(sites, size)
            if required_paths.issubset(set().union(*(effects[site] for site in group)))
        ]
        if covers:
            return covers
    return []


@dataclass
class TransactionCover:
    """Ordered components and path labels selected for one repair plan."""

    sites: tuple[int, ...]
    components: list[dict]
    paths: list[str]

    def property_report(self, evidence: str) -> dict:
        """Describe the combined coverage attributed to the evidence record."""
        return {
            "schema": "transaction-property-report-v1",
            "normal_behavior": "preserved",
            "union_coverage": "full_observed_trigger_path",
            "minimal_cover": True,
            "atomic_rollback": True,
            "action_sites": list(self.sites),
            "action_effects": {
                f"0x{site:08x}": {"standalone_dominance": "transaction_component"}
                for site in self.sites},
            "evidence": [evidence],
        }

    def component_reports(self) -> list[dict]:
        """Return the per-action properties in the same order as the plan."""
        return [{
            "schema": "property-probe-report-v1",
            "site": item["site"],
            "taint": "request_owned",
            "capacity": "known_safe",
            "dominance": "path_relevant_non_dominating",
            "semantic_blast_radius": "single_caller",
            "deployment_blockers": [],
            "recommended_next": [],
        } for item in self.components]

    def plan(self, target_sha: str, actions: list[dict], evidence: str,
             rationale: str) -> dict:
        """Assemble the plan fields used for validation and content hashing."""
        return {
            "schema": "repair-plan-v1",
            "target_sha256": target_sha,
            "fault_signature": "multi_site_observed_trigger_path_cover",
            "strategy": "multi-site-transaction",
            "status": "deployable",
            "actions": actions,
            "coverage_claim": {
                "scope": "trigger-path",
                "status": "full",
                "covered_paths": list(self.paths),
                "uncovered_paths": [],
                "evidence": [{"id": evidence, "role": "coverage"}],
            },
            "rationale": rationale,
        }

    def record(self, plan: dict, transaction: dict) -> dict:
        """Bind a compiled transaction and its ordered edit list to the plan."""
        return {
            "plan_id": plan["plan_id"],
            "strategy": plan["strategy"],
            "transaction_id": transaction["transaction_id"],
            "action_sites": list(self.sites),
            "coverage": list(self.paths),
            "minimal_cover": True,
            "controller_generated": True,
            "proposal": {"plan_id": plan["plan_id"], "edits": transaction["edits"]},
            "transaction": transaction,
        }


def select_transaction_cover(
        components: list[dict], max_actions: int, *,
        parse_site: Callable[[object], int | None],
        find_covers: Callable[..., list[tuple[int, ...]]]) -> TransactionCover | None:
    """Select the first minimal cover, rejecting missing sites or path labels."""
    effects: dict[int, set[str]] = {}
    by_site: dict[int, dict] = {}
    required_paths: set[str] = set()
    for item in components:
        site = parse_site(item.get("site"))
        paths = {path for path in item.get("covered_paths", []) if isinstance(path, str)}
        if site is None or not paths:
            return None
        effects[site] = paths
        by_site[site] = item
        required_paths.update(paths)
    covers = find_covers(effects, required_paths=required_paths, max_actions=max_actions)
    if not covers:
        return None
    sites = covers[0]
    return TransactionCover(sites, [by_site[site] for site in sites], sorted(required_paths))


def transaction_action(index: int, item: dict, evidence: list[dict],
                       parameters: dict) -> dict:
    """Describe a bounded repair action with the evidence roles chosen by its caller."""
    return {
        "id": f"transaction-action-{index}",
        "strategy": item["strategy"],
        "site": item["site"],
        "evidence": evidence,
        "parameters": parameters,
        "capacity_claim": {
            "object": f"request-owned $a{item['argument_index']} object",
            "capacity_bytes": item["max_offset"],
            "safe_write_limit": item["max_offset"],
            "source": "runtime-probe",
            "evidence": [{"id": item["capacity_evidence"], "role": "capacity"}],
        },
    }


def authorized_transaction_actions(components: list[dict], replay_evidence: str) -> list[dict] | None:
    """Format the selected repair actions or reject an unsupported strategy."""
    actions = []
    for index, item in enumerate(components, start=1):
        if item.get("strategy") not in ("input-boundary-normalizer", "capacity-aware-sink"):
            return None
        capacity_id = item["capacity_evidence"]
        source_id = item["source_evidence"]
        evidence = [{"id": replay_evidence, "role": "coverage"}]
        if capacity_id != source_id:
            evidence = [{"id": capacity_id, "role": "capacity"}, *evidence,
                        {"id": source_id, "role": "action-site"}]
        parameters = {key: item[key] for key in ("argument_index", "max_offset", "capacity_evidence")}
        actions.append(transaction_action(index, item, evidence, parameters))
    return actions


def input_boundary_documents(
        candidate: dict, probe: dict, *, require_inventory: bool, max_bound: int,
        target_sha: Callable[[], str], validate_plan: Callable[[dict], dict],
        compile_intent: Callable[..., dict]) -> dict | None:
    """Build the repair documents from recorded evidence, or decline authorization.

    The digest is requested only after the evidence passes the admission checks.
    The caller owns persistence and registration of the resulting authorization.
    """
    if probe.get("status") != "completed" \
            or probe.get("outcome") != "dominating" \
            or probe.get("normal_control_ok") is not True \
            or probe.get("fault_absent") is not True:
        return None
    safe_max = probe.get("max_offset")
    capacity_evidence = probe.get("capacity_evidence")
    source_evidence = probe.get("source_evidence")
    dominance_evidence = probe.get("id")
    if (type(safe_max) is not int
            or not 1 <= safe_max <= max_bound
            or not all(isinstance(item, str) and item for item in (
                capacity_evidence, source_evidence, dominance_evidence))):
        return None
    site = int(candidate["site"])
    return_mode = candidate.get("origin_class") == "input_lookup"
    mode = "return_value" if return_mode else "argument"
    fallback = "return_original" if return_mode else "call_original"
    static_inventory = probe.get("static_action_inventory")
    static_inventory_evidence = probe.get("static_inventory_evidence")
    runtime_samples = probe.get("normal_runtime_samples")
    trailing_slash_observed = (
        static_inventory.get("trailing_slash_variant_observed")
        if isinstance(static_inventory, dict) else None)
    residual_risks = (
        static_inventory.get("residual_risks")
        if isinstance(static_inventory, dict) else None)
    static_inventory_valid = (
        isinstance(static_inventory, dict)
        and isinstance(static_inventory_evidence, str)
        and bool(static_inventory_evidence)
        and type(static_inventory.get("action_count")) is int
        and type(static_inventory.get("max_action_length")) is int
        and type(trailing_slash_observed) is bool
        and isinstance(residual_risks, list)
        and all(isinstance(item, str) and item for item in residual_risks)
        and static_inventory["action_count"] >= 1
        and 0 <= static_inventory["max_action_length"] < safe_max)
    runtime_samples_valid = (
        type(runtime_samples) is int and runtime_samples >= 1)
    if require_inventory and not (static_inventory_valid and runtime_samples_valid):
        return None
    inventory_details = {
        "normal_runtime_samples": runtime_samples,
        "static_hnap_action_count": static_inventory["action_count"],
        "max_static_action_length": static_inventory["max_action_length"],
        "trailing_slash_variant_observed": trailing_slash_observed,
        "residual_risks": list(residual_risks),
    } if static_inventory_valid else {}
    property_report = {
        "schema": "property-probe-report-v1",
        "site": site,
        "taint": "request_owned",
        "capacity": "known_safe",
        "dominance": "dominating",
        "semantic_blast_radius": "single_caller",
        "deployment_blockers": [],
        "recommended_next": [],
        "details": {
            "taint": {"evidence": source_evidence},
            "capacity": {
                "evidence": [
                    capacity_evidence,
                    *([static_inventory_evidence]
                      if static_inventory_valid else []),
                ],
                "safe_max_offset": safe_max,
                **({
                    **inventory_details,
                    "boundary_basis": (
                        "runtime_normal_termination_and_baseline_static_"
                        "action_inventory"),
                } if static_inventory_valid else {}),
            },
            "dominance": {"evidence": dominance_evidence},
            "normal_behavior": {"evidence": dominance_evidence},
        },
    }
    capacity_claim = {
        "object": (
            f"the confirmed {candidate['source_field']} lookup's "
            "returned request-owned pointer"
            if return_mode else
            f"request-owned $a{candidate['argument_index']} "
            f"{candidate['source_field']} source buffer"),
        "capacity_bytes": safe_max,
        "safe_write_limit": safe_max,
        "source": (
            "runtime-probe-and-static-action-inventory"
            if static_inventory_valid else "runtime-probe"),
        "evidence": [{
            "id": evidence, "role": "capacity",
        } for evidence in dict.fromkeys([
            capacity_evidence,
            *([probe["static_inventory_evidence"]]
              if probe.get("static_inventory_evidence") else []),
        ])],
        **inventory_details,
    }
    plan = {
        "schema": "repair-plan-v1",
        "target_sha256": target_sha(),
        "fault_signature": (
            f"source_boundary_{site:08x}_{candidate['source_field']}"
            "_cut_dominance_established"),
        "strategy": "input-boundary-normalizer",
        "status": "deployable",
        "actions": [{
            "id": "normalize-request-source-boundary",
            "strategy": "input-boundary-normalizer",
            "site": site,
            "evidence": [
                {"id": source_evidence, "role": "action-site"},
                {"id": dominance_evidence, "role": "coverage"},
            ],
            "parameters": {
                **({} if return_mode else {
                    "argument_index": int(candidate["argument_index"])}),
                "mode": mode,
                "max_offset": safe_max,
                "expected_hex": candidate["expected_hex"].lower(),
                "fallback": fallback,
            },
            "capacity_claim": capacity_claim,
        }],
        "coverage_claim": {
            "scope": "trigger-path",
            "status": "full",
            "covered_paths": [
                f"observed-fault-through-source:{site:08x}"],
            "uncovered_paths": [],
            "evidence": [{
                "id": dominance_evidence, "role": "coverage"}],
        },
        "rationale": (
            "A controller diagnostic called the confirmed request-source "
            "boundary, normalized only the proven overlong request value, "
            "removed the observed fatal trigger, and preserved normal "
            "control; a read-only capacity oracle bounded the single NUL "
            "write."),
    }
    clean_plan = validate_plan(plan)
    intent = compile_intent(
        clean_plan, [property_report],
        expected_hex=candidate["expected_hex"].lower(),
        evidence=[source_evidence, dominance_evidence, capacity_evidence],
        argument_index=(
            None if return_mode else int(candidate["argument_index"])),
        max_offset=safe_max,
        capacity_evidence=capacity_evidence,
        mode=mode)
    authorization = {
        "plan_id": clean_plan["plan_id"],
        "strategy": clean_plan["strategy"],
        "site": site,
        "site_hex": f"0x{site:08x}",
        "expected_hex": candidate["expected_hex"].lower(),
        "source_evidence": source_evidence,
        "capacity_evidence": capacity_evidence,
        "dominance_evidence": dominance_evidence,
        **({"static_inventory_evidence": static_inventory_evidence}
           if static_inventory_valid else {}),
        **({} if return_mode else {
            "argument_index": int(candidate["argument_index"])}),
        "normalization_mode": mode,
        "max_offset": safe_max,
        "fallback": fallback,
        "controller_generated": True,
        "controller_authorized_effect": {
            "kind": (
                "return_normalization" if return_mode
                else "bounded_normalization"),
            "plan_id": clean_plan["plan_id"],
            "site": site,
            "site_hex": f"0x{site:08x}",
            **({} if return_mode else {
                "argument": int(candidate["argument_index"])}),
            "max_offset": safe_max,
            "termination": 0,
            "fallback": fallback,
            "required_evidence": [
                source_evidence, dominance_evidence, capacity_evidence,
                *([static_inventory_evidence]
                  if static_inventory_valid else [])],
        },
    }
    return {"plan": clean_plan, "property_report": property_report,
            "authorization": authorization, "intent": intent}


def capacity_guard_documents(
        *, site: int, expected_hex: str, argument_index: int, safe_max: int,
        target_sha: str, source_evidence: str, argument_evidence: str,
        dominance_evidence: str, capacity_evidence: str,
        validate_plan: Callable[[dict], dict]) -> dict:
    """Format the plan, property report and authorization for a bounded repair.

    All evidence references refer to the caller's recorded decision. The plan
    validator supplies the identifier used to bind the three output documents.
    """
    property_report = {
        "schema": "property-probe-report-v1",
        "site": site,
        "taint": "request_owned",
        "capacity": "known_safe",
        "dominance": "dominating",
        "semantic_blast_radius": "single_caller",
        "deployment_blockers": [],
        "recommended_next": [],
        "details": {
            "dominance": {
                "evidence": dominance_evidence,
                "reason": "fatal_exit_removed_by_controller_skip_probe",
            },
            "capacity": {
                "evidence": capacity_evidence,
                "safe_max_offset": safe_max,
            },
        },
    }
    capacity_claim = {
        "object": f"request-owned $a{argument_index} prefix",
        "capacity_bytes": safe_max,
        "safe_write_limit": safe_max,
        "source": "runtime-probe",
        "evidence": [{"id": capacity_evidence, "role": "capacity"}],
    }
    plan = {
        "schema": "repair-plan-v1",
        "target_sha256": target_sha,
        "fault_signature": (
            f"fatal_exit_site_{site:08x}_cut_dominance_established"),
        "strategy": "capacity-aware-sink",
        "status": "deployable",
        "actions": [{
            "id": "guard-request-owned-sink",
            "strategy": "capacity-aware-sink",
            "site": site,
            "evidence": [
                {"id": source_evidence, "role": "action-site"},
                {"id": argument_evidence, "role": "normal-behavior"},
                {"id": dominance_evidence, "role": "coverage"},
            ],
            "parameters": {
                "argument_index": argument_index,
                "max_offset": safe_max,
                "expected_hex": expected_hex,
                "fallback": "skip_original",
            },
            "capacity_claim": capacity_claim,
        }],
        "coverage_claim": {
            "scope": "trigger-path",
            "status": "full",
            "covered_paths": [
                f"fatal-trigger-through-site:{site:08x}"],
            "uncovered_paths": [],
            "evidence": [{
                "id": dominance_evidence, "role": "coverage"}],
        },
        "rationale": (
            "A controller skip probe removed the confirmed fatal exit "
            "while normal control remained usable; exact-site argument "
            "evidence and a read-only runtime capacity oracle bound the "
            "request-owned prefix."),
    }
    clean_plan = validate_plan(plan)
    authorization = {
        "plan_id": clean_plan["plan_id"],
        "strategy": clean_plan["strategy"],
        "site": site,
        "site_hex": f"0x{site:08x}",
        "expected_hex": expected_hex,
        "source_evidence": source_evidence,
        "argument_evidence": argument_evidence,
        "dominance_evidence": dominance_evidence,
        "capacity_evidence": capacity_evidence,
        "argument_index": argument_index,
        "max_offset": safe_max,
        "fallback": "skip_original",
        "controller_authorized_effect": {
            "kind": "capacity_guard",
            "plan_id": clean_plan["plan_id"],
            "site": site,
            "site_hex": f"0x{site:08x}",
            "argument": argument_index,
            "max_offset": safe_max,
            "fallback": "skip_original",
            "required_evidence": [
                source_evidence,
                argument_evidence,
                dominance_evidence,
                capacity_evidence,
            ],
        },
    }
    return {"plan": clean_plan, "property_report": property_report, "authorization": authorization}


def _cites_required_evidence(edit: dict, effect: dict, required: tuple) -> bool:
    edit_refs = edit.get("evidence", [])
    effect_refs = effect.get("evidence", [])
    if not isinstance(edit_refs, list) or not isinstance(effect_refs, list):
        return False
    supplied = [*edit_refs, *effect_refs]
    return (all(isinstance(ref, str) and ref for ref in (*required, *supplied))
            and set(required).issubset(supplied))


def validate_capacity_guard_proposal(
        proposal: dict, feedback: dict | None, *, plans_by_site: dict[int, dict],
        parse_site: Callable[[object], int | None], validate_binding: Callable[[dict, dict], object]
        ) -> None:
    """Check a proposed capacity guard against its current saved authorization.

    Feedback identifies the selected plan. Its saved record owns the allowed
    argument, bound, fallback, byte identity and evidence references.
    """
    if not isinstance(feedback, dict):
        return
    authorization = feedback.get("controller_authorized_effect")
    if not isinstance(authorization, dict):
        nested = feedback.get("controller_repair_plan")
        authorization = nested.get("controller_authorized_effect") if isinstance(nested, dict) else None
    if not isinstance(authorization, dict):
        return
    if authorization.get("kind") != "capacity_guard":
        raise RepairError("model_output_invalid", "Controller authorization effect kind is invalid")
    site = parse_site(authorization.get("site"))
    expected_plan_id = authorization.get("plan_id")
    if site is None or not isinstance(expected_plan_id, str):
        raise RepairError("model_output_invalid", "Controller capacity authorization is malformed")
    bound_plan = plans_by_site.get(site)
    if (not isinstance(bound_plan, dict) or expected_plan_id != bound_plan["plan"]["plan_id"]
            or bound_plan["plan"].get("strategy") != "capacity-aware-sink"):
        raise RepairError("model_output_invalid", "Controller authorization plan is not current")
    validate_binding(proposal, bound_plan["plan"])
    edits = proposal.get("edits")
    if not isinstance(edits, list) or len(edits) != 1 \
            or not isinstance(edits[0], dict):
        raise RepairError("model_output_invalid",
                          "Authorized capacity guard requires exactly one edit")
    edit = edits[0]
    if edit.get("expected_hex") != bound_plan["authorization"].get(
            "expected_hex"):
        raise RepairError(
            "model_output_invalid",
            "capacity_guard expected bytes do not match the authorized site")
    effect = edit.get("effect")
    if edit.get("mode") != "wrapper" or edit.get("source") is not None \
            or not isinstance(effect, dict):
        raise RepairError(
            "model_output_invalid",
            "Authorized capacity guard must use edit.effect and omit C source")
    if effect.get("kind") != "capacity_guard":
        raise RepairError("model_output_invalid",
                          "Authorized effect kind must be capacity_guard")
    saved = bound_plan["authorization"]
    for field, record_field in (("argument", "argument_index"), ("max_offset", "max_offset"),
                                ("fallback", "fallback")):
        expected = saved[record_field]
        if any(type(value) is not type(expected) or value != expected
               for value in (effect.get(field), authorization.get(field))):
            raise RepairError(
                "model_output_invalid",
                "capacity_guard argument, max_offset, or fallback does not match controller authorization")
    required = tuple(saved.get(field) for field in ("source_evidence", "argument_evidence",
                                                     "dominance_evidence", "capacity_evidence"))
    if not _cites_required_evidence(edit, effect, required):
        raise RepairError("model_output_invalid",
                          "capacity_guard must cite site, argument, dominance, and capacity evidence")


def validate_inplace_normalization_proposal(
        proposal: dict, feedback: dict, *, max_allowed_bound: int) -> None:
    """Reject a mutable refinement that widens the safety bound."""
    authorization = (
        feedback.get("inplace_normalization")
        if isinstance(feedback, dict) else None)
    if not isinstance(authorization, dict) \
            or authorization.get("authorized") is not True:
        return
    max_bound = authorization.get("max_bound")
    if (type(max_bound) is not int
            or not 1 <= max_bound <= max_allowed_bound):
        raise RepairError(
            "model_output_invalid",
            "In-place normalization authorization has an invalid maximum "
            "bound")
    edits = proposal.get("edits")
    if not isinstance(edits, list) or len(edits) != 1:
        raise RepairError(
            "model_output_invalid",
            "Authorized in-place normalization requires exactly one edit")
    edit = edits[0]
    if not isinstance(edit, dict):
        raise RepairError("model_output_invalid", "Authorized edit must be an object")
    if authorization.get("patch_ir") is True:
        effect = edit.get("effect")
        if edit.get("source") is not None or effect is None:
            raise RepairError(
                "model_output_invalid",
                "Authorized patch-IR normalization must use edit.effect "
                "and omit C source")
        if not isinstance(effect, dict):
            raise RepairError("model_output_invalid",
                              "edit.effect must be an object")
        if effect.get("kind") != "bounded_normalization":
            raise RepairError("model_output_invalid",
                              "Authorized patch-IR effect kind is invalid")
        argument = effect.get("argument")
        authorized_argument = authorization.get("authorized_argument_index")
        if (type(argument) is not int or type(authorized_argument) is not int
                or argument not in range(4) or argument != authorized_argument):
            raise RepairError(
                "model_output_invalid",
                "Structured normalization must target the authorized "
                "request-owned o32 argument")
        max_offset = effect.get("max_offset")
        if (type(max_offset) is not int
                or not 1 <= max_offset <= max_bound):
            raise RepairError(
                "model_output_invalid",
                f"Structured normalization max_offset must be 1..{max_bound}")
        termination = effect.get("termination")
        if type(termination) is not int or termination != 0:
            raise RepairError(
                "model_output_invalid",
                "Structured normalization termination must be NUL")
        if effect.get("fallback") != "call_original":
            raise RepairError(
                "model_output_invalid",
                "Structured normalization must call the original target")
        required_evidence = (
            authorization.get("evidence"),
            authorization.get("argument_evidence"),
            authorization.get("capacity_evidence"),
        )
        if not _cites_required_evidence(edit, effect, required_evidence):
            raise RepairError(
                "model_output_invalid",
                "Structured normalization must cite the authorized "
                "site and request-argument evidence")
        contract = edit.get("contract", {})
        if not isinstance(contract, dict):
            contract = {}
        for field in ("bounds", "preserve", "invalid"):
            if not isinstance(contract.get(field), str) \
                    or not contract[field].strip():
                raise RepairError(
                    "model_output_invalid",
                    f"contract.{field} must explain the structured "
                    "normalization contract")
        return
    contract = edit.get("contract", {})
    if not isinstance(contract, dict):
        contract = {}
    bounds = contract.get("bounds", "")
    if not isinstance(bounds, str) or str(max_bound) not in bounds:
        raise RepairError(
            "model_output_invalid",
            "contract.bounds must name the request-owned argument, its "
            "write offset/value, and the authorized maximum bound "
            f"({max_bound} bytes)")
    for field in ("preserve", "invalid"):
        if not isinstance(contract.get(field), str) or not contract[field].strip():
            raise RepairError(
                "model_output_invalid",
                f"contract.{field} must explain the authorized mutation "
                "and the required normal-control behavior")
    source = edit.get("source", "")
    if not isinstance(source, str):
        raise RepairError(
            "model_output_invalid", "In-place wrapper source is required")
    # The scan may examine max_bound + 1 bytes because the authorized
    # terminating write occupies one byte; allow the terminal comparison
    # without widening the write.
    literals = {
        int(token, 0) for token in re.findall(
        r"(?<![A-Za-z0-9_])(?:0[xX][0-9a-fA-F]+|[0-9]+)", source)
    }
    literals.discard(max_bound + 1)
    if any(value > max_bound for value in literals):
        raise RepairError(
            "model_output_invalid",
            f"In-place wrapper constants must not exceed {max_bound}")
    # Comparisons are not writes; remove ==/!= before detecting the one
    # assignment permitted by this contract.
    assignments = re.sub(r"==|!=", " ", source)
    signature = re.search(r"repair_entry\s*\(([^)]*)\)", source, re.DOTALL)
    parameters = signature.group(1).split(",") if signature is not None else []
    parameter_names = [tokens[-1] for parameter in parameters
                       if (tokens := re.findall(r"[A-Za-z_][A-Za-z0-9_]*", parameter))]
    writes = re.findall(
        r"(\w+)\s*\[\s*([^\]]+)\s*\]\s*=\s*([^;]+)\s*;",
        assignments)
    if len(writes) != 1:
        pointer_writes = re.findall(
            r"\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+)\s*;",
            assignments)
        if len(pointer_writes) == 1:
            alias_name, pointer_value = pointer_writes[0]
            for parameter_name in parameter_names:
                if alias_name == parameter_name:
                    writes = [(alias_name, "0", pointer_value)]
                    break
                derivation = re.search(
                    rf"\b{re.escape(alias_name)}\s*=\s*"
                    rf"{re.escape(parameter_name)}\s*\+\s*(\d+)\s*;",
                    source)
                if derivation is not None:
                    writes = [(parameter_name, derivation.group(1),
                               pointer_value)]
                    break
    if len(writes) != 1:
        raise RepairError(
            "model_output_invalid",
            "In-place wrapper must contain exactly one array write; "
            "pointer writes are accepted only for a named parameter or "
            "parameter-plus-constant alias")
    pointer_name, index_text, value_text = writes[0]
    for parameter_name in parameter_names:
        derivation = re.search(
            rf"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;]*"
            rf"\b{re.escape(parameter_name)}\b",
            source)
        if derivation is not None and derivation.group(1) == pointer_name:
            pointer_name = parameter_name
            break
    try:
        write_value = int(value_text.strip().rstrip("uUlL"), 0)
    except ValueError as exc:
        raise RepairError("model_output_invalid",
                          "In-place wrapper needs a constant terminating byte") from exc
    try:
        write_offset = int(index_text.strip(), 0)
    except ValueError as exc:
        index_name = index_text.strip()
        scan_bound = re.search(
            rf"\b{re.escape(index_name)}\s*<\s*(\d+)\s*;",
            source)
        if scan_bound is None:
            raise RepairError(
                "model_output_invalid",
                "A variable write offset must be bounded by its scan "
                "loop") from exc
        # A terminating write after the loop can use the terminal index.
        write_offset = int(scan_bound.group(1))
    if not 0 <= write_offset <= max_bound:
        raise RepairError(
            "model_output_invalid",
            f"In-place wrapper write offset must be within 0..{max_bound}")
    if write_value < 0 or write_value > 0xff:
        raise RepairError(
            "model_output_invalid",
            "In-place wrapper may write only one 8-bit terminating value")
    if pointer_name not in parameter_names:
        raise RepairError(
            "model_output_invalid",
            "In-place wrapper must write through a named repair_entry "
            "parameter, not a derived or unrelated pointer")
    memory_writes = re.findall(
        r"(?:\b\w+\s*\[[^]]+\]|\*\s*\w+)\s*=(?!=)", source)
    if len(memory_writes) != 1:
        raise RepairError(
            "model_output_invalid",
            "In-place wrapper must contain exactly one assignment: "
            "the authorized NUL write")
