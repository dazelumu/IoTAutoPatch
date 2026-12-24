"""Bounded structured selection over a controller-frozen repair catalog."""
from __future__ import annotations

import time
from collections.abc import Callable
from functools import partial
from pathlib import Path

from ..errors import RepairError
from ..model import ModelClient
from ..storage import save_json
from .deterministic_gate import GateDecision, admit_matched_spec, validate_and_admit_spec
from .endpoint_coverage import MatchedPairPlan, evaluate_endpoint_coverage
from .endpoint_eligibility import controller_params, evaluate_endpoint_eligibility
from .v3_contracts import EligibilityDecision, FrozenEndpointManifest


def _prompt(manifest: FrozenEndpointManifest, eligibility: EligibilityDecision,
            generation_sites: tuple[int, ...]) -> dict:
    sites = []
    for site in generation_sites:
        ev = manifest.evidence_by_site[site]
        choices = []
        for name in eligibility.allowed_primitives_by_site[site]:
            params = controller_params(ev, name)
            if params.get("enum_values") is not None:
                params["enum_values"] = list(params["enum_values"])
            elif "enum_values" in params:
                del params["enum_values"]
            choices.append(dict(primitive_id=name, params=params))
        sites.append(dict(site_vaddr=site, evidence_id=ev.evidence_id,
                          callee=ev.callee, choices=choices))
    return {
        "prompt": ("Return one JSON object with only a sites array. Include each site once. "
                   "Copy site_vaddr and evidence_id, then copy primitive_id and params "
                   "from one listed choice for that site. Do not add or change fields."),
        "vuln_class": manifest.vuln_class, "architecture": manifest.architecture,
        "sites": sites,
    }


def propose_managed_repair(manifest: FrozenEndpointManifest, *,
                           client: ModelClient | None = None, directory: Path | None = None,
                           model_caller: Callable[[dict], dict] | None = None,
                           max_attempts: int = 2, deadline: float | None = None) -> GateDecision:
    """Select managed repairs with a shared client or an injected payload callback.

    Unsupported endpoints never cause a model call. Retry only invalid model
    output. All attempts share the original manifest and absolute deadline.
    """
    _check_attempts(max_attempts)
    eligibility = evaluate_endpoint_eligibility(manifest)
    if directory is not None:
        save_json(directory / "eligibility.json", eligibility.to_dict())
    admit = partial(validate_and_admit_spec, manifest=manifest, eligibility=eligibility)
    return _select(manifest, eligibility, manifest.required_sites, admit, client=client,
                   directory=directory, model_caller=model_caller, max_attempts=max_attempts,
                   deadline=deadline)


def propose_matched_rq2_pair(plan: MatchedPairPlan, *, client: ModelClient | None = None,
                             directory: Path | None = None,
                             model_caller: Callable[[dict], dict] | None = None,
                             max_attempts: int = 2, deadline: float | None = None) -> dict:
    """Return decision, edits and proposed coverage keyed by generation policy.

    Both arms use the same absolute deadline and per-arm attempt limit. Coverage
    here describes emitted edits. Recheck actual implants with their patch record
    after building each candidate.
    """
    _check_attempts(max_attempts)
    if type(plan) is not MatchedPairPlan:
        raise ValueError("expected a matched pair plan")
    if directory is not None:
        save_json(directory / "plan.json", plan.to_dict())
    results = {}
    for policy in plan.arm_policies:
        arm_dir = directory / policy if directory is not None else None
        admit = partial(admit_matched_spec, plan=plan, generation_policy=policy)
        decision = _select(plan.manifest, plan.eligibility, plan.generation_sites(policy), admit,
                           client=client, directory=arm_dir, model_caller=model_caller,
                           max_attempts=max_attempts, deadline=deadline)
        edits = decision.implant_edits(plan.manifest) if decision.admitted else []
        coverage = evaluate_endpoint_coverage(plan.manifest, (edit["site"] for edit in edits))
        results[policy] = dict(decision=decision, edits=edits, coverage=coverage)
        if arm_dir is not None:
            save_json(arm_dir / "proposed_coverage.json", coverage.to_dict())
    return results


def _check_attempts(max_attempts):
    if type(max_attempts) is not int or not 1 <= max_attempts <= 3:
        raise ValueError("max_attempts must be 1..3")


def _select(manifest, eligibility, generation_sites, admit, *, client, directory,
            model_caller, max_attempts, deadline):
    if not eligibility.eligible:
        return admit({})
    if (client is None) == (model_caller is None) or (client and directory is None):
        raise ValueError("supply a client and directory or one model_caller")
    feedback = None
    for attempt in range(1, max_attempts + 1):
        payload = _prompt(manifest, eligibility, generation_sites)
        if feedback:
            payload["feedback"] = feedback
        try:
            if model_caller is not None:
                if deadline is not None and time.monotonic() >= deadline:
                    raise RepairError("infrastructure_failed", "Model deadline exceeded before dispatch")
                response = model_caller(payload)
            else:
                repair = client.cfg["repair"]
                response = client.ask("repair", payload, directory / "model" / str(attempt),
                                      deadline=deadline,
                                      max_output_tokens=repair["firmware_repair_max_output_tokens"],
                                      reasoning_effort=repair["firmware_repair_reasoning_effort"])
        except RepairError as exc:
            if exc.status != "model_output_invalid":
                raise
            response = None
        decision = admit(response)
        if decision.admitted:
            return decision
        feedback = {"fail_tag": decision.fail_tag, "reasons": list(decision.reasons)}
    return decision


def managed_workflow_proposal(workflow, directory: Path, deadline: float | None) -> dict:
    """Bind an independently supplied controller snapshot to the active workflow."""
    manifest = workflow.managed_manifest
    if type(manifest) is not FrozenEndpointManifest:
        raise RepairError("adaptation_required", "Managed repair requires controller evidence")
    if (manifest.binary_sha256 != workflow.ledger_for_target().target_sha
            or manifest.architecture != workflow.architecture_backend.name):
        raise RepairError("integrity_failed", "Managed manifest belongs to another target")
    decision = propose_managed_repair(manifest, client=workflow.model, directory=directory,
                                      deadline=deadline)
    if not decision.admitted:
        status = "adaptation_required" if decision.status == "UNSUPPORTED" else "model_output_invalid"
        raise RepairError(status, ", ".join(decision.reasons))
    return {"edits": decision.implant_edits(manifest), "manifest_sha256": manifest.manifest_sha256}
