"""Bounded structured selection over a controller-frozen repair catalog."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..errors import RepairError
from ..model import ModelClient
from ..storage import save_json
from .deterministic_gate import (GateDecision, controller_params, evaluate_endpoint_eligibility,
                                 validate_and_admit_spec)
from .v3_contracts import EligibilityDecision, FrozenEndpointManifest


def _prompt(manifest: FrozenEndpointManifest, eligibility: EligibilityDecision) -> dict:
    sites = []
    for site in manifest.required_sites:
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
    if type(max_attempts) is not int or not 1 <= max_attempts <= 3:
        raise ValueError("max_attempts must be 1..3")
    eligibility = evaluate_endpoint_eligibility(manifest)
    if directory is not None:
        save_json(directory / "eligibility.json", eligibility.to_dict())
    if not eligibility.eligible:
        return validate_and_admit_spec({}, manifest=manifest, eligibility=eligibility)
    if (client is None) == (model_caller is None) or (client and directory is None):
        raise ValueError("supply a client and directory or one model_caller")
    feedback = None
    for attempt in range(1, max_attempts + 1):
        payload = _prompt(manifest, eligibility)
        if feedback:
            payload["feedback"] = feedback
        try:
            if model_caller is not None:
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
        decision = validate_and_admit_spec(response, manifest=manifest, eligibility=eligibility)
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
