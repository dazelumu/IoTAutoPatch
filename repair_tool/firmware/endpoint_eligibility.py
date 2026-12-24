"""Pre-model authorization and controller-derived parameters for managed endpoints."""
from __future__ import annotations

from .managed_primitives import normalize_primitive_params
from .v3_contracts import EligibilityDecision, FrozenEndpointManifest, VerifiedSiteEvidence

_GUARDS = {
    "strcpy": "bof_strcpy_guard",
    "strcat": "bof_strcat_guard",
    "memcpy": "bof_memcpy_guard",
    "sprintf": "bof_sprintf_str_guard",
    "sscanf": "bof_sscanf_delim_guard",
}
_LEAF = "bof_bounded_copy_leaf"
_TIER1 = "ci_tier1_allowlist"
_TIER2 = "ci_tier2_posix_quote"


def controller_params(ev: VerifiedSiteEvidence, primitive_id: str) -> dict:
    """Derive the only accepted parameter set for an eligible site and primitive."""
    if primitive_id in (_TIER1, _TIER2):
        params = dict(arg_idx=ev.command_arg_idx, prefix=ev.template_prefix, suffix=ev.template_suffix,
                      forbid_leading_dash=ev.forbid_leading_dash)
        if primitive_id == _TIER1:
            params.update(grammar=ev.allowed_grammar, allow_empty=ev.allow_empty_verified)
            if ev.allowed_grammar == "enum":
                params["enum_values"] = ev.verified_enum_values
        else:
            params.update(buffer_capacity_bytes=ev.writable_buffer_capacity_bytes,
                          quoting_context=ev.quoting_context)
    else:
        params = dict(n_obj=ev.verified_n_obj)
        for key, value in (("src_arg", ev.src_arg_idx), ("dst_arg", ev.dst_arg_idx),
                           ("len_arg", ev.len_arg_idx), ("delim_byte", ev.delim_byte),
                           ("eq_byte", ev.eq_byte), ("skip_to_eq", ev.skip_to_eq)):
            if value is not None:
                params[key] = value
        if primitive_id == "bof_sprintf_str_guard":
            params["fixed_literal_bytes"] = ev.fixed_format_literal_bytes
    return normalize_primitive_params(primitive_id, params)


def _compatible(ev):
    # Both native trampolines return zero on rejection. None supplies no proof.
    reject = ev.rejection_path_safe and ev.rejection_return_value == 0
    if ev.vuln_class == "buffer_overflow":
        if (ev.callee not in _GUARDS or ev.verified_n_obj is None
                or not ev.capacity_evidence_kind or not ev.subobject_verified
                or not ev.no_adjacent_field_aliasing or not ev.source_readable_verified):
            return ()
        if ev.callee in ("sprintf", "sscanf") and not ev.format_single_str_verified:
            return ()
        allowed = [_GUARDS[ev.callee]] if reject else []
        if ev.callee == "strcpy" and ev.bounded_truncation_contract_verified:
            allowed.append(_LEAF)
        return tuple(allowed)
    if (ev.vuln_class != "command_injection"
            or not (ev.callee in ("system", "popen") or ev.command_exec_callee_verified)
            or not reject or not ev.fixed_template_verified or not ev.single_operand_slot
            or not ev.final_representation_verified or not ev.deployed_utility
            or not ev.operand_role_safe or ev.template_suffix is None or not ev.template_prefix):
        return ()
    if ev.command_tier == "tier1":
        return (_TIER1,)
    if ev.command_tier == "tier2" and ev.standalone_literal_operand:
        return (_TIER2,)
    return ()


def evaluate_endpoint_eligibility(manifest: FrozenEndpointManifest) -> EligibilityDecision:
    """Authorize only endpoints whose every required site has a proven repair."""
    allowed, reasons = {}, []
    for site in manifest.required_sites:
        ev = manifest.evidence_by_site.get(site)
        if ev is None:
            reasons.append(f"{site:#x} lacks controller evidence")
            continue
        choices = _compatible(ev)
        if not choices:
            reasons.append(f"{site:#x} lacks a verified contract for {ev.callee}")
            continue
        try:
            for name in choices:
                controller_params(ev, name)
        except ValueError:
            reasons.append(f"{site:#x} lacks valid controller parameters")
            continue
        allowed[site] = choices
    return EligibilityDecision(not reasons, "UNSUPPORTED" if reasons else "ELIGIBLE",
                               tuple(reasons), {} if reasons else allowed, manifest.manifest_sha256)
