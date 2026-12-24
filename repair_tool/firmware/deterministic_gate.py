"""Controller-only eligibility and exact endpoint-wide managed proposal admission."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

from .managed_primitives import (EmittedPrimitive, emit_managed_primitive,
                                 normalize_primitive_params)
from .v3_contracts import EligibilityDecision, FrozenEndpointManifest, VerifiedSiteEvidence

_FORBIDDEN = frozenset(("source", "c_source", "raw_c", "asm", "assembly",
                        "blacklist", "deny_list", "metachar_blacklist"))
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


@dataclass(frozen=True, slots=True)
class GateDecision:
    """All sites are admitted together. Failures never carry executable edits."""

    admitted: bool
    status: Literal["ELIGIBLE", "UNSUPPORTED"]
    fail_tag: Literal["FAIL_EVIDENCE", "FAIL_COVERAGE"] | None
    reasons: tuple[str, ...]
    manifest_sha256: str
    primitives_by_site: Mapping[int, EmittedPrimitive]

    def __post_init__(self):
        object.__setattr__(self, "primitives_by_site",
                           MappingProxyType(dict(self.primitives_by_site)))

    def implant_edits(self, manifest: FrozenEndpointManifest) -> list[dict]:
        """Materialize native implant edits with site bytes from the same snapshot."""
        if not self.admitted or manifest.manifest_sha256 != self.manifest_sha256:
            raise ValueError("no admission for this manifest")
        return [{"site": site, "expected_hex": manifest.evidence_by_site[site].expected_hex,
                 "evidence": [manifest.evidence_by_site[site].evidence_id],
                 "mode": self.primitives_by_site[site].mode,
                 "source": self.primitives_by_site[site].source}
                for site in manifest.required_sites]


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


def _invalid_tree(value, depth=0):
    # The deepest legal value is an enum string. Bound recursion for malformed input.
    if depth > 5:
        return True
    if type(value) is dict:
        return any(type(k) is not str or k.lower() in _FORBIDDEN
                   or _invalid_tree(v, depth + 1) for k, v in value.items())
    if type(value) is list:
        return any(_invalid_tree(v, depth + 1) for v in value)
    return value is not None and type(value) not in (bool, int, str)


def validate_and_admit_spec(proposal: dict, *, manifest: FrozenEndpointManifest,
                            eligibility: EligibilityDecision) -> GateDecision:
    """Validate one JSON sites array against independent, pre-model evidence."""
    digest = manifest.manifest_sha256
    if not eligibility.eligible:
        return GateDecision(False, "UNSUPPORTED", None, eligibility.reasons, digest, {})

    def fail(reason, tag="FAIL_EVIDENCE"):
        return GateDecision(False, "ELIGIBLE", tag, (reason,), digest, {})

    if eligibility != evaluate_endpoint_eligibility(manifest):
        return fail("stale or inconsistent eligibility decision")
    if (type(proposal) is not dict or _invalid_tree(proposal)
            or set(proposal) - {"sites", "manifest_sha256"}
            or proposal.get("manifest_sha256", digest) != digest
            or type(proposal.get("sites")) is not list):
        return fail("expected a closed managed sites proposal")
    selected = {}
    for item in proposal["sites"]:
        if type(item) is not dict or set(item) != {
                "site_vaddr", "evidence_id", "primitive_id", "params"}:
            return fail("unexpected site fields")
        site = item["site_vaddr"]
        if (type(site) is not int or site in selected
                or site not in eligibility.allowed_primitives_by_site):
            return fail("duplicate or unauthorized site")
        selected[site] = item
    if selected.keys() != set(manifest.required_sites):
        return fail("missing required site", "FAIL_COVERAGE")

    approved = {}
    for site, item in selected.items():
        ev = manifest.evidence_by_site[site]
        name = item["primitive_id"]
        if (item["evidence_id"] != ev.evidence_id
                or name not in eligibility.allowed_primitives_by_site[site]
                or type(item["params"]) is not dict):
            return fail(f"{site:#x} incompatible evidence or primitive")
        expected = controller_params(ev, name)
        try:
            claimed = normalize_primitive_params(name, item["params"])
        except ValueError:
            return fail(f"{site:#x} invalid parameters")
        if claimed != expected:
            return fail(f"{site:#x} parameters disagree with controller evidence")
        approved[site] = (name, expected)
    # No model-owned object or code survives this boundary.
    return GateDecision(True, "ELIGIBLE", None, (), digest, {
        site: emit_managed_primitive(*approved[site]) for site in manifest.required_sites})
