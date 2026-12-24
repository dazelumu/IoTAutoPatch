"""Controller-only eligibility and exact endpoint-wide managed proposal admission."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

from .endpoint_coverage import GenerationPolicy, MatchedPairPlan
from .endpoint_eligibility import controller_params, evaluate_endpoint_eligibility
from .managed_primitives import (EmittedPrimitive, emit_managed_primitive,
                                 normalize_primitive_params)
from .v3_contracts import EligibilityDecision, FrozenEndpointManifest

_FORBIDDEN = frozenset(("source", "c_source", "raw_c", "asm", "assembly",
                        "blacklist", "deny_list", "metachar_blacklist"))


@dataclass(frozen=True, slots=True)
class GateDecision:
    """Admit a generation scope atomically. Failures never carry executable edits."""

    admitted: bool
    status: Literal["ELIGIBLE", "UNSUPPORTED"]
    fail_tag: Literal["FAIL_EVIDENCE", "FAIL_COVERAGE"] | None
    reasons: tuple[str, ...]
    manifest_sha256: str
    primitives_by_site: Mapping[int, EmittedPrimitive]
    generation_policy: GenerationPolicy = "multi_site"
    covers_full_manifest: bool = True

    def __post_init__(self):
        object.__setattr__(self, "primitives_by_site",
                           MappingProxyType(dict(self.primitives_by_site)))

    def implant_edits(self, manifest: FrozenEndpointManifest) -> list[dict]:
        """Materialize native implant edits with site bytes from the same snapshot."""
        if not self.admitted or manifest.manifest_sha256 != self.manifest_sha256:
            raise ValueError("no admission for this manifest")
        sites = self.primitives_by_site.keys()
        required = set(manifest.required_sites)
        if self.generation_policy == "single_site_baseline":
            if len(sites) != 1 or not sites <= required:
                raise ValueError("invalid baseline admission")
        elif self.generation_policy != "multi_site" or sites != required:
            raise ValueError("invalid endpoint admission")
        return [{"site": site, "expected_hex": manifest.evidence_by_site[site].expected_hex,
                 "evidence": [manifest.evidence_by_site[site].evidence_id],
                 "mode": self.primitives_by_site[site].mode,
                 "source": self.primitives_by_site[site].source}
                for site in manifest.required_sites if site in sites]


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
    if eligibility.eligible and eligibility != evaluate_endpoint_eligibility(manifest):
        return GateDecision(False, "ELIGIBLE", "FAIL_EVIDENCE",
                            ("stale or inconsistent eligibility decision",),
                            manifest.manifest_sha256, {}, covers_full_manifest=False)
    return _admit(proposal, manifest, eligibility, manifest.required_sites, "multi_site")


def admit_single_site_baseline_spec(proposal: dict, *, plan: MatchedPairPlan) -> GateDecision:
    """Authorize only the declared primary using the entire endpoint's eligibility."""
    return admit_matched_spec(proposal, plan=plan, generation_policy="single_site_baseline")


def admit_matched_spec(proposal: dict, *, plan: MatchedPairPlan,
                       generation_policy: GenerationPolicy) -> GateDecision:
    """Reuse the authorization derived at plan construction for every paired attempt."""
    if type(plan) is not MatchedPairPlan:
        raise ValueError("expected a matched pair plan")
    return _admit(proposal, plan.manifest, plan.eligibility,
                  plan.generation_sites(generation_policy), generation_policy)


def _admit(proposal, manifest, eligibility, generation_sites, policy):
    digest = manifest.manifest_sha256
    if not eligibility.eligible:
        return GateDecision(False, "UNSUPPORTED", None, eligibility.reasons, digest, {}, policy, False)

    def fail(reason, tag="FAIL_EVIDENCE"):
        return GateDecision(False, "ELIGIBLE", tag, (reason,), digest, {}, policy, False)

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
    if selected.keys() != set(generation_sites):
        return fail("proposal does not match generation sites", "FAIL_COVERAGE")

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
    primitives = {site: emit_managed_primitive(*approved[site]) for site in generation_sites}
    return GateDecision(True, "ELIGIBLE", None, (), digest, primitives, policy,
                        generation_sites == manifest.required_sites)
