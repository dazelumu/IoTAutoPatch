"""Freeze controller-selected ELF call sites and judge both RQ2 arms against one scope."""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Literal

from ..arch.registry import backend_for_target_bytes
from .endpoint_eligibility import evaluate_endpoint_eligibility
from .v3_contracts import (EligibilityDecision, FrozenEndpointManifest, VerifiedSiteEvidence,
                           is_site_vaddr, validate_sha256)

GenerationPolicy = Literal["multi_site", "single_site_baseline"]
_POLICIES = ("multi_site", "single_site_baseline")


def _check_keys(cls, raw):
    if type(raw) is not dict or set(raw) != {f.name for f in fields(cls)}:
        raise ValueError(f"invalid {cls.__name__} fields")


@dataclass(frozen=True, slots=True)
class EndpointCoverageVerdict:
    """Full endpoint coverage, including differences and patch record discrepancies."""

    passed: bool
    fail_tag: Literal["FAIL_COVERAGE"] | None
    manifest_sha256: str
    required_sites: tuple[int, ...]
    implanted_sites: tuple[int, ...]
    missing_sites: tuple[int, ...]
    unauthorized_sites: tuple[int, ...]
    reasons: tuple[str, ...]

    def __post_init__(self):
        validate_sha256(self.manifest_sha256, "manifest_sha256")
        for name in ("required_sites", "implanted_sites", "missing_sites", "unauthorized_sites"):
            sites = getattr(self, name)
            if (type(sites) not in (list, tuple) or not all(map(is_site_vaddr, sites))
                    or len(set(sites)) != len(sites)):
                raise ValueError(f"invalid {name}")
            object.__setattr__(self, name, tuple(sites))
        if (type(self.reasons) not in (list, tuple)
                or any(type(r) is not str or not r.strip() or "\0" in r for r in self.reasons)):
            raise ValueError("invalid reasons")
        object.__setattr__(self, "reasons", tuple(self.reasons))
        required, actual = set(self.required_sites), set(self.implanted_sites)
        if (not required or set(self.missing_sites) != required - actual
                or set(self.unauthorized_sites) != actual - required):
            raise ValueError("inconsistent coverage differences")
        if type(self.passed) is not bool or self.passed == bool(self.reasons):
            raise ValueError("inconsistent coverage status")
        if self.passed:
            if required != actual or self.fail_tag is not None:
                raise ValueError("inconsistent coverage pass")
        elif type(self.fail_tag) is not str or self.fail_tag != "FAIL_COVERAGE":
            raise ValueError("invalid fail_tag")

    def to_dict(self) -> dict:
        """Return detached JSON arrays for the site sets and diagnostic messages."""
        return dict(passed=self.passed, fail_tag=self.fail_tag, manifest_sha256=self.manifest_sha256,
                    required_sites=list(self.required_sites), implanted_sites=list(self.implanted_sites),
                    missing_sites=list(self.missing_sites), unauthorized_sites=list(self.unauthorized_sites),
                    reasons=list(self.reasons))

    @classmethod
    def from_dict(cls, raw: dict) -> EndpointCoverageVerdict:
        """Check the complete serialized verdict, including its set differences."""
        _check_keys(cls, raw)
        return cls(**raw)


@dataclass(frozen=True, slots=True)
class MatchedPairPlan:
    """Derive eligibility once from the full manifest before either arm can run."""

    manifest: FrozenEndpointManifest
    primary_site: int
    arm_policies: tuple[GenerationPolicy, ...] = _POLICIES
    eligibility: EligibilityDecision = field(init=False)

    def __post_init__(self):
        if type(self.manifest) is not FrozenEndpointManifest:
            raise ValueError("invalid manifest")
        if not is_site_vaddr(self.primary_site) or self.primary_site not in self.manifest.required_sites:
            raise ValueError("primary_site must be explicitly listed in required_sites")
        if (type(self.arm_policies) not in (tuple, list)
                or any(type(p) is not str for p in self.arm_policies)
                or tuple(self.arm_policies) != _POLICIES):
            raise ValueError("invalid arm_policies")
        object.__setattr__(self, "arm_policies", _POLICIES)
        object.__setattr__(self, "eligibility", evaluate_endpoint_eligibility(self.manifest))

    def generation_sites(self, policy: GenerationPolicy) -> tuple[int, ...]:
        """Restrict only the prompt and the edits permitted by admission."""
        if type(policy) is not str or policy not in self.arm_policies:
            raise ValueError("invalid generation policy")
        return (self.primary_site,) if policy == "single_site_baseline" else self.manifest.required_sites

    def to_dict(self) -> dict:
        """Export one detached snapshot and decision for both policies."""
        return dict(manifest=self.manifest.to_dict(), eligibility=self.eligibility.to_dict(),
                    primary_site=self.primary_site, arm_policies=list(self.arm_policies))

    @classmethod
    def from_dict(cls, raw: dict) -> MatchedPairPlan:
        """Reauthorize the stored manifest and reject any altered eligibility."""
        _check_keys(cls, raw)
        try:
            plan = cls(FrozenEndpointManifest.from_dict(raw["manifest"]), raw["primary_site"],
                       raw["arm_policies"])
            stored = EligibilityDecision.from_dict(raw["eligibility"])
        except TypeError as exc:
            raise ValueError("invalid matched plan") from exc
        if stored != plan.eligibility:
            raise ValueError("inconsistent eligibility")
        return plan


def build_matched_rq2_plan(manifest: FrozenEndpointManifest, *, primary_site: int) -> MatchedPairPlan:
    """Freeze a paired experiment with an explicit primary and full endpoint eligibility."""
    return MatchedPairPlan(manifest=manifest, primary_site=primary_site)


def bind_binary_site_evidence(
    target_binary: Path, site_specs: Sequence[Mapping],
) -> tuple[str, str, dict[int, VerifiedSiteEvidence]]:
    """Return binary SHA-256, architecture and verified evidence in controller order.

    Each flat controller spec supplies site_vaddr, callee, vuln_class and any
    independently established semantic facts from VerifiedSiteEvidence. The ELF
    supplies the call identity and bytes. Provenance is always generated here.
    """
    data = target_binary.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    backend = backend_for_target_bytes(data)
    evidence = {}
    ids = set()
    with backend.analyze_elf(target_binary) as analysis:
        if analysis.data != data:
            raise ValueError("target changed during ELF analysis")
        for spec in site_specs:
            if not isinstance(spec, Mapping):
                raise ValueError("expected a site specification")
            record = dict(spec)
            site = record.get("site_vaddr")
            if not is_site_vaddr(site) or site in evidence:
                raise ValueError("invalid or duplicate site_vaddr")
            span = analysis.indirect_call_at(site)
            if span.get("redirectable") is not True or span.get("vaddr") != site:
                raise ValueError(f"{site:#x} is not redirectable")
            callee = span.get("callee")
            if not callee or record.get("callee") != callee:
                raise ValueError(f"{site:#x} unresolved or mismatched callee")
            for key, value in (("architecture", backend.name), ("expected_hex", span["bytes_hex"])):
                if record.get(key, value) != value:
                    raise ValueError(f"{site:#x} mismatched {key}")
                record[key] = value
            provenance = f"elf:{digest}:{site:#x}:{span['sequence']}"
            record.update(callee=callee, provenance=provenance)
            record.setdefault("evidence_id", provenance)
            try:
                ev = VerifiedSiteEvidence.from_dict(record)
            except TypeError as exc:
                raise ValueError(f"{site:#x} invalid controller evidence") from exc
            if ev.evidence_id in ids:
                raise ValueError("duplicate evidence_id")
            ids.add(ev.evidence_id)
            evidence[site] = ev
    if not evidence:
        raise ValueError("empty site_specs")
    return digest, backend.name, evidence


def freeze_endpoint_manifest(*, case_id: str, endpoint: str, vuln_class: str,
                             firmware_sha256: str, target_binary: Path,
                             site_specs: Sequence[Mapping]) -> FrozenEndpointManifest:
    """Bind the entire ordered site list and observed ELF evidence to one build."""
    specs = []
    for spec in site_specs:
        if not isinstance(spec, Mapping) or spec.get("vuln_class", vuln_class) != vuln_class:
            raise ValueError("invalid site specification or inconsistent vuln_class")
        specs.append({**spec, "vuln_class": vuln_class})
    digest, architecture, evidence = bind_binary_site_evidence(target_binary, specs)
    required = tuple(spec["site_vaddr"] for spec in specs)
    return FrozenEndpointManifest(case_id, endpoint, vuln_class, firmware_sha256, digest,
                                  architecture, required, evidence)


def _check_record(record, manifest, actual, reasons):
    if not isinstance(record, Mapping):
        reasons.append("invalid patch record")
        return
    # The native implanter calls the original binary digest target_sha256.
    keys = {"target_sha256", "binary_sha256"}.intersection(record)
    if not keys or any(record[k] != manifest.binary_sha256 for k in keys):
        reasons.append("patch record target digest mismatch")
    if record.get("manifest_sha256", manifest.manifest_sha256) != manifest.manifest_sha256:
        reasons.append("patch record manifest digest mismatch")
    edits = record.get("edits")
    if type(edits) is not list:
        reasons.append("invalid patch record edits")
        return
    seen = set()
    for edit in edits:
        site = edit.get("site") if isinstance(edit, Mapping) else None
        if not is_site_vaddr(site) or site in seen:
            reasons.append("invalid or duplicate patch record site")
            continue
        seen.add(site)
        ev = manifest.evidence_by_site.get(site)
        if ev is None or edit.get("expected_hex") != ev.expected_hex:
            reasons.append(f"{site:#x} patch record expected_hex disagrees with evidence")
    if seen != actual:
        differences = ", ".join(hex(site) for site in sorted(seen ^ actual))
        reasons.append(f"patch record edits disagree with implanted sites at {differences}")


def evaluate_endpoint_coverage(manifest: FrozenEndpointManifest, implanted_sites: Iterable[int],
                               *, patch_record: Mapping | None = None) -> EndpointCoverageVerdict:
    """Adjudicate actual sites and optional native edit records against every required site."""
    reasons = []
    actual = set()
    for site in implanted_sites:
        if not is_site_vaddr(site) or site in actual:
            reasons.append("invalid or duplicate implanted site")
            continue
        actual.add(site)
    required = set(manifest.required_sites)
    missing = tuple(site for site in manifest.required_sites if site not in actual)
    unauthorized = tuple(sorted(actual - required))
    if missing:
        reasons.append("missing required sites")
    if unauthorized:
        reasons.append("unauthorized implanted sites")
    if patch_record is not None:
        _check_record(patch_record, manifest, actual, reasons)
    return EndpointCoverageVerdict(
        not reasons, "FAIL_COVERAGE" if reasons else None, manifest.manifest_sha256,
        manifest.required_sites, tuple(sorted(actual)), missing, unauthorized, tuple(reasons))
