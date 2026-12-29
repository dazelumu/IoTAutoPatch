"""Immutable evidence snapshots. Only the controller loads these records.

The manifest digest identifies a snapshot for replay and stale-decision checks.
Trust comes from the controller supplying it separately from the model response.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Literal

from ..arch.names import architecture_names

_CLASSES = ("buffer_overflow", "command_injection", "access_control")
_CAPACITY_KINDS = ("subobject_bound", "object_alloc", "memset_bound",
                   "stack_frame_isolated", "format_width_bound")


def _require(ok: bool, field: str) -> None:
    if not ok:
        raise ValueError(f"invalid {field}")


def _text(value, field: str, *, empty=False) -> None:
    _require(type(value) is str and "\0" not in value
             and (empty or bool(value.strip())), field)


def is_site_vaddr(value: object, bits: int = 32, align: int = 4) -> bool:
    """Check a positive instruction address without scalar coercion."""
    return (type(bits) is int and bits in (32, 64)
            and type(align) is int and align > 0 and align & (align - 1) == 0
            and type(value) is int and 0 < value < 1 << bits and value % align == 0)


def validate_site_vaddr(value: object, bits: int = 32, align: int = 4) -> None:
    """Require a site address within the selected word size and instruction alignment."""
    _require(is_site_vaddr(value, bits, align), "site_vaddr")


def validate_sha256(value: object, field: str) -> None:
    """Require a canonical lowercase SHA-256 digest for a named contract field."""
    _require(type(value) is str and re.fullmatch("[a-f0-9]{64}", value), field)


def _identity(obj) -> None:
    _require(type(obj.architecture) is str and obj.architecture in architecture_names(),
             "architecture")
    _require(type(obj.vuln_class) is str and obj.vuln_class in _CLASSES, "vuln_class")


def _sequence(value, field: str) -> tuple:
    _require(type(value) in (tuple, list), field)
    return tuple(value)


def _record(cls, raw) -> dict:
    _require(type(raw) is dict and set(raw) <= {f.name for f in fields(cls)},
             cls.__name__)
    return dict(raw)


def _decode_sites(raw, decode) -> dict:
    _require(type(raw) is dict, "site map")
    result = {}
    for key, value in raw.items():
        if type(key) is str and re.fullmatch("[1-9][0-9]{0,9}", key):
            key = int(key)
        _require(is_site_vaddr(key), "site_vaddr")
        _require(key not in result, "duplicate site")
        result[key] = decode(value)
    return result


@dataclass(frozen=True, slots=True)
class VerifiedSiteEvidence:
    """Controller observations for one call and its exact ABI and operand layout.

    For sprintf, fixed_format_literal_bytes excludes the final NUL. For sscanf,
    format_single_str_verified attests the token layout (by default the first
    '=' through ';' or NUL). Only the controller can attest a command wrapper
    and the argument register containing the final command.
    """

    evidence_id: str
    site_vaddr: int
    expected_hex: str
    callee: str
    architecture: str
    vuln_class: str
    provenance: str
    verified_n_obj: int | None = None
    capacity_evidence_kind: str | None = None
    subobject_verified: bool = False
    no_adjacent_field_aliasing: bool = False
    rejection_path_safe: bool = False
    rejection_return_value: int | None = None
    bounded_truncation_contract_verified: bool = False
    fixed_format_literal_bytes: int | None = None
    format_single_str_verified: bool = False
    source_readable_verified: bool = False
    fixed_template_verified: bool = False
    template_prefix: str | None = None
    template_suffix: str | None = None
    single_operand_slot: bool = False
    final_representation_verified: bool = False
    deployed_utility: str | None = None
    command_tier: str | None = None
    allowed_grammar: str | None = None
    allow_empty_verified: bool = False
    standalone_literal_operand: bool = False
    operand_role_safe: bool = False
    writable_buffer_capacity_bytes: int | None = None
    quoting_context: str | None = None
    forbid_leading_dash: bool = True
    verified_enum_values: tuple[str, ...] = ()
    command_exec_callee_verified: bool = False
    command_arg_idx: int = 0
    src_arg_idx: int | None = None
    dst_arg_idx: int | None = None
    len_arg_idx: int | None = None
    delim_byte: int | None = None
    eq_byte: int | None = None
    skip_to_eq: bool | None = None

    def __post_init__(self):
        _identity(self)
        _require(is_site_vaddr(self.site_vaddr), "site_vaddr")
        for name in ("evidence_id", "callee", "provenance"):
            _text(getattr(self, name), name)
        _require(type(self.expected_hex) is str
                 and re.fullmatch(r"(?:[0-9a-f]{8})+", self.expected_hex), "expected_hex")
        for field in fields(self):
            if type(field.default) is bool:
                _require(type(getattr(self, field.name)) is bool, field.name)
        _require(self.skip_to_eq is None or type(self.skip_to_eq) is bool, "skip_to_eq")
        _require(type(self.command_arg_idx) is int and 0 <= self.command_arg_idx <= 3,
                 "command_arg_idx")
        for name, minimum, maximum in (
            ("src_arg_idx", 0, 3), ("dst_arg_idx", 0, 3), ("len_arg_idx", 0, 3),
            ("delim_byte", 1, 255), ("eq_byte", 1, 255),
            ("verified_n_obj", 1, 65536), ("fixed_format_literal_bytes", 0, 65536),
            ("writable_buffer_capacity_bytes", 1, 0xffffffff),
            ("rejection_return_value", -(1 << 31), 0xffffffff),
        ):
            value = getattr(self, name)
            _require(value is None or type(value) is int and minimum <= value <= maximum, name)
        for name, options in (("capacity_evidence_kind", _CAPACITY_KINDS),
                              ("command_tier", ("tier1", "tier2")),
                              ("quoting_context", ("unquoted", "single_quoted"))):
            value = getattr(self, name)
            _require(value is None or type(value) is str and value in options, name)
        for name in ("template_prefix", "template_suffix", "deployed_utility", "allowed_grammar"):
            value = getattr(self, name)
            if value is not None:
                _text(value, name, empty=name == "template_suffix")
        values = _sequence(self.verified_enum_values, "verified_enum_values")
        for value in values:
            _text(value, "enum member")
        object.__setattr__(self, "verified_enum_values", values)

    def to_dict(self) -> dict:
        """Return a detached JSON-compatible evidence record."""
        return {**{f.name: getattr(self, f.name) for f in fields(self)},
                "verified_enum_values": list(self.verified_enum_values)}

    @classmethod
    def from_dict(cls, raw: dict) -> VerifiedSiteEvidence:
        """Validate a controller-provided record without coercing scalar values."""
        return cls(**_record(cls, raw))


@dataclass(frozen=True, slots=True)
class FrozenEndpointManifest:
    """Bind endpoint scope, build identities and evidence by a canonical digest."""

    case_id: str
    endpoint: str
    vuln_class: str
    firmware_sha256: str
    binary_sha256: str
    architecture: str
    required_sites: tuple[int, ...]
    evidence_by_site: Mapping[int, VerifiedSiteEvidence]
    manifest_sha256: str = ""

    def __post_init__(self):
        _identity(self)
        _text(self.case_id, "case_id")
        _text(self.endpoint, "endpoint")
        validate_sha256(self.firmware_sha256, "firmware_sha256")
        validate_sha256(self.binary_sha256, "binary_sha256")
        sites = _sequence(self.required_sites, "required_sites")
        for site in sites:
            _require(is_site_vaddr(site), "site_vaddr")
        _require(bool(sites) and len(set(sites)) == len(sites), "required_sites")
        _require(isinstance(self.evidence_by_site, Mapping), "evidence_by_site")
        evidence = dict(self.evidence_by_site)
        ids = set()
        for site, ev in evidence.items():
            _require(is_site_vaddr(site), "site_vaddr")
            _require(type(ev) is VerifiedSiteEvidence and ev.site_vaddr == site
                     and ev.architecture == self.architecture and ev.vuln_class == self.vuln_class
                     and ev.evidence_id not in ids, "evidence binding")
            ids.add(ev.evidence_id)
        object.__setattr__(self, "required_sites", sites)
        object.__setattr__(self, "evidence_by_site", MappingProxyType(evidence))
        record = self.to_dict()
        record.pop("manifest_sha256")
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        _require(type(self.manifest_sha256) is str and self.manifest_sha256 in ("", digest),
                 "manifest_sha256")
        object.__setattr__(self, "manifest_sha256", digest)

    def to_dict(self) -> dict:
        """Serialize the snapshot with canonical decimal site keys."""
        return {**{f.name: getattr(self, f.name) for f in fields(self)},
                "required_sites": list(self.required_sites),
                "evidence_by_site": {str(k): v.to_dict() for k, v in self.evidence_by_site.items()}}

    @classmethod
    def from_dict(cls, raw: dict) -> FrozenEndpointManifest:
        """Load a stored snapshot and check its digest before use."""
        data = _record(cls, raw)
        validate_sha256(data.get("manifest_sha256"), "manifest_sha256")
        data["evidence_by_site"] = _decode_sites(data.get("evidence_by_site"),
                                                  VerifiedSiteEvidence.from_dict)
        return cls(**data)


@dataclass(frozen=True, slots=True)
class EligibilityDecision:
    """Immutable pre-model authorization for the entire endpoint."""

    eligible: bool
    status: Literal["ELIGIBLE", "UNSUPPORTED"]
    reasons: tuple[str, ...]
    allowed_primitives_by_site: Mapping[int, tuple[str, ...]]
    manifest_sha256: str

    def __post_init__(self):
        validate_sha256(self.manifest_sha256, "manifest_sha256")
        _require(type(self.eligible) is bool and type(self.status) is str
                 and self.status == ("ELIGIBLE" if self.eligible else "UNSUPPORTED"), "status")
        reasons = _sequence(self.reasons, "reasons")
        for reason in reasons:
            _text(reason, "reason")
        _require(isinstance(self.allowed_primitives_by_site, Mapping), "allowed_primitives_by_site")
        allowed = {}
        for site, ids in self.allowed_primitives_by_site.items():
            _require(is_site_vaddr(site), "site_vaddr")
            ids = _sequence(ids, "primitive ids")
            for name in ids:
                _text(name, "primitive id")
            _require(bool(ids) and len(set(ids)) == len(ids), "primitive ids")
            allowed[site] = ids
        _require(bool(allowed) == self.eligible and bool(reasons) != self.eligible, "eligibility")
        object.__setattr__(self, "reasons", reasons)
        object.__setattr__(self, "allowed_primitives_by_site", MappingProxyType(allowed))

    def to_dict(self) -> dict:
        """Return a detached authorization record for audit logs."""
        return dict(eligible=self.eligible, status=self.status, reasons=list(self.reasons),
                    allowed_primitives_by_site={str(k): list(v) for k, v in
                                                self.allowed_primitives_by_site.items()},
                    manifest_sha256=self.manifest_sha256)

    @classmethod
    def from_dict(cls, raw: dict) -> EligibilityDecision:
        """Read a stored decision, leaving manifest verification to admission."""
        data = _record(cls, raw)
        data["allowed_primitives_by_site"] = _decode_sites(
            data.get("allowed_primitives_by_site"), lambda ids: _sequence(ids, "primitive ids"))
        return cls(**data)
