"""Bind documented handler inputs and calling contexts to regression cases."""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .verification_records import VerificationRecord, as_record, require_text

if TYPE_CHECKING:
    from .ep_suite import CaseSpec

VALID_ROLES = frozenset({"valid_typical", "valid_boundary", "valid_sibling"})
INVALID_ROLES = frozenset({"invalid_repro", "invalid_variant"})


def _check_ids(ids: tuple[str, ...], field: str) -> None:
    if len(set(ids)) != len(ids):
        raise ValueError(f"Duplicate case ID in {field}")


@dataclass(frozen=True, slots=True)
class ParameterObligation(VerificationRecord):
    """Positive and negative coverage for one user-controlled field."""

    name: str
    valid_cases: tuple[str, ...]
    invalid_cases: tuple[str, ...] = ()
    invalid_inapplicable_reason: str = ""

    def __post_init__(self) -> None:
        require_text(self.name, "parameter name")
        for field in ("valid_cases", "invalid_cases"):
            self._strings(field)
            _check_ids(getattr(self, field), field)
        if not isinstance(self.invalid_inapplicable_reason, str):
            raise ValueError("Expected a string invalid_inapplicable_reason")


@dataclass(frozen=True, slots=True)
class CallingContextObligation(VerificationRecord):
    """Normal cases exercising one shared-sink calling context."""

    name: str
    valid_cases: tuple[str, ...]

    def __post_init__(self) -> None:
        require_text(self.name, "calling context name")
        self._strings("valid_cases")
        _check_ids(self.valid_cases, "valid_cases")


@dataclass(frozen=True, slots=True)
class HandlerObligations(VerificationRecord):
    """Ordered declarations retained with the frozen case inventory."""

    parameters: tuple[ParameterObligation, ...] = ()
    calling_contexts: tuple[CallingContextObligation, ...] = ()

    def __post_init__(self) -> None:
        for field, cls in (("parameters", ParameterObligation),
                           ("calling_contexts", CallingContextObligation)):
            values = getattr(self, field)
            if not isinstance(values, (tuple, list)):
                raise TypeError(f"{field} must be an array")
            entries = tuple(as_record(item, cls) for item in values)
            if len({item.name for item in entries}) != len(entries):
                raise ValueError(f"Duplicate name in {field}")
            object.__setattr__(self, field, entries)


def parse_handler_obligations(raw: Mapping[str, Any]) -> HandlerObligations:
    """Decode the name-keyed suite literal without resolving its case references."""
    if not isinstance(raw, Mapping) or set(raw) - {"parameters", "calling_contexts"}:
        raise ValueError("Expected HANDLER_OBLIGATIONS with only parameters and calling_contexts")

    def entries(field: str, allowed: set[str]) -> Iterator[dict[str, Any]]:
        group = raw.get(field, {})
        if not isinstance(group, Mapping):
            raise ValueError(f"Expected a {field} dictionary")
        for name, spec in group.items():
            if not isinstance(spec, Mapping):
                raise ValueError(
                    f"Invalid {field} declaration for {name!r}: expected dictionary with keys {sorted(allowed)}"
                )
            unexpected = sorted(set(spec) - allowed)
            if unexpected:
                raise ValueError(
                    f"Invalid {field} declaration for {name!r}: unexpected keys {unexpected} "
                    f"(allowed: {sorted(allowed)})"
                )
            yield {"name": name, "valid_cases": (), **spec}

    try:
        parameters = tuple(ParameterObligation(**row) for row in entries(
            "parameters", {"valid_cases", "invalid_cases", "invalid_inapplicable_reason"}))
        contexts = tuple(CallingContextObligation(**row) for row in entries(
            "calling_contexts", {"valid_cases"}))
    except TypeError as exc:
        raise ValueError(f"Invalid HANDLER_OBLIGATIONS: {exc}") from exc
    if not parameters and not contexts:
        raise ValueError("Empty HANDLER_OBLIGATIONS declaration")
    return HandlerObligations(parameters, contexts)


def validate_handler_obligations(
    obligations: HandlerObligations, cases: Sequence[CaseSpec],
) -> tuple[bool, tuple[str, ...]]:
    """Check each referenced case and require one negative coverage decision per field."""
    issues: list[str] = []
    roles = {case.case_id: case.role for case in cases}
    if not obligations.parameters and not obligations.calling_contexts:
        issues.append("Empty HANDLER_OBLIGATIONS declaration")

    def check(label: str, field: str, ids: tuple[str, ...], expected: frozenset[str]) -> None:
        for case_id in ids:
            if case_id not in roles:
                issues.append(f"{label} {field}: unknown case_id {case_id!r}")
            elif roles[case_id] not in expected:
                issues.append(f"{label} {field}: wrong role {roles[case_id]} for {case_id!r}")

    for item in (*obligations.parameters, *obligations.calling_contexts):
        parameter = isinstance(item, ParameterObligation)
        label = f"Parameter {item.name!r}" if parameter else f"Calling context {item.name!r}"
        if not item.valid_cases:
            issues.append(f"{label} requires valid_cases")
        check(label, "valid_cases", item.valid_cases, VALID_ROLES)
        if isinstance(item, ParameterObligation):
            if bool(item.invalid_cases) == bool(item.invalid_inapplicable_reason.strip()):
                issues.append(f"{label} requires exactly one of invalid_cases or invalid_inapplicable_reason")
            check(label, "invalid_cases", item.invalid_cases, INVALID_ROLES)
    return not issues, tuple(issues)
