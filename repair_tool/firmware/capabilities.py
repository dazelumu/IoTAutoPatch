"""Shared capability-report declaration matching for closed registries."""
from __future__ import annotations

from collections.abc import Iterable

from ..errors import RepairError


def matches_declaration(value: object, declared: object) -> bool:
    """Compare JSON types as well as values, including nested booleans and limits."""
    if isinstance(declared, dict):
        return (isinstance(value, dict) and value.keys() == declared.keys()
                and all(matches_declaration(value[k], item)
                        for k, item in declared.items()))
    if isinstance(declared, list):
        return (isinstance(value, list) and len(value) == len(declared)
                and all(matches_declaration(a, b)
                        for a, b in zip(value, declared)))
    return type(value) is type(declared) and value == declared


def validate_capability_declaration(
        report: dict, expected: dict, *,
        schema: str, kind: str, name: object) -> dict:
    """Validate a capability report against one expected registry declaration.

    Raises:
        RepairError: The report schema or declared fields do not match.
    """
    if not isinstance(report, dict) or report.get("schema") != schema:
        raise RepairError("preparation_failed", f"Expected {schema}")
    if not matches_declaration(report, expected):
        raise RepairError("preparation_failed", f"{kind} capability mismatch: {name}")
    return report


def validate_any_capability_declaration(
        report: dict, expected_reports: Iterable[dict], *,
        schema: str, kind: str, name: object) -> dict:
    """Validate a capability report against any declaration in a closed set.

    Raises:
        RepairError: The report schema is wrong or no declaration matches.
    """
    if not isinstance(report, dict) or report.get("schema") != schema:
        raise RepairError("preparation_failed", f"Expected {schema}")
    if any(matches_declaration(report, expected) for expected in expected_reports):
        return report
    raise RepairError("preparation_failed", f"{kind} capability mismatch: {name!r}")
