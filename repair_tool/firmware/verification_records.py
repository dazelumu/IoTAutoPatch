"""Shared validation and detached JSON conversion for verification records."""
from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import fields
from types import MappingProxyType
from typing import Self


def freeze_json(value):
    """Copy JSON containers into read-only mappings and tuples."""
    if isinstance(value, Mapping):
        if any(type(key) is not str for key in value):
            raise TypeError("JSON keys must be strings")
        return MappingProxyType({k: freeze_json(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze_json(item) for item in value)
    if value is None or type(value) in (str, int, bool):
        return value
    if type(value) is float and math.isfinite(value):
        return value
    raise TypeError("Expected finite JSON data")


def _plain(value):
    if isinstance(value, Mapping):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_plain(v) for v in value]
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return value


def require_text(value, field):
    """Reject blank identifiers and diagnostic messages."""
    if type(value) is not str or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")


def require_bool(value, field):
    """Do not interpret a serialized string or number as a decision."""
    if type(value) is not bool:
        raise TypeError(f"{field} must be a boolean")


def as_record(value, cls):
    """Reconstruct nested JSON objects through their own validation contracts."""
    if type(value) is cls:
        return value
    if not isinstance(value, Mapping):
        raise TypeError(f"Expected {cls.__name__}")
    return cls.from_dict(value)


class VerificationRecord:
    """Serialize frozen verification dataclasses and their nested observations."""

    __slots__ = ()

    def to_dict(self) -> dict:
        """Return a detached JSON tree containing all declared fields."""
        return {field.name: _plain(getattr(self, field.name)) for field in fields(self)}

    @classmethod
    def from_dict(cls, data: Mapping) -> Self:
        """Reconstruct a complete serialized record without coercing scalars."""
        if not isinstance(data, Mapping) or set(data) != {f.name for f in fields(cls)}:
            raise ValueError(f"Invalid {cls.__name__} fields")
        return cls(**data)

    def _strings(self, name, *, inventory=False):
        values = getattr(self, name)
        if not isinstance(values, (list, tuple)):
            raise TypeError(f"{name} must be an array")
        for value in values:
            require_text(value, name)
        if inventory and (not values or len(set(values)) != len(values)):
            raise ValueError(f"{name} must be nonempty and unique")
        object.__setattr__(self, name, tuple(values))

    def _nested(self, name, cls, *, optional=False):
        value = getattr(self, name)
        if value is not None or not optional:
            object.__setattr__(self, name, as_record(value, cls))
