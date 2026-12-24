"""Immutable runtime evidence with a single JSON representation for each record."""
from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Literal, Self

PersistenceScope = Literal["persistent_disk", "volatile_tmpfs", "unknown"]


def _plain(value):
    if isinstance(value, _Record):
        return value.to_dict()
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return list(value)
    return value


class _Record:
    """Convert records to detached JSON data and reconstruct validated records."""

    __slots__ = ()

    def to_dict(self) -> dict:
        """Return a mutable JSON tree with exactly the declared fields."""
        return {f.name: _plain(getattr(self, f.name)) for f in fields(self)}

    @classmethod
    def from_dict(cls, data: Mapping) -> Self:
        """Reject unexpected or missing fields, including in nested records."""
        return cls(**data)

    def _flags(self, *names: str) -> None:
        for name in names:
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be a boolean")

    def _strings(self, *names: str) -> None:
        for name in names:
            if type(getattr(self, name)) is not str:
                raise TypeError(f"{name} must be a string")

    def _freeze_names(self, name: str) -> None:
        values = getattr(self, name)
        if not isinstance(values, (list, tuple)) or any(
                type(value) is not str or not value for value in values):
            raise TypeError(f"{name} must contain nonempty strings")
        object.__setattr__(self, name, tuple(values))


def _size(value: int) -> None:
    if type(value) is not int or value < 0:
        raise ValueError("Expected a nonnegative byte or item count")


def _mapping(data: Mapping) -> Mapping:
    if not isinstance(data, Mapping) or any(
            type(key) is not str or not key for key in data):
        raise TypeError("Expected a mapping with nonempty string keys")
    return data


@dataclass(frozen=True, slots=True)
class HttpObservation(_Record):
    """HTTP exchange metadata, body length in bytes and decoded response text."""

    method: str
    path: str
    port: int
    http_status: int | None
    body_bytes: int
    body_text: str
    headers: Mapping[str, str]
    receive: str
    transport_ok: bool
    timed_out: bool
    duration_ms: float
    protocol: str

    def __post_init__(self) -> None:
        self._strings("method", "path", "body_text", "receive", "protocol")
        self._flags("transport_ok", "timed_out")
        _size(self.body_bytes)
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Invalid port")
        if self.http_status is not None and (
                type(self.http_status) is not int or not 100 <= self.http_status <= 599):
            raise ValueError("Invalid HTTP status")
        if (type(self.duration_ms) not in (float, int)
                or not math.isfinite(self.duration_ms) or self.duration_ms < 0):
            raise ValueError("Invalid duration")
        headers = dict(_mapping(self.headers))
        if any(type(value) is not str for value in headers.values()):
            raise TypeError("Expected string header values")
        object.__setattr__(self, "headers", MappingProxyType(headers))


@dataclass(frozen=True, slots=True)
class MarkerObservation(_Record):
    """Record only inspected paths, keeping unavailable distinct from absent."""

    available: bool
    complete: bool
    any_present: bool
    markers: Mapping[str, Mapping[str, bool | int | None]]

    def __post_init__(self) -> None:
        self._flags("available", "complete", "any_present")
        markers = {}
        for path, entry in _mapping(self.markers).items():
            if set(_mapping(entry)) != {"present", "size"} or type(entry["present"]) is not bool:
                raise ValueError("Invalid marker entry")
            if entry["size"] is not None:
                _size(entry["size"])
                if not entry["present"]:
                    raise ValueError("Absent marker cannot have a size")
            markers[path] = MappingProxyType(dict(entry))
        if not self.available and (self.complete or markers):
            raise ValueError("Unavailable marker evidence")
        if self.any_present != any(entry["present"] for entry in markers.values()):
            raise ValueError("Inconsistent marker summary")
        object.__setattr__(self, "markers", MappingProxyType(markers))


@dataclass(frozen=True, slots=True)
class NvramEntry(_Record):
    """A byte count and an algorithm-qualified digest, without value data."""

    size: int
    digest_alg: Literal["sha256", "md5"]
    digest: str

    def __post_init__(self) -> None:
        _size(self.size)
        self._strings("digest_alg", "digest")
        length = {"md5": 32, "sha256": 64}.get(self.digest_alg)
        if length != len(self.digest) or not re.fullmatch(r"[a-fA-F0-9]+", self.digest):
            raise ValueError("Invalid NVRAM digest or algorithm")
        object.__setattr__(self, "digest", self.digest.lower())


def _scope(value: str) -> None:
    if type(value) is not str or value not in ("unknown", "persistent_disk", "volatile_tmpfs"):
        raise ValueError("Invalid persistence scope")


def _mount_scope(mount: str) -> PersistenceScope:
    if mount == "tmpfs":
        return "volatile_tmpfs"
    if mount in ("disk", "ext2", "ext3", "ext4", "xfs", "btrfs"):
        return "persistent_disk"
    return "unknown"


@dataclass(frozen=True, slots=True)
class NvramSnapshot(_Record):
    """One collection of NVRAM and override metadata with completeness evidence."""

    available: bool
    complete: bool
    mount_type: str
    persistence_scope: PersistenceScope
    is_volatile_tmpfs: bool
    keys: Mapping[str, NvramEntry]
    override_keys: Mapping[str, NvramEntry]

    def __post_init__(self) -> None:
        self._flags("available", "complete", "is_volatile_tmpfs")
        self._strings("mount_type")
        _scope(self.persistence_scope)
        if self.complete and not self.available:
            raise ValueError("Unavailable snapshot cannot be complete")
        known_scope = _mount_scope(self.mount_type.lower())
        if known_scope != "unknown" and self.persistence_scope != known_scope:
            raise ValueError("Persistence scope contradicts mount type")
        if self.is_volatile_tmpfs != (self.persistence_scope == "volatile_tmpfs"):
            raise ValueError("Inconsistent persistence flags")
        for name in ("keys", "override_keys"):
            entries = {
                key: value if type(value) is NvramEntry else NvramEntry.from_dict(value)
                for key, value in _mapping(getattr(self, name)).items()
            }
            object.__setattr__(self, name, MappingProxyType(entries))


@dataclass(frozen=True, slots=True)
class NvramDiff(_Record):
    """Changes in both namespaces, serialized as ordered lists of key names."""

    comparable: bool
    incomparable_reason: str | None
    has_changes: bool
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[str, ...]
    override_added: tuple[str, ...]
    override_removed: tuple[str, ...]
    override_changed: tuple[str, ...]
    unchanged_count: int
    persistence_scope_before: PersistenceScope
    persistence_scope_after: PersistenceScope

    def __post_init__(self) -> None:
        self._flags("comparable", "has_changes")
        _size(self.unchanged_count)
        _scope(self.persistence_scope_before)
        _scope(self.persistence_scope_after)
        groups = ("added", "removed", "changed", "override_added", "override_removed",
                  "override_changed")
        for group in groups:
            self._freeze_names(group)
        if self.has_changes != any(getattr(self, group) for group in groups):
            raise ValueError("Inconsistent change summary")
        if self.comparable:
            if self.incomparable_reason is not None:
                raise ValueError("Unexpected comparison failure")
        elif (type(self.incomparable_reason) is not str or not self.incomparable_reason.strip()
              or self.has_changes or self.unchanged_count):
            raise ValueError("Inconsistent comparison failure")


@dataclass(frozen=True, slots=True)
class ServiceLivenessObservation(_Record):
    """Separate independent service probes from the final liveness decision."""

    available: bool
    http_alive: bool
    process_alive: bool | None
    serial_crash_signals: tuple[str, ...]
    service_alive_after: bool

    def __post_init__(self) -> None:
        self._flags("available", "http_alive", "service_alive_after")
        if self.process_alive is not None:
            self._flags("process_alive")
        self._freeze_names("serial_crash_signals")
        if not self.available and (self.service_alive_after or self.http_alive or self.process_alive):
            raise ValueError("Unavailable evidence cannot confirm liveness")


_BEGIN = "__V3_NVRAM_BEGIN__"
_END = "__V3_NVRAM_END__"
_UNAVAILABLE = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})


def _entry(line: str) -> tuple[str, NvramEntry]:
    # Canonical row is KEY:<name>:<size>:<algorithm>:<digest>. Discard any
    # legacy preview column immediately, including in error messages.
    separator = next((s for s in (":", "|", "\t") if line.startswith("KEY" + s)), None)
    if separator:
        line = line[4:]
    else:
        separator = next((s for s in ("\t", "|", ":") if s in line), None)
    name, size, algorithm, digest, *_ = line.split(separator, 4)
    if not name or not re.fullmatch(r"[0-9]+", size):
        raise ValueError("Invalid NVRAM row")
    return name, NvramEntry(int(size), algorithm.lower(), digest)


def parse_nvram_dump(raw_text: str) -> NvramSnapshot:
    """Read one explicitly framed dump with both SECTION headers.

    MOUNT_TYPE:<type> is optional. Bad rows, duplicate keys, ambiguous framing
    and missing sections invalidate the entire capture, including partial keys.
    """
    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    if lines.count(_BEGIN) != 1 or lines.count(_END) != 1:
        return _UNAVAILABLE
    sections: dict[str, dict[str, NvramEntry]] = {}
    current = None
    mount = None
    for line in lines[lines.index(_BEGIN) + 1:lines.index(_END)]:
        if line in ("SECTION:NVRAM", "SECTION:OVERRIDE"):
            if line in sections:
                return _UNAVAILABLE
            current = sections[line] = {}
            continue
        if line.startswith(("MOUNT_TYPE:", "MOUNT:")):
            if mount is not None:
                return _UNAVAILABLE
            mount = line.partition(":")[2].strip().lower()
            if not re.fullmatch(r"[a-z0-9._-]+", mount):
                return _UNAVAILABLE
            continue
        if current is None:
            return _UNAVAILABLE
        try:
            name, entry = _entry(line)
        except ValueError:
            return _UNAVAILABLE
        if name in current:
            return _UNAVAILABLE
        current[name] = entry
    if len(sections) != 2:
        return _UNAVAILABLE
    mount = mount or "unknown"
    return NvramSnapshot(True, True, mount, _mount_scope(mount), mount == "tmpfs",
                         sections["SECTION:NVRAM"], sections["SECTION:OVERRIDE"])


def diff_nvram(before: NvramSnapshot, after: NvramSnapshot) -> NvramDiff:
    """Compare typed entries independently in each namespace in stable order."""
    failures = [f"{label} snapshot unavailable or incomplete"
                for label, snapshot in (("before", before), ("after", after))
                if not (snapshot.available and snapshot.complete)]
    scopes = (before.persistence_scope, after.persistence_scope)
    if failures:
        return NvramDiff(False, ", ".join(failures), False, (), (), (), (), (), (), 0, *scopes)

    groups = []
    unchanged = 0
    for old, new in ((before.keys, after.keys), (before.override_keys, after.override_keys)):
        common = old.keys() & new.keys()
        changed = tuple(sorted(key for key in common if old[key] != new[key]))
        unchanged += len(common) - len(changed)
        groups.extend((tuple(sorted(new.keys() - old.keys())),
                       tuple(sorted(old.keys() - new.keys())), changed))
    return NvramDiff(True, None, any(groups), *groups, unchanged, *scopes)


_FATAL = {
    "SIGSEGV": r"SIGSEGV|Segmentation fault",
    "SIGBUS": r"SIGBUS|Bus error",
    "SIGILL": r"SIGILL|Illegal instruction",
    "SIGABRT": r"SIGABRT",
    "SIGFPE": r"SIGFPE",
    "do_page_fault": r"do_page_fault",
    "Unhandled kernel": r"Unhandled kernel",
    "Kernel panic": r"Kernel panic",
}
_FATAL_PATTERNS = [(name, re.compile(rf"\b(?:{pattern})\b", re.I))
                   for name, pattern in _FATAL.items()]


def parse_serial_crash_signals(serial_text: str, *, start_offset: int = 0) -> list[dict]:
    """Identify fatal lines after a character offset without inferring a target PID."""
    _size(start_offset)
    result = []
    offset = start_offset
    for line in serial_text[start_offset:].splitlines(keepends=True):
        for signal_name, pattern in _FATAL_PATTERNS:
            if pattern.search(line):
                result.append({"signal_name": signal_name, "source": "serial",
                               "offset": offset, "line": line.rstrip("\r\n")})
                break
        offset += len(line)
    return result
