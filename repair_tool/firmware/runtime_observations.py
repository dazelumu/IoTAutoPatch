"""Immutable runtime evidence with a single JSON representation for each record."""
from __future__ import annotations

import base64
import math
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field, fields, replace
from types import MappingProxyType
from typing import Literal, Self, cast
from urllib.parse import urlsplit

PersistenceScope = Literal["persistent_disk", "volatile_tmpfs", "unknown"]
Transport = Literal["http", "https", "udp", "tcp"]
"""Transports supported by the lossless observation format."""

MAX_TCP_EXCHANGE_STEPS = 16
MAX_TCP_EXCHANGE_TOTAL_BYTES = 262144
MAX_TCP_SENT_LINES = 64
MAX_TCP_SENT_LINE_BYTES = 4096
KERNEL_SIGNALS = frozenset({"Kernel panic", "Unhandled kernel", "do_page_fault"})


def http_denied(status: int, headers: Mapping[str, str]) -> bool:
    """Accept explicit denials and redirects to a recognizable denial destination."""
    if status not in (301, 302, 303, 307, 308):
        return status in (401, 403)
    for name, value in headers.items():
        if name.lower() != "location":
            continue
        try:
            target = urlsplit(value.strip())
        except ValueError:
            return False
        if target.scheme and target.scheme.lower() not in ("http", "https"):
            return False
        path = target.path.rstrip("/").lower()
        if not path:
            return False
        leaf = path.rsplit("/", 1)[-1].split(".", 1)[0]
        return leaf in {"auth", "login", "logon", "signin"}
    return False


def http_exchange_completed(obs: HttpObservation | ProtocolObservation) -> bool:
    """Recognize fully received HTTP responses, including upstream server errors."""
    status = obs.status_code if isinstance(obs, ProtocolObservation) else obs.http_status
    protocol = obs.transport if isinstance(obs, ProtocolObservation) else obs.protocol.lower()
    return (protocol in ("http", "https") and status is not None and obs.transport_ok and not obs.timed_out
            and (obs.receive in ("complete", "response") or (status >= 500 and obs.receive == "upstream_error"))
            and all(k.lower() != "x-handshake-status" or v.lower() == "complete" for k, v in obs.headers.items()))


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
class ReadinessSpec(_Record):
    """Describe a service probe that can be passed through a JSON session config."""

    protocol: Transport = "http"
    port: int = 80
    path: str = "/"
    probe_bytes_b64: str = ""
    expect_substrings: tuple[str, ...] = ()
    timeout_seconds: float = 120.0

    def __post_init__(self) -> None:
        if self.protocol not in ("http", "https", "udp", "tcp"):
            raise ValueError("Unsupported readiness protocol")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Invalid port")
        self._strings("path", "probe_bytes_b64")
        self.probe_bytes()
        self._freeze_names("expect_substrings")
        if (type(self.timeout_seconds) not in (float, int)
                or not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0):
            raise ValueError("Invalid readiness timeout")

    def probe_bytes(self) -> bytes:
        """Decode the exact payload for a TCP or UDP probe."""
        return base64.b64decode(self.probe_bytes_b64, validate=True)

    @classmethod
    def from_bytes(cls, protocol: Transport = "http", port: int = 80, path: str = "/",
                   probe_bytes: bytes = b"", expect_substrings: tuple[str, ...] = (),
                   timeout_seconds: float = 120.0) -> Self:
        """Encode a binary payload for storage."""
        return cls(protocol, port, path, base64.b64encode(probe_bytes).decode("ascii"),
                   expect_substrings, timeout_seconds)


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
    first_send_offset: int | None = None
    first_send_readahead_offset: int | None = None
    peer_closed: bool = False
    send_count: int = 0
    has_send: bool | None = None
    response_bytes_b64: str | None = field(default=None, compare=False)
    post_send_offset: int | None = None
    post_send_readahead_offset: int | None = None
    sent_lines: tuple[str, ...] = ()
    unconsumed_tail_b64: str = ""

    @classmethod
    def from_dict(cls, data: Mapping) -> Self:
        """Read legacy HTTP evidence without typed TCP metadata."""
        return super(HttpObservation, cls).from_dict({
            "first_send_offset": None, "first_send_readahead_offset": None,
            "peer_closed": False, "send_count": 0, "has_send": None,
            "response_bytes_b64": None, "sent_lines": (), "unconsumed_tail_b64": "", **data,
        })

    def __post_init__(self) -> None:
        self._strings("method", "path", "body_text", "receive", "protocol", "unconsumed_tail_b64")
        self._flags("transport_ok", "timed_out")
        if self.response_bytes_b64 is not None:
            self._strings("response_bytes_b64")
            try:
                raw = base64.b64decode(self.response_bytes_b64, validate=True)
            except (ValueError, TypeError) as exc:
                raise ValueError("Invalid response byte encoding") from exc
            if len(raw) != self.body_bytes:
                raise ValueError("Response byte length mismatch")
        _size(self.body_bytes)
        if self.unconsumed_tail_b64:
            remaining = MAX_TCP_EXCHANGE_TOTAL_BYTES - self.body_bytes
            if self.protocol.lower() != "tcp":
                raise ValueError("Only TCP can record unconsumed read-ahead")
            if (len(self.unconsumed_tail_b64) > 4 * ((remaining + 2) // 3)
                    or len(base64.b64decode(self.unconsumed_tail_b64, validate=True)) > remaining):
                raise ValueError("TCP read-ahead exceeds the exchange byte limit")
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
        self._freeze_names("sent_lines")
        validate_send_metadata(self)


@dataclass(frozen=True, slots=True)
class ProtocolObservation(_Record):
    """Retain exact response bytes alongside a decoded view of one exchange."""

    transport: Transport
    method: str
    target: str
    port: int
    status_code: int | None
    response_bytes_b64: str
    response_bytes_len: int
    response_text: str
    headers: Mapping[str, str]
    receive: str
    transport_ok: bool
    timed_out: bool
    duration_ms: float
    first_send_offset: int | None = None
    first_send_readahead_offset: int | None = None
    peer_closed: bool = False
    send_count: int = 0
    has_send: bool | None = None
    post_send_offset: int | None = None
    post_send_readahead_offset: int | None = None
    sent_lines: tuple[str, ...] = ()
    unconsumed_tail_b64: str = ""

    @classmethod
    def from_dict(cls, data: Mapping) -> Self:
        """Read legacy protocol evidence without typed TCP metadata."""
        return super(ProtocolObservation, cls).from_dict({
            "first_send_offset": None, "first_send_readahead_offset": None,
            "peer_closed": False, "send_count": 0, "has_send": None, "sent_lines": (),
            "unconsumed_tail_b64": "", **data,
        })

    def __post_init__(self) -> None:
        if self.transport not in ("http", "https", "udp", "tcp"):
            raise ValueError("Unsupported transport")
        self._strings("response_bytes_b64")
        if len(self.raw_bytes()) != self.response_bytes_len:
            raise ValueError("Response byte length mismatch")
        # Reuse the legacy exchange validation and immutable header copy.
        http = self.to_http_observation()
        object.__setattr__(self, "headers", http.headers)
        object.__setattr__(self, "sent_lines", http.sent_lines)

    def raw_bytes(self) -> bytes:
        """Decode the response without a text conversion."""
        return base64.b64decode(self.response_bytes_b64, validate=True)

    @classmethod
    def from_http_observation(cls, obs: HttpObservation, *,
                              raw_bytes: bytes | None = None) -> ProtocolObservation:
        """Use original bytes when supplied, otherwise reconstruct a UTF-8 body."""
        data = (base64.b64decode(obs.response_bytes_b64, validate=True)
                if raw_bytes is None and obs.response_bytes_b64 is not None else
                obs.body_text.encode("utf-8") if raw_bytes is None else raw_bytes)
        return cls(cast(Transport, obs.protocol.lower()), obs.method, obs.path, obs.port,
                   obs.http_status, base64.b64encode(data).decode("ascii"), obs.body_bytes,
                   obs.body_text, obs.headers, obs.receive, obs.transport_ok, obs.timed_out,
                   obs.duration_ms, obs.first_send_offset, obs.first_send_readahead_offset,
                   obs.peer_closed, obs.send_count, obs.has_send,
                   obs.post_send_offset, obs.post_send_readahead_offset, obs.sent_lines, obs.unconsumed_tail_b64)

    def to_http_observation(self) -> HttpObservation:
        """Project the exchange onto the legacy verifier fields."""
        return HttpObservation(self.method, self.target, self.port, self.status_code,
                               self.response_bytes_len, self.response_text, self.headers,
                               self.receive, self.transport_ok, self.timed_out,
                               self.duration_ms, self.transport, self.first_send_offset,
                               self.first_send_readahead_offset, self.peer_closed, self.send_count,
                               self.has_send, self.response_bytes_b64, self.post_send_offset,
                               self.post_send_readahead_offset, self.sent_lines, self.unconsumed_tail_b64)


def validate_send_metadata(obs: HttpObservation | ProtocolObservation) -> tuple[int, int] | None:
    """Return the consumed and buffered offsets at the final nonempty send.

    A missing result means no completed send. Legacy single-shot requests have
    no offsets. The exchange header records consumed bytes, while read-ahead
    records bytes already buffered when the corresponding send completed.
    """
    if isinstance(obs, HttpObservation):
        protocol, length = obs.protocol.lower(), obs.body_bytes
    else:
        protocol, length = obs.transport, obs.response_bytes_len
    if type(obs.peer_closed) is not bool or (obs.has_send is not None and type(obs.has_send) is not bool):
        raise TypeError("Invalid send or EOF flag")
    _size(obs.send_count)
    if obs.send_count > MAX_TCP_EXCHANGE_STEPS:
        raise ValueError("Send count exceeds the exchange limit")
    sent = obs.send_count > 0
    if obs.sent_lines:
        if protocol != "tcp" or not sent:
            raise ValueError("Sent lines require a completed TCP send")
        if len(obs.sent_lines) > MAX_TCP_SENT_LINES or any(
                not line.isprintable() or len(line.encode()) > MAX_TCP_SENT_LINE_BYTES
                for line in obs.sent_lines):
            raise ValueError("Invalid or oversized TCP sent lines")
    if obs.has_send is not None and obs.has_send != sent:
        raise ValueError("has_send disagrees with send_count")
    first, ahead = obs.first_send_offset, obs.first_send_readahead_offset
    post, buffered = obs.post_send_offset, obs.post_send_readahead_offset
    for offset in (first, ahead, post, buffered):
        if offset is not None and (type(offset) is not int or not 0 <= offset <= length):
            raise ValueError("Invalid send offset")
    if sent != (first is not None) or (first is None and any(
            value is not None for value in (ahead, post, buffered))):
        raise ValueError("Send count and offsets disagree")
    if obs.peer_closed and protocol != "tcp":
        raise ValueError("Only TCP can record peer EOF")
    if protocol not in ("tcp", "udp"):
        if sent:
            raise ValueError("Raw send metadata on a non-raw exchange")
        return None
    values = [v for k, v in obs.headers.items() if k.lower() == "x-post-send-offset"]
    if values:
        if len(values) != 1 or not re.fullmatch(r"[0-9]+", values[0]):
            raise ValueError("Invalid X-Post-Send-Offset")
        legacy = int(values[0])
        if legacy > length or (post is not None and post != legacy):
            raise ValueError("Inconsistent X-Post-Send-Offset")
        post = legacy
    if obs.send_count > 1 and post is None:
        raise ValueError("Multiple sends require a final offset")
    if first is not None:
        if (ahead is not None and ahead < first) or (post is not None and post < first):
            raise ValueError("Send offsets are out of order")
        if buffered is not None and (post is None or buffered < max(post, ahead or 0)):
            raise ValueError("Final read-ahead precedes the send boundary")
    elif obs.has_send is False and post:
        raise ValueError("Receive-only exchange has a send offset")
    elif obs.has_send is None:
        sent = post > 0 if post is not None else obs.method != "TCP_EXCHANGE"
    if obs.peer_closed and not obs.send_count:
        raise ValueError("Peer EOF requires a completed nonempty TCP send")
    if not sent:
        return None
    consumed = post if post is not None else first or 0
    return consumed, max(consumed, ahead or 0, buffered or 0)


def raw_reply(obs: HttpObservation) -> str | None:
    """Return server text after the final send, excluding buffered bytes and exact echoes."""
    offsets = validate_send_metadata(obs)
    if offsets is None or obs.http_status is not None:
        return None
    raw = (base64.b64decode(obs.response_bytes_b64, validate=True)
           if obs.response_bytes_b64 is not None else obs.body_text.encode("utf-8", "replace"))
    if len(raw) != obs.body_bytes or raw.decode("utf-8", "replace") != obs.body_text:
        return None
    start = offsets[1]
    reply = raw[start:].decode("utf-8", "replace")
    if not obs.sent_lines:
        return reply
    prefix = raw[:start].decode("utf-8", "replace").splitlines()
    prompt = prefix[-1] if prefix else ""
    return "".join(line for line in reply.splitlines(keepends=True)
                   if line.removeprefix(prompt).rstrip("\r\n") not in (*obs.sent_lines, ""))


def usable_response(obs: HttpObservation | ProtocolObservation) -> bool:
    """Require a completed transport and usable status or raw payload."""
    if not obs.transport_ok or obs.timed_out:
        return False
    if isinstance(obs, ProtocolObservation):
        protocol, status, size = obs.transport, obs.status_code, obs.response_bytes_len
    else:
        protocol, status, size = obs.protocol.lower(), obs.http_status, obs.body_bytes
    if protocol in ("udp", "tcp"):
        return size > 0
    return protocol in ("http", "https") and status is not None and status < 500


def readiness_probe_healthy(spec: ReadinessSpec, obs: ProtocolObservation) -> bool:
    """Require a response over the configured transport."""
    if obs.transport != spec.protocol or not obs.transport_ok or obs.timed_out:
        return False
    if spec.protocol in ("http", "https"):
        if obs.receive != "complete" or obs.status_code is None or obs.status_code >= 500:
            return False
    elif not obs.response_bytes_len:
        return False
    return all(s in obs.response_text for s in spec.expect_substrings)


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


def _entries(values: Mapping[str, NvramEntry]) -> Mapping[str, NvramEntry]:
    return MappingProxyType({
        key: value if type(value) is NvramEntry else NvramEntry.from_dict(value)
        for key, value in _mapping(values).items()
    })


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
            object.__setattr__(self, name, _entries(getattr(self, name)))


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
class NvramSemanticDelta(_Record):
    """Describe each mutation with its resulting entry in the original namespace."""

    comparable: bool
    incomparable_reason: str | None
    has_changes: bool
    added: Mapping[str, NvramEntry]
    removed: tuple[str, ...]
    changed: Mapping[str, NvramEntry]
    override_added: Mapping[str, NvramEntry]
    override_removed: tuple[str, ...]
    override_changed: Mapping[str, NvramEntry]
    persistence_scope_before: PersistenceScope
    persistence_scope_after: PersistenceScope

    def __post_init__(self) -> None:
        for name in ("added", "changed", "override_added", "override_changed"):
            object.__setattr__(self, name, _entries(getattr(self, name)))
        for name in ("removed", "override_removed"):
            self._freeze_names(name)
            object.__setattr__(self, name, tuple(sorted(getattr(self, name))))
        # Keep the same completeness, scope and change invariants as a key-only diff.
        NvramDiff(self.comparable, self.incomparable_reason, self.has_changes,
                  tuple(self.added), self.removed, tuple(self.changed),
                  tuple(self.override_added), self.override_removed, tuple(self.override_changed),
                  0, self.persistence_scope_before, self.persistence_scope_after)


_PROTECTED_STEMS = (
    "pass pwd user admin login auth token cookie session csrf key secret cert ssh telnet "
    "firewall rule filter port ip dns gw gateway mask route vlan mac ssid wpa wep psk url "
    "host server cmd exec script wizard mode enable disable status config setting dev name "
    "lan wan_ip dhcp ntp_server ddns upnp acl policy fw"
).split()
_TELEMETRY_NAME = re.compile(
    r"(?:(?:sys|system|wan|telemetry)[_-]?)?"
    r"(?:link[_-]?up[_-]?time|up[_-]?time|(?:up[_-]?)?link[_-]?time|tick|timer|time[_-]?stamp|counter)"
    r"(?:s|[_-](?:s|secs?|seconds?|ms)|ms|secs?|seconds?)?"
)


def is_eligible_volatile_nvram_key(name: str) -> bool:
    """Allow only named telemetry forms, with protected stems excluded anywhere."""
    if type(name) is not str or not name.isascii():
        return False
    key = name.lower()
    return (not any(stem in key for stem in _PROTECTED_STEMS)
            and _TELEMETRY_NAME.fullmatch(key) is not None)


@dataclass(frozen=True, slots=True)
class NvramVolatilityPolicy(_Record):
    """Controller-approved ordinary key changes, kept in canonical name order."""

    changed_keys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self._freeze_names("changed_keys")
        if len(set(self.changed_keys)) != len(self.changed_keys):
            raise ValueError("changed_keys must be unique")
        if not all(map(is_eligible_volatile_nvram_key, self.changed_keys)):
            raise ValueError("Ineligible volatile NVRAM key in changed_keys")
        object.__setattr__(self, "changed_keys", tuple(sorted(self.changed_keys)))


def _has_changes(raw: NvramSemanticDelta | NvramDiff, changed: Collection[str]) -> bool:
    return any((raw.added, raw.removed, changed, raw.override_added,
                raw.override_removed, raw.override_changed))


def effective_nvram_delta(
    raw: NvramSemanticDelta, policy: NvramVolatilityPolicy | None,
) -> NvramSemanticDelta:
    """Discount approved value changes while preserving all other mutations."""
    if not policy or not policy.changed_keys or not raw.changed:
        return raw
    approved = set(policy.changed_keys)
    changed = {k: v for k, v in raw.changed.items() if k not in approved}
    return replace(raw, changed=changed, has_changes=_has_changes(raw, changed))


def effective_nvram_diff(raw: NvramDiff, policy: NvramVolatilityPolicy | None) -> NvramDiff:
    """Count approved ordinary value changes as unchanged for this comparison."""
    if not policy or not policy.changed_keys or not raw.changed:
        return raw
    approved = set(policy.changed_keys)
    changed = tuple(k for k in raw.changed if k not in approved)
    discounted = len(raw.changed) - len(changed)
    return replace(raw, changed=changed, has_changes=_has_changes(raw, changed),
                   unchanged_count=raw.unchanged_count + discounted)


@dataclass(frozen=True, slots=True)
class ServiceLivenessObservation(_Record):
    """Separate independent service probes from the final liveness decision."""

    available: bool
    http_alive: bool
    process_alive: bool | None
    serial_crash_signals: tuple[str, ...]
    service_alive_after: bool
    probe_protocol: Transport = "http"
    probe_ok: bool | None = None
    process_required: bool | None = None

    def __post_init__(self) -> None:
        self._flags("available", "http_alive", "service_alive_after")
        if self.probe_protocol not in ("http", "https", "udp", "tcp"):
            raise ValueError("Unsupported probe protocol")
        if self.probe_ok is not None:
            self._flags("probe_ok")
        if self.process_alive is not None:
            self._flags("process_alive")
        if self.process_required is not None:
            self._flags("process_required")
        if self.process_required and self.process_alive is not True and self.service_alive_after:
            raise ValueError("Required process liveness was not established")
        self._freeze_names("serial_crash_signals")
        if not self.available and (self.service_alive_after or self.http_alive
                                   or self.process_alive or self.probe_ok is True):
            raise ValueError("Unavailable evidence cannot confirm liveness")

    def probe_healthy(self) -> bool:
        """Fall back to the HTTP result for records predating protocol probes."""
        if self.probe_ok is not None:
            return self.probe_ok
        return self.probe_protocol in ("http", "https") and self.http_alive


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


def nvram_semantic_delta(before: NvramSnapshot, after: NvramSnapshot) -> NvramSemanticDelta:
    """Attach resulting entries to the ordered changes from both namespaces."""
    diff = diff_nvram(before, after)
    return NvramSemanticDelta(
        diff.comparable, diff.incomparable_reason, diff.has_changes,
        {k: after.keys[k] for k in diff.added}, diff.removed,
        {k: after.keys[k] for k in diff.changed},
        {k: after.override_keys[k] for k in diff.override_added}, diff.override_removed,
        {k: after.override_keys[k] for k in diff.override_changed},
        diff.persistence_scope_before, diff.persistence_scope_after,
    )


def nvram_deltas_match(
    baseline: NvramSemanticDelta, candidate: NvramSemanticDelta, *,
    ignored_keys: Collection[str] = (), changed_only: bool = False,
    asserted_keys: Collection[str] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Compare mutations, persistence and resulting values, optionally only for asserted keys.

    A named assertion must produce a mutation, even when the key is also listed as ignored.
    An empty projection requires comparable snapshots but makes no value or scope claims.
    """
    reasons = [f"{label} incomparable: {delta.incomparable_reason}"
               for label, delta in (("baseline", baseline), ("candidate", candidate))
               if not delta.comparable]
    if reasons:
        return False, tuple(reasons)
    asserted = None if asserted_keys is None else set(asserted_keys)
    if asserted is not None and not asserted:
        return True, ()
    ignored = set(ignored_keys) if asserted is None else set()
    observed = set()
    for scope in ("persistence_scope_before", "persistence_scope_after"):
        if getattr(baseline, scope) != getattr(candidate, scope):
            reasons.append(f"{scope} mismatch")
    for group in ("added", "removed", "changed", "override_added", "override_removed",
                  "override_changed"):
        expected, actual = getattr(baseline, group), getattr(candidate, group)
        exempt = ignored if not changed_only or group == "changed" else set()
        wanted, found = set(expected) - exempt, set(actual) - exempt
        if asserted is not None:
            wanted &= asserted
            found &= asserted
            observed.update(wanted | found)
        reasons.extend(f"missing expected {group} key {k}" for k in sorted(wanted - found))
        reasons.extend(f"unexpected {group} key {k}" for k in sorted(found - wanted))
        if isinstance(expected, Mapping):
            for key in sorted(wanted & found):
                if expected[key] != actual[key]:
                    reasons.append(f"{group} key {key}: size, digest algorithm or digest mismatch")
    if asserted:
        reasons.extend(f"missing asserted mutation for key {k}" for k in sorted(asserted - observed))
    return not reasons, tuple(reasons)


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
_PID_FAULTS = {"segfault": "SIGSEGV", "unhandled": "unhandled",
               "general protection": "general protection", "traps:": "traps"}
CRASH_SIGNAL_NAMES = frozenset(_FATAL).union(_PID_FAULTS.values())
"""Canonical crash signal names safe to include in public diagnostics."""
_FATAL_PATTERNS = [(name, re.compile(rf"\b(?:{pattern})\b", re.I))
                   for name, pattern in _FATAL.items()]


_PRINTK = r"^\s*(?:<\d+>\s*)?(?:\[\s*\d+(?:\.\d+)?\]\s*)?(?:kernel:\s*)?"
_COMM = r"([A-Za-z0-9_][A-Za-z0-9_.+-]*)"
_SIGNAL = r"SIG(?:SEGV|BUS|ILL|ABRT|FPE)\b"
_SENT_SIGNAL = re.compile(
    _PRINTK + rf"(?:do_page_fault\(\):\s*)?sending\s+{_SIGNAL}\s+to\s+{_COMM}(?=\s+for\b|\s*$)",
    re.I | re.ASCII)
_PID_FAULT = re.compile(
    rf"(?:{_PRINTK}{_COMM})?\[\d+\]:\s*(segfault\b|unhandled\b|general protection\b|traps:)"
    + rf"(?:\s+{_SIGNAL})?", re.I | re.ASCII)


def parse_serial_crash_signals(serial_text: str, *, start_offset: int = 0,
                               target_comms: Collection[str] | None = None) -> list[dict]:
    """Keep unattributed and kernel faults, optionally excluding other user processes."""
    _size(start_offset)
    names = {name.rsplit("/", 1)[-1] for name in target_comms or ()} - {""}
    targets = names | {name[:15] for name in names}  # TASK_COMM_LEN includes the terminator.
    result = []
    offset = start_offset
    for line in serial_text[start_offset:].splitlines(keepends=True):
        signals = [name for name, pattern in _FATAL_PATTERNS if pattern.search(line)]
        if targets and "Kernel panic" not in signals and "Unhandled kernel" not in signals:
            fault = _PID_FAULT.search(line)
            if fault and not signals:
                signals.append(_PID_FAULTS[fault[2].lower()])
            match = fault or _SENT_SIGNAL.match(line)
            # A saved offset can bisect the first process name.
            complete_start = not offset or serial_text[offset - 1] in "\r\n"
            if complete_start and match and match[1] and match[1] not in targets:
                # A second crash on the same serial line may belong to the target.
                tail = line[match.end():]
                if not re.search(r"\[\d+\]:", tail) and not any(p.search(tail) for _, p in _FATAL_PATTERNS):
                    signals.clear()
        for signal_name in signals:
            result.append({"signal_name": signal_name, "source": "serial",
                           "offset": offset, "line": line.rstrip("\r\n")})
        offset += len(line)
    return result
