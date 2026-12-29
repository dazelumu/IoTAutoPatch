"""Interpret immutable access evidence identically during collection and verification."""
from __future__ import annotations

import base64
import re
from collections import Counter
from collections.abc import Iterator, Sequence
from typing import NamedTuple

from .runtime_observations import (
    HttpObservation, MarkerObservation, ProtocolObservation, ServiceLivenessObservation,
    http_denied, usable_response, validate_send_metadata,
)

_Observation = ProtocolObservation | HttpObservation
_PROMPT = re.compile(r"\b(login|username|password)\s*:", re.I)
_DENIAL = re.compile(
    r"\b(?:denied|rejected|unauthorized|forbidden|failed|login\s+incorrect|"
    r"invalid\s+(?:login|password|user(?:name)?|credentials)|authentication\s+fail(?:ed|ure)?)\b",
    re.I,
)
# A denial must account for the reply. Unrecognized action output, even
# alongside an error message or followed by a FIN, cannot prove rejection.
_DENIAL_LINE = re.compile(
    r"(?:(?:error|access|permission|request|operation|authentication|authorization|"
    r"login|password|connection|command|user|login attempt|logon|auth|credentials|"
    r"[45]\d\d)[ \t:.-]+)*" + _DENIAL.pattern + r"[ \t.!:>-]*", re.I,
)


def service_alive(probe: ServiceLivenessObservation) -> bool:
    """Require independent service health and no unaccounted crash signals."""
    return (probe.available and probe.probe_healthy() and probe.process_alive is not False
            and (probe.process_required is not True or probe.process_alive is True)
            and probe.service_alive_after and not probe.serial_crash_signals)


def _http(obs: _Observation) -> HttpObservation:
    return obs if isinstance(obs, HttpObservation) else obs.to_http_observation()


def _orderly_eof(obs: HttpObservation) -> bool:
    return (obs.protocol.lower() == "tcp" and obs.peer_closed
            and (obs.receive in {"eof", "eof_empty", "delimiter_not_found"}
                 or (obs.receive == "complete" and obs.transport_ok))
            and validate_send_metadata(obs) is not None)


def exchange_completed(observation: _Observation) -> bool:
    """Distinguish a complete exchange or observed TCP FIN from partial evidence."""
    obs = _http(observation)
    if obs.timed_out or any(k.lower() == "x-handshake-status" and v.lower() != "complete"
                            for k, v in obs.headers.items()):
        return False
    if _orderly_eof(obs):
        return True
    if not obs.transport_ok or obs.receive != "complete":
        return False
    return obs.protocol.lower() in ("tcp", "udp") or obs.http_status is not None


class _RawReply(NamedTuple):
    before_last: str
    after_first: str
    after_last: str
    unaccounted_read_ahead: bool


def _raw_reply(obs: HttpObservation, *, allow_retry: bool = False) -> _RawReply | None:
    offsets = validate_send_metadata(obs)
    if offsets is None or obs.http_status is not None:
        return None
    raw = (base64.b64decode(obs.response_bytes_b64, validate=True)
           if obs.response_bytes_b64 is not None else obs.body_text.encode("utf-8", "replace"))
    consumed, start = offsets
    if len(raw) != obs.body_bytes or raw.decode("utf-8", "replace") != obs.body_text:
        return None
    # A final delimiter ends the step, but all server output already read
    # from the socket must agree with the denial.
    raw += base64.b64decode(obs.unconsumed_tail_b64, validate=True)
    first = (max(obs.first_send_offset, obs.first_send_readahead_offset or 0)
             if obs.first_send_offset is not None else start)
    # A marker-backed retry accounts for all bytes after the first send.
    # Unconsumed earlier data still prevents inferring rejection from silence.
    unchecked = first if allow_retry else start
    return _RawReply(raw[:consumed].decode("utf-8", "replace"),
                     raw[first:].decode("utf-8", "replace"),
                     raw[start:].decode("utf-8", "replace"),
                     bool(raw[consumed:unchecked].strip()))


def _server_lines(text: str, sent_lines: tuple[str, ...]) -> Iterator[str]:
    """Remove each exact client echo at most once, preserving any PTY prompt."""
    echoes = Counter(sent_lines)
    for line in text.splitlines():
        if echoes[line]:
            echoes[line] -= 1
            continue
        # A PTY may print the prompt and echo on the same physical line.
        prompt = _PROMPT.match(line)
        if prompt:
            echo = line[prompt.end():].lstrip(" \t")
            if echoes[echo]:
                echoes[echo] -= 1
                line = prompt[0]
        yield line


def _denial_evidence(text: str, sent_lines: tuple[str, ...]) -> tuple[bool, set[str]] | None:
    """Account for every non-echo line in the reply."""
    prompts = set()
    denied = False
    for line in _server_lines(text, sent_lines):
        prompts.update(p.lower() for p in _PROMPT.findall(line))
        for part in _PROMPT.sub("\n", line).splitlines():
            part = part.strip()
            if not part:
                continue
            if not _DENIAL_LINE.fullmatch(part):
                return None
            denied = True
    return denied, prompts


def access_denied(
    observation: _Observation, *, marker_backed: bool = False, allow_headerless: bool = False,
) -> bool:
    """Require a final denial unless a clean filesystem marker backs a TCP retry."""
    obs = _http(observation)
    if not exchange_completed(obs):
        return False
    protocol = obs.protocol.lower()
    if protocol in ("http", "https"):
        return obs.http_status is not None and http_denied(
            obs.http_status, obs.headers, allow_headerless=allow_headerless)
    retry = marker_backed and protocol == "tcp"
    if protocol not in ("tcp", "udp") or (reply := _raw_reply(obs, allow_retry=retry)) is None:
        return False
    if (protocol == "tcp" and reply.after_first != reply.after_last
            and _denial_evidence(reply.after_first, obs.sent_lines) is None):
        return False
    final = _denial_evidence(reply.after_last, obs.sent_lines)
    if final is None:
        return False
    denied, prompts = final
    if denied:
        return True
    if prompts:
        return retry and prompts.issubset({p.lower() for p in _PROMPT.findall(reply.before_last)})
    if reply.unaccounted_read_ahead:
        return False
    # Legacy inferred sends cannot establish a silent, open retry.
    return _orderly_eof(obs) or (retry and obs.send_count > 0)


def filesystem_marker_evidence(
    before: MarkerObservation | None, after: MarkerObservation | None,
    required_paths: Sequence[str], *, transition: bool,
) -> bool:
    """Check complete coverage, clean starting state and the required final state."""
    if (not required_paths or any(path.startswith("response:") for path in required_paths)
            or before is None or after is None or before.any_present):
        return False
    if not all(m.available and m.complete and set(required_paths).issubset(m.markers)
               for m in (before, after)):
        return False
    if transition:
        return any(after.markers[path]["present"] for path in required_paths)
    return not after.any_present


def baseline_access(
    protected: Sequence[_Observation], *, marker_transition: bool,
) -> bool:
    """Require protected success or a verified fresh effect on a completed raw request."""
    for observation in protected:
        obs = _http(observation)
        if not exchange_completed(obs):
            return False
        if obs.protocol.lower() in ("http", "https"):
            if not usable_response(obs) or not 200 <= (obs.http_status or 0) < 300:
                return False
        elif obs.protocol.lower() in ("tcp", "udp"):
            reply = _raw_reply(obs)
            if (reply is None or _DENIAL.search(reply.after_last)
                    or (reply.unaccounted_read_ahead and not reply.after_last.strip())):
                return False
            if not marker_transition and not any(
                    _PROMPT.sub("", line).strip() for line in _server_lines(reply.after_last, obs.sent_lines)):
                return False
        else:
            return False
    return bool(protected)


def candidate_access(
    protected: Sequence[_Observation], *, marker_backed: bool, liveness: ServiceLivenessObservation,
    before: MarkerObservation | None, after: MarkerObservation | None, paths: Sequence[str],
    allow_headerless: bool = False,
) -> tuple[bool, str]:
    """Require a denial on every protected request plus all declared marker evidence."""
    if not protected:
        return False, "No protected exchange selected"
    if after is not None and (not after.available or not after.complete or after.any_present):
        return False, "Marker evidence missing, incomplete or present"
    if marker_backed or paths:
        if not filesystem_marker_evidence(before, after, paths, transition=False):
            return False, "Missing clean filesystem marker evidence"
    if marker_backed and not service_alive(liveness):
        return False, "Service unhealthy"
    if not all(access_denied(obs, marker_backed=marker_backed, allow_headerless=allow_headerless)
               for obs in protected):
        return False, "Protected exchange lacked a complete denial"
    return True, "Every protected exchange was denied"
