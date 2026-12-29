"""Bounded HTTP, UDP and TCP exchanges in private Linux network namespaces."""
from __future__ import annotations

import base64
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import time
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal

from ..runtime_observations import (
    MAX_TCP_EXCHANGE_STEPS, MAX_TCP_EXCHANGE_TOTAL_BYTES, MAX_TCP_SENT_LINE_BYTES, MAX_TCP_SENT_LINES,
    HttpObservation, ProtocolObservation, Transport,
)

_MAX_STEP_BYTES = 65536

_WORKER = """
import base64, http.client, json, socket, sys
q = json.load(sys.stdin)
body = base64.b64decode(q["body"]) if q["body"] is not None else None
peer = (q["host"], q["port"])
timeout = q["timeout"]
try:
    send_count = 0
    peer_closed = False
    first_send_offset = first_send_readahead_offset = None
    if q["scheme"] in ("udp", "tcp"):
        udp = q["scheme"] == "udp"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(peer)
            if udp:
                s.send(body or b"")
            else:
                s.sendall(body or b"")
            if body:
                send_count = 1
                first_send_offset = first_send_readahead_offset = 0
            data = s.recv(65535)
            peer_closed = q["scheme"] == "tcp" and bool(body) and not data
            status, headers = None, {}
    else:
        cls = http.client.HTTPSConnection if q["scheme"] == "https" else http.client.HTTPConnection
        conn = cls(*peer, timeout=timeout)
        conn.request(q["method"], q["path"], body, q["headers"])
        with conn.getresponse() as response:
            status, headers = response.status, dict(response.getheaders())
            data = response.read(4194305)
            if len(data) > 4194304 or (response.length or 0) > 0:
                raise http.client.IncompleteRead(data)
    result = dict(http_status=status, headers=headers, body_bytes=len(data),
                  body_b64=base64.b64encode(data).decode("ascii"),
                  body_text=data.decode("utf-8", "replace"),
                  receive="upstream_error" if status and status >= 500 else "complete",
                  first_send_offset=first_send_offset,
                  first_send_readahead_offset=first_send_readahead_offset,
                  peer_closed=peer_closed, send_count=send_count, has_send=send_count > 0)
    if q["scheme"] == "tcp" and not data:
        result["receive"] = "eof_empty"
except http.client.RemoteDisconnected:
    result = dict(receive="eof_empty")
except (ConnectionResetError, BrokenPipeError, http.client.IncompleteRead):
    result = dict(receive="reset")
except TimeoutError:
    result = dict(receive="timeout")
except (OSError, http.client.HTTPException, ValueError):
    result = dict(receive="connect_error")
print(json.dumps(result))
"""

_TCP_EXCHANGE_WORKER = """
import base64, json, socket, sys, time
q = json.load(sys.stdin)
deadline = q["deadline"]

def remaining(end):
    seconds = end - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds

def read_step(sock, step, data, start):
    # data[:start] is the transcript, data[start:] is unconsumed read-ahead.
    limit = min(start + step["max_bytes"], q["cap"])
    end = deadline
    delim = None
    search = start
    if step["op"] == "recv_until":
        delim = base64.b64decode(step["delim_b64"])
        if "timeout_seconds" in step:
            end = min(end, time.monotonic() + step["timeout_seconds"])
    while True:
        if delim is not None:
            pos = data.find(delim, search, limit)
            if pos >= 0:
                return pos + len(delim), None, False
            # A delimiter can straddle two reads.
            search = max(start, len(data) - len(delim) + 1)
        if len(data) >= limit:
            return limit, "delimiter_not_found" if delim is not None else None, False
        draining = delim is None and len(data) > start
        try:
            wait = remaining(end)
            sock.settimeout(min(wait, step["idle_seconds"]) if draining else wait)
            chunk = sock.recv(limit - len(data))
        except TimeoutError:
            return len(data), None if draining else "timeout", False
        except OSError:
            return len(data), "reset", False
        if not chunk:
            if len(data) == start:
                return start, "eof_empty", True
            return len(data), "delimiter_not_found" if delim is not None else None, True
        data.extend(chunk)

data = bytearray()
consumed = completed = 0
send_starts = []
post_send_offset = post_send_readahead_offset = None
first_send_offset = first_send_readahead_offset = None
peer_closed = False
cause = "connect_error"
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(remaining(deadline))
        sock.connect((q["host"], q["port"]))
        cause = None
        for step in q["steps"]:
            if step["op"] == "send":
                sock.settimeout(remaining(deadline))
                payload = base64.b64decode(step["data_b64"])
                if payload:
                    peer_closed = False
                    sock.sendall(payload)
                    send_starts.append(len(data))
                    if first_send_offset is None:
                        first_send_offset = consumed
                        first_send_readahead_offset = len(data)
                    post_send_offset = consumed
                    post_send_readahead_offset = len(data)
            else:
                consumed, cause, observed_eof = read_step(sock, step, data, consumed)
                if observed_eof:
                    peer_closed = bool(send_starts)
                    if completed < q["last_send_index"]:
                        cause = cause or "eof"
                if cause:
                    break
            completed += 1
except TimeoutError:
    cause = cause or "timeout"
except OSError:
    cause = cause or "reset"
# Keep pre-send read-ahead addressable by the existing offsets. Any bytes
# beyond the transcript are separate evidence, never part of a step's result.
retained = max(consumed, post_send_readahead_offset or 0)
print(json.dumps(dict(completed=completed, cause=cause, send_starts=send_starts,
                      post_send_offset=post_send_offset,
                      post_send_readahead_offset=post_send_readahead_offset,
                      first_send_offset=first_send_offset,
                      first_send_readahead_offset=first_send_readahead_offset,
                      peer_closed=peer_closed, send_count=len(send_starts), has_send=bool(send_starts),
                      unconsumed_tail_b64=base64.b64encode(data[retained:]).decode("ascii"),
                      body_b64=base64.b64encode(data[:retained]).decode("ascii"))))
"""


def netns_prefix(ns: str) -> list[str]:
    """Enter a private namespace, dropping privileges before any user-owned executable."""
    if not re.fullmatch(r"v3_[0-9a-f]{8}", ns):
        raise ValueError("Invalid private namespace")
    if os.geteuid() == 0:
        raise PermissionError("Run the live session as an unprivileged account")
    return ["sudo", "-n", "ip", "netns", "exec", ns, "setpriv", "--no-new-privs",
            "--reuid", str(os.getuid()), "--regid", str(os.getgid()), "--clear-groups"]


def _tcp_sent_lines(sends: Iterable[tuple[bytes, int]], reply: bytes) -> tuple[str, ...]:
    """Keep bounded echo candidates already visible in the received transcript."""
    lines = []
    for payload, start in sends:
        if start >= len(reply):
            continue
        # An echo can share a line with a prompt. The verifier independently
        # checks the prompt and the exact echo against the original reply.
        received = reply[start:].splitlines()
        visible = set(received)
        visible.update(line.partition(b":")[2].lstrip(b" \t") for line in received if b":" in line)
        for raw in payload.splitlines()[:MAX_TCP_SENT_LINES]:
            if not raw or len(raw) > MAX_TCP_SENT_LINE_BYTES or raw not in visible:
                continue
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if line.isprintable():
                lines.append(line)
                if len(lines) == MAX_TCP_SENT_LINES:
                    return tuple(lines)
    return tuple(lines)


def deliver_protocol_in_netns(
    ns: str, host: str, *, scheme: Transport, port: int, method: str = "", path: str = "",
    headers: Mapping[str, str] | None = None, body: bytes | str | None = None,
    timeout_seconds: float = 10.0,
) -> ProtocolObservation:
    """Exchange one request in the isolated worker and retain the exact response."""
    if scheme not in ("http", "https", "udp", "tcp"):
        raise ValueError("Unsupported transport")
    if scheme in ("udp", "tcp") and not method:
        method = scheme.upper()
    timeout = timeout_seconds
    if type(port) is not int or not 1 <= port <= 65535 or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Invalid port or timeout")
    if isinstance(body, str):
        body = body.encode("utf-8")
    request = dict(host=str(ipaddress.IPv4Address(host)), port=port, scheme=scheme,
                   method=method, path=path, headers=dict(headers or {}), timeout=timeout,
                   body=None if body is None else base64.b64encode(body).decode("ascii"))
    command = [*netns_prefix(ns), sys.executable, "-I", "-c", _WORKER]
    start = time.monotonic()
    try:
        worker = subprocess.run(command, input=json.dumps(request), text=True, check=True,
                                capture_output=True, timeout=timeout + 1)
        result = json.loads(worker.stdout)
    except subprocess.TimeoutExpired:
        result = {"receive": "timeout"}
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError):
        result = {"receive": "connect_error"}
    receive = result["receive"]
    ok = receive in ("complete", "upstream_error")
    sent_lines = ()
    if scheme == "tcp" and body and result.get("send_count"):
        sent_lines = _tcp_sent_lines([(body, 0)], base64.b64decode(result["body_b64"]))
    return ProtocolObservation(
        scheme, method, path, port, result.get("http_status") if ok else None,
        result.get("body_b64", ""), result.get("body_bytes", 0), result.get("body_text", ""),
        result.get("headers", {}), receive, ok, receive == "timeout",
        (time.monotonic() - start) * 1000, result.get("first_send_offset"),
        result.get("first_send_readahead_offset"), result.get("peer_closed", False),
        result.get("send_count", 0), result.get("has_send"), sent_lines=sent_lines,
    )


def deliver_http_in_netns(ns: str, host: str, method: str, path: str, *, port: int = 80,
                          headers: Mapping[str, str] | None = None, body: bytes | str | None = None,
                          timeout_seconds: float = 10.0,
                          scheme: Literal["http", "https"] = "http") -> HttpObservation:
    """Send one HTTP request to a numeric guest address without following redirects."""
    if scheme not in ("http", "https"):
        raise ValueError("Expected http or https")
    return deliver_protocol_in_netns(
        ns, host, scheme=scheme, port=port, method=method, path=path, headers=headers,
        body=body, timeout_seconds=timeout_seconds,
    ).to_http_observation()


def deliver_udp_in_netns(ns: str, host: str, port: int, payload: bytes, *,
                         timeout_seconds: float = 5.0) -> HttpObservation:
    """Exchange one datagram with the configured guest and accept only that peer's reply."""
    return deliver_protocol_in_netns(ns, host, scheme="udp", port=port, body=payload,
                                     timeout_seconds=timeout_seconds).to_http_observation()


def deliver_tcp_in_netns(ns: str, host: str, port: int, payload: bytes, *,
                         timeout_seconds: float = 5.0) -> HttpObservation:
    """Send a raw TCP request and read one response of up to 65535 bytes."""
    return deliver_protocol_in_netns(ns, host, scheme="tcp", port=port, body=payload,
                                     timeout_seconds=timeout_seconds).to_http_observation()


def _positive_seconds(value: Any) -> float:
    if type(value) not in (float, int) or not 0 < value <= sys.float_info.max:
        raise ValueError("Expected a positive finite timeout")
    return float(value)


def _step_bytes(step: Mapping[str, Any], key: str) -> bytes:
    encoded = key + "_b64"
    if (key in step) == (encoded in step):
        raise ValueError(f"Specify exactly one of {key} and {encoded}")
    value = step[key] if key in step else step[encoded]
    if not isinstance(value, str):
        raise ValueError(f"Expected a string for {key} or {encoded}")
    return value.encode("utf-8") if key in step else base64.b64decode(value, validate=True)


def _normalize_tcp_step(step: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(step, dict):
        raise ValueError("Expected a TCP step dictionary")
    op = step.get("op")
    if op == "send":
        if step.keys() - {"op", "data", "data_b64"}:
            raise ValueError("Unexpected send option")
        payload = _step_bytes(step, "data")
        if len(payload) > _MAX_STEP_BYTES:
            raise ValueError("TCP send exceeds byte limit")
        return dict(op=op, data_b64=base64.b64encode(payload).decode("ascii"))

    maximum = step.get("max_bytes", 4096 if op == "recv_some" else _MAX_STEP_BYTES)
    if type(maximum) is not int or not 1 <= maximum <= _MAX_STEP_BYTES:
        raise ValueError("Invalid TCP max_bytes")
    if op == "recv_some":
        if step.keys() - {"op", "max_bytes", "idle_seconds"}:
            raise ValueError("Unexpected recv_some option")
        idle = _positive_seconds(step.get("idle_seconds", 0.5))
        if not 0.01 <= idle <= 5.0:
            raise ValueError("Invalid TCP idle_seconds")
        return dict(op=op, max_bytes=maximum, idle_seconds=idle)
    if op == "recv_until":
        if step.keys() - {"op", "max_bytes", "delim", "delim_b64", "timeout_seconds"}:
            raise ValueError("Unexpected recv_until option")
        delim = _step_bytes(step, "delim")
        if not delim:
            raise ValueError("Empty TCP delimiter")
        result = dict(op=op, max_bytes=maximum, delim_b64=base64.b64encode(delim).decode("ascii"))
        if "timeout_seconds" in step:
            result["timeout_seconds"] = _positive_seconds(step["timeout_seconds"])
        return result
    raise ValueError("Unknown TCP step operation")


def deliver_tcp_exchange_in_netns(
    ns: str, host: str, port: int, steps: Sequence[Mapping[str, Any]], *,
    timeout_seconds: float = 10.0,
) -> ProtocolObservation:
    """Execute a declarative exchange on a single socket under one monotonic deadline."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid TCP port")
    timeout = _positive_seconds(timeout_seconds)
    if not isinstance(steps, Sequence) or not 1 <= len(steps) <= MAX_TCP_EXCHANGE_STEPS:
        raise ValueError("Invalid TCP exchange step count")
    normalized = [_normalize_tcp_step(step) for step in steps]
    last_send_index = max((i for i, step in enumerate(normalized) if step["op"] == "send" and step["data_b64"]),
                          default=-1)
    request = dict(host=str(ipaddress.IPv4Address(host)), port=port, steps=normalized,
                   cap=MAX_TCP_EXCHANGE_TOTAL_BYTES, last_send_index=last_send_index)
    command = [*netns_prefix(ns), sys.executable, "-I", "-c", _TCP_EXCHANGE_WORKER]
    start = time.monotonic()
    request["deadline"] = start + timeout
    try:
        worker = subprocess.run(command, input=json.dumps(request), text=True, check=True,
                                capture_output=True, timeout=timeout + 1)
        result = json.loads(worker.stdout)
    except subprocess.TimeoutExpired:
        result = {"cause": "timeout"}
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError):
        result = {"cause": "connect_error"}

    completed = result.get("completed", 0)
    receive = result["cause"] or "complete"
    # completed counts only successful steps, so equality means the send failed.
    last_send_completed = completed > last_send_index and receive != "connect_error"
    # A server may end the conversation before another planned request.
    # Keep an observed post-send FIN distinct from failure to send or read.
    early_close = result.get("peer_closed") is True and receive in {"eof", "eof_empty", "delimiter_not_found"}
    incomplete = last_send_index >= 0 and not last_send_completed and not early_close
    if incomplete and receive != "connect_error":
        receive = "handshake_incomplete"
    headers = {"X-Steps-Completed": str(completed), "X-Steps-Total": str(len(normalized)),
               "X-Post-Send-Offset": str(result.get("post_send_offset") or 0),
               "X-Handshake-Status": "incomplete" if incomplete else "complete"}
    encoded = result.get("body_b64", "")
    data = base64.b64decode(encoded, validate=True)
    tail = result.get("unconsumed_tail_b64", "")
    payloads = (base64.b64decode(step["data_b64"]) for step in normalized[:completed]
                if step["op"] == "send" and step["data_b64"])
    return ProtocolObservation(
        "tcp", "TCP_EXCHANGE", "", port, None, encoded, len(data), data.decode("utf-8", "replace"),
        headers, receive, receive == "complete", receive == "timeout", (time.monotonic() - start) * 1000,
        result.get("first_send_offset"), result.get("first_send_readahead_offset"),
        result.get("peer_closed", False), result.get("send_count", 0), result.get("has_send"),
        result.get("post_send_offset"), result.get("post_send_readahead_offset"),
        _tcp_sent_lines(zip(payloads, result.get("send_starts", ())), data + base64.b64decode(tail, validate=True)),
        unconsumed_tail_b64=tail,
    )
