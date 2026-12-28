"""Single-request HTTP, UDP and TCP exchanges in private Linux network namespaces."""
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
from collections.abc import Mapping
from typing import Literal

from ..runtime_observations import HttpObservation, ProtocolObservation, Transport

_WORKER = """
import base64, http.client, json, socket, sys
q = json.load(sys.stdin)
body = base64.b64decode(q["body"]) if q["body"] is not None else None
peer = (q["host"], q["port"])
timeout = q["timeout"]
try:
    if q["scheme"] in ("udp", "tcp"):
        udp = q["scheme"] == "udp"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(peer)
            if udp:
                s.send(body or b"")
            else:
                s.sendall(body or b"")
            data = s.recv(65535)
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
                  receive="upstream_error" if status and status >= 500 else "complete")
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


def netns_prefix(ns: str) -> list[str]:
    """Enter a private namespace, dropping privileges before any user-owned executable."""
    if not re.fullmatch(r"v3_[0-9a-f]{8}", ns):
        raise ValueError("Invalid private namespace")
    if os.geteuid() == 0:
        raise PermissionError("Run the live session as an unprivileged account")
    return ["sudo", "-n", "ip", "netns", "exec", ns, "setpriv", "--no-new-privs",
            "--reuid", str(os.getuid()), "--regid", str(os.getgid()), "--clear-groups"]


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
    return ProtocolObservation(
        scheme, method, path, port, result.get("http_status") if ok else None,
        result.get("body_b64", ""), result.get("body_bytes", 0), result.get("body_text", ""),
        result.get("headers", {}), receive, ok, receive == "timeout",
        (time.monotonic() - start) * 1000,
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
