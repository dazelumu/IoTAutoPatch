"""Rehosted-session control: adapter RPC, session-bound delivery, exit
evidence, flock session lock, baseline capture and transactional rollback.

All requests travel through the session's own channels (admin.sock for
control, http.sock for HTTP bytes); the tool never touches arbitrary host
TCP ports, so every observation is bound to one session instance.
"""
from __future__ import annotations

import fcntl
import hashlib
import inspect
import json
import os
import signal
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

from ..errors import RepairError
from ..storage import sha
from .deployment import replacement_failure, verify_replacement
from .protocol import protocol_driver

FATAL_SIGNALS = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"}
MUTATION_RPC_TIMEOUT_SECONDS = 300.0
FIRMWARE_DEADLINE_MESSAGE = "firmware.total_timeout_seconds exceeded"
FRAMED_ENVELOPE_GRACE_SECONDS = 1.0
HTTP_DRIVER = protocol_driver("http-ascii-get-head-port80")
DEFAULT_HTTP_PROTOCOL = HTTP_DRIVER.name


def _self_delimited(data: bytes, method: str) -> bool:
    """True when the bytes already hold one fully framed HTTP response."""
    from .http import parse_response
    parsed = parse_response(data, method)
    if parsed is None:
        return False
    return bool(
        parsed.headers.get(b"content-length")
        or parsed.headers.get(b"transfer-encoding")
        or method == "HEAD"
        or parsed.status in {204, 304})


def firmware_deadline_exceeded(exc: Exception) -> bool:
    """Whether an exception is the controller-wide firmware deadline."""
    return (getattr(exc, "status", None) == "infrastructure_failed"
            and str(exc) == FIRMWARE_DEADLINE_MESSAGE)


def timeout_within_deadline(timeout: float,
                            deadline: float | None) -> float:
    """Bound a local wait duration by an optional absolute firmware deadline."""
    timeout = max(0.0, float(timeout))
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RepairError("infrastructure_failed", FIRMWARE_DEADLINE_MESSAGE)
    return min(timeout, remaining)


def observe_exits(control: SessionControl, before: int,
                  timeout: float, *,
                  deadline: float | None = None) -> list[dict]:
    """Observe the requested window and return target exits recorded after *before*."""
    # An abbreviated survival window cannot establish the requested verdict.
    if deadline is not None and deadline - time.monotonic() < timeout:
        raise RepairError("infrastructure_failed", FIRMWARE_DEADLINE_MESSAGE)
    timeout = timeout_within_deadline(timeout, deadline)
    observation_deadline = time.monotonic() + timeout
    while True:
        new = control.target_exits()[before:]
        if new:
            return new
        now = time.monotonic()
        if deadline is not None and now >= deadline:
            raise RepairError("infrastructure_failed", FIRMWARE_DEADLINE_MESSAGE)
        if now >= observation_deadline:
            return []
        sleep_for = min(0.1, observation_deadline - now)
        if deadline is not None:
            sleep_for = min(sleep_for, max(0.0, deadline - now))
        if sleep_for <= 0:
            return new
        time.sleep(sleep_for)


def request_bytes(request: dict, protocol: str | None = None) -> bytes:
    """Single wire representation for reproduction AND verification requests.

    ``protocol=None`` deliberately retains the original GET/HEAD driver.  The
    newer form/auth protocol must be selected explicitly.
    """
    selected = protocol or DEFAULT_HTTP_PROTOCOL
    return protocol_driver(selected).encode_request(request)


def deliver_request(control: SessionControl, request: dict, *,
                    protocol: str | None = None, **kwargs) -> dict:
    """Deliver a request while retaining the pre-protocol adapter contract.

    Older test adapters and closed profiles expose ``deliver(request)`` and
    only support the original GET/HEAD wire form.  Keep that path intact for
    the default protocol, and require explicit ``protocol`` support before
    sending a newer form or HNAP request.  Never silently downgrade a
    requested protocol: that would turn an adapter limitation into a bogus
    functional result.
    """
    if protocol in (None, DEFAULT_HTTP_PROTOCOL):
        return control.deliver(request, **kwargs)
    try:
        parameters = inspect.signature(control.deliver).parameters
    except (TypeError, ValueError):
        parameters = {}
    accepts_protocol = any(
        parameter.kind == inspect.Parameter.VAR_KEYWORD
        or parameter.name == "protocol"
        for parameter in parameters.values())
    if not accepts_protocol:
        raise RepairError(
            "preparation_failed",
            f"session adapter does not support protocol {protocol}")
    return control.deliver(request, protocol=protocol, **kwargs)


class SessionLock:
    """Permanent lock file + flock. Ownership IS the kernel lock; the file
    content (pid/task/id) is diagnostic only. Never unlink, never take over by
    dead-PID guesswork: the kernel releases flock when a holder dies."""

    def __init__(self, session_dir: Path):
        self.path = session_dir / "repair.lock"
        self.id = f"tx-{os.getpid()}-{int(time.time())}"
        self._fd: int | None = None

    def acquire(self, task: str) -> None:
        """Acquire the session lock for the named task or report a conflicting owner."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise RepairError("infrastructure_failed",
                              f"Session is locked by another task: {self.path}")
        os.ftruncate(fd, 0)
        os.write(fd, json.dumps({"id": self.id, "pid": os.getpid(), "task": task,
                                 "started": time.time()}).encode())
        os.fsync(fd)
        self._fd = fd

    def release(self) -> None:
        """Close the owned descriptor to release the kernel lock."""
        if self._fd is not None:
            os.close(self._fd)            # kernel drops the flock; file stays
            self._fd = None


class SessionControl:
    """Client for one adapter session: admin.sock RPC + http.sock delivery."""

    def __init__(self, session_dir: str | Path, timeout: float = 35.0):
        self.session = Path(session_dir)
        self.admin = self.session / "admin.sock"
        self.http = self.session / "http.sock"
        self.timeout = timeout
        self.deadline: float | None = None
        self._transport_protocol: str | None = None
        if not self.admin.exists():
            raise RepairError("infrastructure_failed",
                              f"Session admin socket missing: {self.admin}")

    # -- control channel ---------------------------------------------------
    # Mutating RPCs drive a full service restart inside the adapter (stop,
    # replace bytes, boot, readiness poll, one crash-recovery retry); the
    # default short timeout would cut them off mid-flight.
    SLOW_COMMANDS = {"replace", "restart", "restart_debug", "stop"}

    def rpc(self, command: str, **fields) -> dict:
        """Send a control request and return the validated response record."""
        timeout = max(self.timeout, MUTATION_RPC_TIMEOUT_SECONDS) \
            if command in self.SLOW_COMMANDS \
            else self.timeout
        timeout = self._bounded_timeout(timeout)
        operation_deadline = time.monotonic() + timeout
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(self._remaining(operation_deadline))
                client.connect(str(self.admin))
                client.settimeout(self._remaining(operation_deadline))
                client.sendall(json.dumps({"command": command, **fields}).encode() + b"\n")
                data = bytearray()
                while b"\n" not in data:
                    client.settimeout(self._remaining(operation_deadline))
                    block = client.recv(8192)
                    if not block:
                        break
                    data.extend(block)
                    if len(data) > 1024 * 1024:
                        raise ValueError("oversized admin reply")
        except (OSError, ValueError) as exc:
            raise RepairError("infrastructure_failed",
                              f"Admin RPC {command} failed: {exc}") from exc
        if not data:
            raise RepairError("infrastructure_failed", f"Admin RPC {command}: empty reply")
        try:
            result = json.loads(data)
        except json.JSONDecodeError as exc:
            raise RepairError("infrastructure_failed",
                              f"Admin RPC {command}: malformed reply") from exc
        if not isinstance(result, dict):
            raise RepairError("infrastructure_failed", "Admin reply must be an object")
        if not result.get("ok"):
            error = RepairError(
                "infrastructure_failed",
                f"Admin RPC {command}: {result.get('error', 'unknown error')}")
            if isinstance(result.get("failure"), dict):
                error.failure = result["failure"]
            raise error
        return result

    def status(self) -> dict:
        """Return the current supervisor status record."""
        return self.rpc("status")

    def current_target(self) -> dict:
        """Resident or per-request target identity with SHA256 binding."""
        status = self.status()
        instance = status.get("target")
        per_request_cgi = (
            isinstance(instance, dict)
            and instance.get("lifecycle") == "per-request-cgi")
        if (not isinstance(instance, dict)
                or type(instance.get("pid")) is not int
                or (instance["pid"] <= 0 and not per_request_cgi)
                or not isinstance(instance.get("sha256"), str)):
            raise RepairError("infrastructure_failed",
                              "Adapter reports no valid target instance")
        return instance

    def target_sha(self) -> str:
        """Return the digest of the current target instance."""
        return self.current_target()["sha256"]

    def replace_target(self, source: Path, transaction: str | None = None,
                       *, target_rel: str | None = None) -> dict:
        """Request a transactional replacement and return the supervisor result."""
        source = Path(source)
        result = self.rpc("replace", source=str(source.resolve()),
                          **({"transaction": transaction} if transaction else {}))
        expected_sha = sha(source)
        verify_replacement(
            source=source, expected_sha256=expected_sha,
            rpc_result=result, control=self,
            target_rel=target_rel or "",
            phase="replace_target", require_live_and_disk=target_rel is not None)
        return result

    def restart(self, transaction: str | None = None) -> dict:
        """Request a target restart under the supplied transaction when present."""
        return self.rpc("restart",
                        **({"transaction": transaction} if transaction else {}))

    def restart_debug(self, transaction: str | None, *, fault_debug: bool,
                      fault_debug_port: int) -> dict:
        """Restart an adapter that supports explicit fault diagnostics."""
        return self.rpc(
            "restart_debug",
            **{"transaction": transaction, "fault_debug": fault_debug,
               "fault_debug_port": fault_debug_port})

    def check(self) -> dict:
        """Request the configured session health check."""
        return self.rpc("check")

    def stop(self, transaction: str | None = None) -> dict:
        """Request a target stop, associating it with the optional transaction."""
        return self.rpc("stop",
                        **({"transaction": transaction} if transaction else {}))

    # -- data channel ------------------------------------------------------
    def deliver(self, request: dict, timeout: float = 6.0,
                *, protocol: str | None = None) -> dict:
        """Deliver raw HTTP bytes through THIS session's private tunnel."""
        selected_protocol = protocol or DEFAULT_HTTP_PROTOCOL
        raw = request_bytes(request, selected_protocol)
        if self._transport_protocol is None:
            self._transport_protocol = self.status().get("transport_protocol", "raw")
        framed = self._transport_protocol == "framed-v1"
        # A request that names a vendor port (UPnP 49152, SSDP 1900) can
        # only be routed through the framed envelope; a raw byte stream
        # would silently reach the readiness port instead.
        requested_port = request.get("port")
        if isinstance(requested_port, int) and not isinstance(requested_port, bool) \
                and requested_port not in (0, 80) and self._transport_protocol == "raw":
            framed = True
        driver_caps = protocol_driver(selected_protocol).capability_report()
        udp_transport = driver_caps.get("transport") == "udp"
        if udp_transport:
            framed = True
        default_port = int(driver_caps.get("default_port") or (1900 if udp_transport else 0))
        upstream_deadline = time.monotonic() + self._bounded_timeout(timeout)
        operation_deadline = upstream_deadline
        if framed:
            operation_deadline = upstream_deadline + FRAMED_ENVELOPE_GRACE_SECONDS
            if self.deadline is not None:
                operation_deadline = min(operation_deadline, self.deadline)
        if not self.http.exists():
            raise RepairError("infrastructure_failed",
                              f"Session HTTP tunnel missing: {self.http}")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(self._remaining(operation_deadline))
            client.connect(str(self.http))
            client.settimeout(self._remaining(operation_deadline))
            if framed:
                client.sendall(b"REPAIR-TUNNEL/1\n" + json.dumps({
                    "request_hex": raw.hex(), "deadline": upstream_deadline,
                    "port": int(request.get("port") or default_port),
                    **({"transport": "udp"} if udp_transport else {}),
                    **({"udp_mode": "l2tp_peer_reply"}
                       if udp_transport and request.get("await_peer_sccrq") is True else {}),
                }).encode() + b"\n")
            else:
                client.sendall(raw)
            response = bytearray()
            receive = "eof"
            method = request.get("method", "GET")
            try:
                limit = 256 * 1024 if framed else 65536
                while len(response) <= limit:
                    client.settimeout(self._remaining(operation_deadline))
                    block = client.recv(4096)
                    if not block:
                        break
                    response.extend(block)
                    if framed and b"\n" in response:
                        break
                    # Self-delimiting responses (Content-Length, chunked, HEAD,
                    # 204, 304) are complete as soon as their framing is; some
                    # embedded servers announce "Connection: close" but keep
                    # the socket open, so waiting for EOF would only burn the
                    # request timeout. Close-delimited bodies still need EOF.
                    if not framed and _self_delimited(
                            bytes(response), method):
                        receive = "complete"
                        break
                if len(response) > limit:
                    receive = "size_limit"
            except OSError as exc:
                receive = type(exc).__name__
            if framed and b"\n" in response:
                try:
                    envelope = json.loads(response)
                    receive = envelope["receive"]
                    response = bytearray.fromhex(envelope["response_hex"])
                except (ValueError, KeyError, TypeError):
                    receive, response = "transport_error", bytearray()
        from .http import response_complete
        return {"sent": True, "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "receive": receive, "response_hex": bytes(response).hex(),
                "protocol": selected_protocol,
                "http_complete": response_complete(
                    bytes(response), method, receive),
                "transport": str(self.http)}

    def _remaining(self, operation_deadline: float) -> float:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise RepairError("infrastructure_failed", FIRMWARE_DEADLINE_MESSAGE)
        remaining = operation_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Session operation deadline exceeded")
        return remaining

    # -- exit evidence -----------------------------------------------------
    def target_exits(self) -> list[dict]:
        """Read recorded target exits, returning an empty list when the log is absent."""
        path = self.session / "target-exits.jsonl"
        if not path.is_file():
            return []
        exits = []
        for line in path.read_text(errors="replace").splitlines():
            try:
                exits.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return exits

    def _bounded_timeout(self, timeout: float) -> float:
        """Clamp a transport wait to an optional absolute workflow deadline."""
        timeout = max(0.0, float(timeout))
        if self.deadline is None:
            return timeout
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise RepairError("infrastructure_failed", FIRMWARE_DEADLINE_MESSAGE)
        return min(timeout, remaining)


class SessionSupervisor:
    """Host-side launcher/monitor for a device-profile session subprocess.

    Starts the PID-1 adapter inside isolated user/net/pid/mount namespaces
    (unshare), waits for admin.sock readiness, exposes stop()/alive checks.
    The repair.lock flock guards transactional mutations; the adapter
    refuses replace/restart/stop without the matching transaction id.
    """

    def __init__(self, rootfs: Path, session_dir: Path, adapter: str = "dir825",
                 trace: bool = False, activity_timeout: float = 900.0,
                 fault_debug_port: int | None = None,
                 qemu_user_dir: str | None = None,
                 base_rootfs: str | Path | None = None):
        import sys
        from .profiles.registry import resolve_profile
        self.rootfs = rootfs
        self.session = session_dir
        self.adapter = adapter
        self.profile = resolve_profile(adapter)
        self.trace = trace
        self.activity_timeout = activity_timeout
        self.fault_debug_port = fault_debug_port
        self.qemu_user_dir = qemu_user_dir
        self.base_rootfs = Path(base_rootfs) if base_rootfs else None
        self.module = self.profile.supervisor_module
        self.package_parent = Path(sys.modules["repair_tool"].__file__).resolve().parent.parent
        self.process: subprocess.Popen | None = None
        self._log_handle = None
        self.started = time.time()
        self.last_active = time.time()

    def _prepare_socket_path(self, path: Path) -> None:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(mode):
            raise RepairError("infrastructure_failed",
                              f"Session path is not a Unix socket: {path}")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        try:
            probe.connect(str(path))
        except OSError:
            path.unlink(missing_ok=True)
        else:
            raise RepairError("infrastructure_failed",
                              f"Session socket is already active: {path}")
        finally:
            probe.close()

    def start(self, deadline: float | None = None) -> "SessionSupervisor":
        """Start the configured supervisor and return the ready supervisor instance."""
        self.session.mkdir(parents=True, exist_ok=True)
        # A killed adapter can leave pathname sockets behind. Refuse live
        # endpoints and remove only disconnected socket nodes before launch.
        self._prepare_socket_path(self.session / "admin.sock")
        self._prepare_socket_path(self.session / "http.sock")
        argv = ["unshare", "--user", "--map-root-user", "--net", "--pid",
                "--fork", "--mount-proc",
                sys.executable, "-m", self.module,
                "--rootfs", str(self.rootfs), "--session", str(self.session)]
        if self.trace:
            argv.append("--trace")
        if self.fault_debug_port is not None:
            argv.extend(("--fault-debug-port", str(self.fault_debug_port)))
        # Installation-level setting: directory holding the patched
        # qemu-user build (unaligned access emulation).  Never part of a
        # case or profile.  Only the generic supervisor accepts it; the
        # device-specific supervisors select qemu themselves.
        qemu_user_dir = self.qemu_user_dir or os.environ.get(
            "REPAIR_QEMU_USER_DIR")
        if qemu_user_dir and self.module.endswith(".generic_daemon"):
            argv.extend(("--qemu-user-dir", qemu_user_dir))
        if self.profile.source == "auto":
            shutil.copy2(self.profile.profile_artifact,
                         self.session / "auto-profile.json")
            if self.base_rootfs is not None:
                try:
                    ap_doc = json.loads(
                        (self.session / "auto-profile.json").read_text(encoding="utf-8"))
                    if isinstance(ap_doc, dict):
                        ap_doc.setdefault("supervisor_config", {})["base_rootfs"] = str(self.base_rootfs)
                        (self.session / "auto-profile.json").write_text(
                            json.dumps(ap_doc, indent=2), encoding="utf-8")
                except (OSError, json.JSONDecodeError):
                    pass
            from .profiles.generic_daemon import (
                compile_runtime_nvram_wrapper,
            )
            try:
                profile_artifact = json.loads(
                    (self.session / "auto-profile.json").read_text(
                        encoding="utf-8"))
                runtime_dir = self.session / "runtime"
                runtime_dir.mkdir(parents=True, exist_ok=True)
                compile_runtime_nvram_wrapper(
                    profile_artifact, runtime_dir / "nvram-wrapper")
            except (OSError, json.JSONDecodeError, subprocess.SubprocessError):
                # The vendor command remains in place when a compatibility
                # reader cannot be prepared; readiness diagnostics report it.
                pass
        self._log_handle = (self.session / "supervisor.log").open("wb")
        try:
            self.process = subprocess.Popen(argv, stdout=self._log_handle,
                                            stderr=subprocess.STDOUT,
                                            start_new_session=True,
                                            cwd=str(self.package_parent))
        except OSError as exc:
            self._log_handle.close()
            self._log_handle = None
            raise RepairError("infrastructure_failed",
                              f"Cannot launch adapter session: {exc}") from exc
        readiness_deadline = time.monotonic() + 120
        deadline_exceeded = False
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RepairError("infrastructure_failed",
                                  FIRMWARE_DEADLINE_MESSAGE)
            readiness_deadline = min(readiness_deadline,
                                     time.monotonic() + remaining)
        while time.monotonic() < readiness_deadline:
            if (self.session / "admin.sock").exists():
                try:
                    probe_timeout = 2.0
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            deadline_exceeded = True
                            break
                        probe_timeout = max(0.01, min(probe_timeout, remaining))
                    SessionControl(self.session, timeout=probe_timeout).current_target()
                    if (deadline is not None
                            and time.monotonic() >= deadline):
                        deadline_exceeded = True
                        break
                    return self
                except RepairError:
                    pass
            if self.process.poll() is not None:
                break
            time.sleep(min(0.2, max(0.0, readiness_deadline - time.monotonic())))
            if deadline is not None and time.monotonic() >= deadline:
                deadline_exceeded = True
                break
        if self._log_handle is not None:
            self._log_handle.close()
            self._log_handle = None
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if deadline_exceeded:
            raise RepairError("infrastructure_failed", FIRMWARE_DEADLINE_MESSAGE)
        raise RepairError("infrastructure_failed",
                          "Adapter session did not become ready with a live target; "
                          "see supervisor.log")

    def keepalive(self):
        """Refresh the activity timestamp for the session."""
        self.last_active = time.time()

    def alive(self) -> bool:
        """Check process liveness and the session inactivity deadline."""
        if self.process is None:
            return False
        # Two independent facts: outer process alive AND activity within bounds.
        if self.process.poll() is not None:
            return False
        return (time.time() - self.last_active) <= self.activity_timeout

    def _owned_transaction(self) -> str | None:
        try:
            owner = json.loads((self.session / "repair.lock").read_text())
        except (OSError, json.JSONDecodeError):
            return None
        if isinstance(owner, dict) and owner.get("pid") == os.getpid() \
                and isinstance(owner.get("id"), str):
            return owner["id"]
        return None

    def stop(self, timeout: float = 45.0) -> None:
        """Wait for supervisor shutdown within the supplied timeout."""
        if self.process is None:
            return
        try:
            SessionControl(self.session).stop(
                transaction=self._owned_transaction())
        except RepairError:
            pass
        try:
            self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        finally:
            if self._log_handle is not None:
                self._log_handle.close()
                self._log_handle = None
            for path in (self.session / "admin.sock", self.session / "http.sock"):
                try:
                    if stat.S_ISSOCK(path.lstat().st_mode):
                        path.unlink()
                except FileNotFoundError:
                    pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()


def wait_target_exit(control: SessionControl, baseline_count: int,
                     *, timeout: float = 10.0,
                     deadline: float | None = None) -> dict | None:
    """Wait for one NEW target exit record after baseline_count."""
    wait_deadline = time.monotonic() + timeout
    while time.monotonic() < wait_deadline:
        if deadline is not None and time.monotonic() >= deadline:
            raise RepairError("infrastructure_failed", FIRMWARE_DEADLINE_MESSAGE)
        exits = control.target_exits()
        if len(exits) > baseline_count:
            return exits[-1]
        time.sleep(0.2)
    return None


def crash_evidence(control: SessionControl, request: dict, *,
                   exit_timeout: float = 10.0,
                   deadline: float | None = None,
                   protocol: str | None = None,
                   response_timeout: float | None = None) -> dict:
    """Deliver one request and require a PoC-attributable fatal exit.

    Attribution: unintentional AND fatal signal AND matching pid/sha256 of
    the live target. Service-management stops (intentional SIGTERM/SIGKILL)
    and clean exits are never fault evidence.
    """
    target = control.current_target()
    before = len(control.target_exits())
    delivery_kwargs = ({} if response_timeout is None else
                       {"timeout": max(0.0, float(response_timeout))})
    delivery = deliver_request(
        control, request, protocol=protocol, **delivery_kwargs)
    record = wait_target_exit(control, before, timeout=exit_timeout,
                              deadline=deadline)
    if record is None:
        detail = {
            "delivery": {key: delivery.get(key) for key in
                         ("sent", "bytes", "receive", "protocol",
                          "http_complete")},
            "response_bytes": len(delivery.get("response_hex", "")) // 2,
            "target": {key: target.get(key) for key in
                       ("pid", "resident_pid", "lifecycle", "launch_id",
                        "sha256")},
            "exits_total": len(control.target_exits()),
            "exits_before": before,
            "exit_timeout": exit_timeout,
        }
        try:
            status = control.status()
            detail["adapter_status"] = {
                key: status.get(key) for key in ("target",)
            }
        except (RepairError, OSError):
            detail["adapter_status"] = None
        error = RepairError(
            "reproduction_failed",
            "Request delivered but target did not exit; no fault evidence")
        error.details = detail
        raise error
    signal_name = record.get("signal_name")
    identity_matches = (
        target.get("lifecycle") == "per-request-cgi"
        and target.get("pid") == 0
        and record.get("lifecycle") == "per-request-cgi"
        and type(record.get("actual_pid")) is int
        and record["actual_pid"] > 0
        and record.get("sha256") == target.get("sha256"))
    identity_matches = identity_matches or (
        target.get("lifecycle") != "per-request-cgi"
        and record.get("pid") == target.get("pid")
        and record.get("sha256") == target.get("sha256"))
    if not identity_matches:
        raise RepairError("reproduction_failed",
                          "Exit evidence does not match the live target pid/sha256")
    if record.get("intentional") or signal_name not in FATAL_SIGNALS:
        raise RepairError("reproduction_failed",
                          f"Target exited without an attributable fault "
                          f"(signal={signal_name}, intentional={record.get('intentional')})")
    target_view = {"pid": target["pid"], "sha256": target["sha256"]}
    if target.get("lifecycle") == "per-request-cgi":
        target_view["lifecycle"] = "per-request-cgi"
    return {"target": target_view,
            "input": {k: request.get(k, "GET" if k == "method" else "/")
                      for k in ("method", "path")},
            "delivery": delivery,
            "observation": {"signal": signal_name,
                            "debug_context": record.get("debug_context")},
            "exit_record": record}


def restore(control: SessionControl, baseline: Path, target_rel: str,
            transaction: str | None = None) -> dict:
    """Rollback: replace with baseline bytes, verify hashes and health."""
    control.replace_target(baseline, transaction=transaction,
                           target_rel=target_rel)
    rootfs_file = control.session / "rootfs" / target_rel
    if control.target_sha() != sha(baseline) or sha(rootfs_file) != sha(baseline):
        raise RepairError("integrity_failed", "Rollback hash mismatch")
    return {"restored": True, "sha256": sha(baseline)}
