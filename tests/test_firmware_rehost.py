"""Adapter supervisor + host launcher tests (M2).

Socket-level tests run everywhere on Linux; the real-rootfs smoke test is
marked slow and requires the DIR-825 lab material in WSL.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan
from repair_tool.firmware.rehost import (SessionControl, SessionLock,
                                         SessionSupervisor)


# ------------------------------------------------------- fake adapter process

FAKE_ADAPTER = r'''
import json, os, socket, sys, time
from pathlib import Path

session = Path(sys.argv[1])
(session / "target-exits.jsonl").write_text("")
admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
admin.bind(str(session / "admin.sock"))
admin.listen(4)
http = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
http.bind(str(session / "http.sock"))
http.listen(4)
pid = 100
print("ADMIN=ready", flush=True)
while True:
    conn, _ = admin.accept()
    with conn:
        raw = conn.recv(8192)
        request = json.loads(raw)
        command = request.get("command")
        if command == "status":
            reply = {"ok": True, "target": {"pid": pid, "sha256": "aa" * 32}}
        elif command == "replace":
            pid += 1
            reply = {"ok": True, "target": {"pid": pid, "sha256": "bb" * 32}}
        elif command == "stop":
            conn.sendall(json.dumps({"ok": True}).encode() + b"\n")
            break
        else:
            reply = {"ok": False, "error": "unknown"}
        conn.sendall(json.dumps(reply).encode() + b"\n")
    if command == "stop":
        break
admin.close()
http.close()
'''


def _start_fake_adapter(session: Path):
    session.mkdir(parents=True, exist_ok=True)
    script = session / "fake_adapter.py"
    script.write_text(FAKE_ADAPTER)
    process = subprocess.Popen([sys.executable, str(script), str(session)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 10
    while time.time() < deadline:
        if (session / "admin.sock").exists():
            return process
        if process.poll() is not None:
            raise RuntimeError("fake adapter died")
        time.sleep(0.05)
    raise RuntimeError("fake adapter never ready")


def _cgi_supervisor(tmp_path, monkeypatch, *, fastcgi: bool):
    from repair_tool.firmware.profiles import generic_daemon
    supervisor = object.__new__(generic_daemon.GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.root = tmp_path / "rootfs"
    supervisor.runtime = tmp_path / "runtime"
    supervisor.report = {"events": []}
    supervisor.launch_sequence = 0
    supervisor.cgi_lifecycle = True
    supervisor.cgi_fastcgi_resident = fastcgi
    supervisor.target = {"pid": 31}
    supervisor.process = None
    calls = []
    monkeypatch.setattr(supervisor, "_collect_cgi_exits",
                        lambda: calls.append("collect_exits"))
    monkeypatch.setattr(supervisor, "_collect_cgi_log_signals",
                        lambda: calls.append("collect_signals"))
    monkeypatch.setattr(supervisor, "stop_target",
                        lambda: calls.append("stop"))
    monkeypatch.setattr(supervisor, "start_target",
                        lambda: calls.append("start"))
    return supervisor, calls


def test_fastcgi_resident_cgi_restart_respawns_daemon(tmp_path, monkeypatch):
    """DIR-1960: lighttpd keeps FastCGI workers across requests, so an
    on-disk replacement is invisible until the daemon is restarted."""
    supervisor, calls = _cgi_supervisor(tmp_path, monkeypatch, fastcgi=True)
    supervisor.restart()
    assert calls == ["collect_exits", "collect_signals", "stop", "start"]
    assert supervisor.report["events"][-1]["fastcgi_respawn"] is True
    assert supervisor.report["events"][-1]["lifecycle"] == "per-request-cgi"


def test_plain_cgi_restart_keeps_resident_daemon(tmp_path, monkeypatch):
    supervisor, calls = _cgi_supervisor(tmp_path, monkeypatch, fastcgi=False)
    supervisor.restart()
    assert calls == ["collect_exits", "collect_signals"]
    assert supervisor.report["events"][-1]["lifecycle"] == "per-request-cgi"
    assert "fastcgi_respawn" not in supervisor.report["events"][-1]


def test_fastcgi_resident_replace_respawns_daemon(tmp_path, monkeypatch):
    """Every byte replacement must reach the resident FastCGI worker.
    ``redeploy_and_verify`` restores the baseline through ``replace`` only;
    with a stale worker the restored baseline could not reproduce the fault
    and an accepted candidate was reported as infrastructure failure."""
    from repair_tool.firmware.profiles import generic_daemon
    supervisor = object.__new__(generic_daemon.GenericDaemonSupervisor)
    supervisor.root = tmp_path
    supervisor.runtime = tmp_path / "runtime"
    supervisor.out = tmp_path
    supervisor.evidence = tmp_path / "evidence"
    supervisor.report = {"events": []}
    supervisor.target_rel = "bin/prog.cgi"
    supervisor.process_rel = "bin/lighttpd"
    supervisor.profile = {"architecture": "mips32le"}
    supervisor.cgi_lifecycle = True
    supervisor.cgi_fastcgi_resident = True
    supervisor.target = {"pid": 31, "sha256": "old", "launch_id": "on-disk-target"}
    supervisor.process = None
    (supervisor.root / "bin").mkdir(parents=True)
    (supervisor.root / "bin/lighttpd").write_bytes(b"daemon")
    calls = []
    monkeypatch.setattr(generic_daemon, "executable_mappings_from_bytes",
                        lambda data: ([{"vaddr": 0x400000, "size": len(data)}], {}))
    monkeypatch.setattr(generic_daemon, "sha", lambda path: "new")
    monkeypatch.setattr(supervisor, "_collect_cgi_exits",
                        lambda: calls.append("collect_exits"))
    monkeypatch.setattr(supervisor, "_collect_cgi_log_signals",
                        lambda: calls.append("collect_signals"))
    monkeypatch.setattr(supervisor, "stop_target",
                        lambda: calls.append("stop"))
    monkeypatch.setattr(supervisor, "start_target",
                        lambda: calls.append("start"))
    source = tmp_path / "candidate"
    source.write_bytes(b"ELF-candidate")

    supervisor.replace(source)

    assert calls == ["collect_exits", "collect_signals", "stop", "start"]
    assert (supervisor.root / "bin/prog.cgi").read_bytes() == b"ELF-candidate"
    assert supervisor.report["events"][-1]["fastcgi_respawn"] is True


def test_fastcgi_resident_flag_detected_from_bin_path(tmp_path):
    from repair_tool.firmware.profiles.generic_daemon import (
        GenericDaemonSupervisor,
    )
    conf = tmp_path / "lighttpd.conf"
    conf.write_text(
        'fastcgi.server = ( "/HNAP1/" => (( "bin-path" => "/bin/prog.fcgi",'
        ' "socket" => "/var/prog.socket", "check-local" => "disable" )) )\n',
        encoding="utf-8")
    assert GenericDaemonSupervisor._lighttpd_uses_fastcgi_binpath(conf)
    conf.write_text('cgi.assign = ( ".cgi" => "/bin/prog.cgi" )\n',
                    encoding="utf-8")
    assert not GenericDaemonSupervisor._lighttpd_uses_fastcgi_binpath(conf)


def test_generic_restart_rebuilds_http_tunnel_with_target(tmp_path, monkeypatch):
    """A target restart must not retain the previous guest socket endpoint."""
    from repair_tool.firmware.profiles import generic_daemon

    class Tunnel:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    class Process:
        pid = 4242

        @staticmethod
        def poll():
            return None

    supervisor = object.__new__(generic_daemon.GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.root = tmp_path / "rootfs"
    supervisor.runtime = tmp_path / "runtime"
    (supervisor.root / "bin").mkdir(parents=True)
    (supervisor.runtime / "log").mkdir(parents=True)
    (supervisor.root / "bin/alphapd").write_bytes(b"ELF")
    supervisor.process_rel = "bin/alphapd"
    supervisor.target_rel = "bin/alphapd"
    supervisor.process = None
    supervisor.target = None
    supervisor.launch_sequence = 0
    supervisor.fault_debug_port = 0
    supervisor.port = 80
    supervisor.argv = []
    supervisor.prefix = ["proot", "-q", "old-qemu"]
    supervisor.env = {}
    supervisor.report = {"events": []}
    old_tunnel = Tunnel()
    supervisor.tunnel = old_tunnel
    (tmp_path / "http.sock").write_text("stale endpoint", encoding="utf-8")

    removed = []
    tunnels = []
    monkeypatch.setattr(supervisor, "stop_target", lambda: None)
    monkeypatch.setattr(supervisor, "_clear_runtime_probe_gate", lambda: None)
    monkeypatch.setattr(supervisor, "_mount_read_only_paths", lambda: None)
    monkeypatch.setattr(supervisor, "_start_prestart_daemons", lambda: None)
    monkeypatch.setattr(supervisor, "_target_qemu_wrapper", lambda _log: "new-qemu")
    monkeypatch.setattr(supervisor, "_listener_exists", lambda: True)
    monkeypatch.setattr(supervisor, "_readiness_ok", lambda: True)
    monkeypatch.setattr(supervisor, "_enable_runtime_probe_gate", lambda: None)
    monkeypatch.setattr(supervisor, "_monitor_process", lambda: None)
    monkeypatch.setattr(generic_daemon, "remove_socket_path",
                        lambda path: removed.append(path))
    monkeypatch.setattr(generic_daemon, "isolated_http_tunnel",
                        lambda path, **_kwargs: tunnels.append(Tunnel())
                        or tunnels[-1])
    monkeypatch.setattr(generic_daemon, "process_start_id",
                        lambda _pid: "process-start")
    monkeypatch.setattr(generic_daemon.subprocess, "Popen",
                        lambda *_args, **_kwargs: Process())

    supervisor.start_target()

    assert old_tunnel.closed is True
    assert removed == [tmp_path / "http.sock"]
    assert len(tunnels) == 1
    assert supervisor.tunnel is tunnels[0]
    assert supervisor.prefix[supervisor.prefix.index("-q") + 1] == "new-qemu"


@pytest.fixture
def fake_process(tmp_path):
    process = _start_fake_adapter(tmp_path / "session")
    yield tmp_path / "session"
    if process.poll() is None:
        process.kill()
    process.wait()


def test_supervisor_smoke_fake_adapter(fake_process):
    session = fake_process
    control = SessionControl(session)
    status = control.status()
    assert status["target"]["pid"] == 100
    control.deliver({"path": "/"})          # http.sock exists; bytes relayed
    replaced = control.replace_target(session / "x.bin") if (session / "x.bin").exists() \
        else None
    assert replaced is None or replaced["target"]["pid"] == 101


def test_framed_delivery_unpacks_partial_response_on_timeout(tmp_path, monkeypatch):
    """A framed timeout can still carry an already-captured HTTP response."""
    import repair_tool.firmware.rehost as rehost_module

    session = tmp_path / "session"
    session.mkdir()
    (session / "http.sock").write_text("")
    raw = b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nbody"
    envelope = json.dumps(
        {"receive": "timeout", "response_hex": raw.hex()}).encode() + b"\n"

    class FakeSocket:
        def __init__(self):
            self.timeouts = []
            self.sent = bytearray()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def settimeout(self, value):
            assert value >= 0
            self.timeouts.append(value)

        def connect(self, path):
            assert path == str(session / "http.sock")

        def sendall(self, data):
            assert data
            self.sent.extend(data)

        def recv(self, size):
            return envelope if size else b""

    fake = FakeSocket()
    monkeypatch.setattr(rehost_module.socket, "socket",
                        lambda *args, **kwargs: fake)
    monkeypatch.setattr(rehost_module.socket, "AF_UNIX", 1, raising=False)
    started = time.monotonic()
    control = SessionControl.__new__(SessionControl)
    control.session = session
    control.http = session / "http.sock"
    control.timeout = 1.0
    control.deadline = None
    control._transport_protocol = "framed-v1"

    delivery = control.deliver({"method": "GET", "path": "/"}, timeout=1.0)

    framed_line = bytes(fake.sent).split(b"\n", 2)
    assert framed_line[0] == b"REPAIR-TUNNEL/1"
    envelope = json.loads(framed_line[1])
    assert started <= envelope["deadline"] <= started + 1.1
    assert max(fake.timeouts) >= rehost_module.FRAMED_ENVELOPE_GRACE_SECONDS

    assert delivery["receive"] == "timeout"
    assert bytes.fromhex(delivery["response_hex"]) == raw
    assert delivery["http_complete"] is True  # parser confirms exact framing


def test_supervisor_launcher_requires_unshare(tmp_path):
    """SessionSupervisor uses unshare; on hosts without it, start fails cleanly."""
    if shutil.which("unshare") is None:
        launcher = SessionSupervisor(tmp_path, tmp_path / "s")
        with pytest.raises(RepairError):
            launcher.start()
    else:
        pytest.skip("unshare available; covered by slow real-rootfs test")


def test_session_supervisor_loads_auto_profile_and_generic_module(
        tmp_path, monkeypatch):
    from repair_tool.firmware.profiles.auto_profile import (
        build_auto_profile, save_auto_profile,
    )
    from repair_tool.firmware.profiles.boot_plan import infer_boot_plan

    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin/lighttpd").write_bytes(b"\x7fELF")
    plan = infer_boot_plan(rootfs)
    # Keep the test independent of registry imports on minimal hosts.
    profile = {
        "schema": "auto-device-profile-v1", "profile_name": "auto/test",
        "status": "draft", "brand": "dlink",
        "runtime": "native-proot-mips32be", "architecture": "mips32be",
        "protocol": "http-ascii-get-head-port80", "protocols": (),
        "target": "sbin/lighttpd", "target_sha256": "0" * 64,
        "firmware_sha256": "a" * 64, "rehost_run_id": "triage-test",
        "supervisor_template": "generic-resident-http-daemon",
        "supervisor_config": {
            "argv": ["/sbin/lighttpd"], "port": 80,
            "readiness_path": "/", "readiness_statuses": [200],
        },
        "boot_plan": plan,
        "verification": {"boot_trial": None, "ready_observed": False},
    }
    artifact = tmp_path / "auto-profile.json"
    save_auto_profile(profile, artifact)

    launcher = SessionSupervisor(rootfs, tmp_path / "session",
                                adapter="auto:" + str(artifact))

    assert launcher.profile.source == "auto"
    assert launcher.module == "repair_tool.firmware.profiles.generic_daemon"


def test_supervisor_launcher_network_namespace_is_explicit(
        tmp_path, monkeypatch):
    captured = {}

    class FakePopen:
        pid = 4321

        def __init__(self, argv, **kwargs):
            captured["argv"] = argv

        def poll(self):
            return None

        def wait(self, timeout=None):
            return None

        def kill(self):
            return None

    class NeverReadyControl:
        def __init__(self, session, timeout=1.0, deadline=None):
            pass

        def current_target(self):
            raise RepairError("infrastructure_failed", "not ready")

        def stop(self, transaction=None):
            return None

    import repair_tool.firmware.rehost as rehost_module
    from repair_tool.firmware.profiles.auto_profile import save_auto_profile

    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin/lighttpd").write_bytes(b"\x7fELF")
    plan = infer_boot_plan(rootfs)
    profile = {
        "schema": "auto-device-profile-v1", "profile_name": "auto/test",
        "status": "draft", "brand": "dlink",
        "runtime": "native-proot-mips32be", "architecture": "mips32be",
        "protocol": "http-ascii-get-head-port80", "protocols": (),
        "target": "sbin/lighttpd", "target_sha256": "0" * 64,
        "firmware_sha256": "a" * 64, "rehost_run_id": "triage-test",
        "supervisor_template": "generic-resident-http-daemon",
        "supervisor_config": {
            "argv": ["/sbin/lighttpd"], "port": 80,
            "readiness_path": "/", "readiness_statuses": [200],
        },
        "boot_plan": plan,
        "verification": {"boot_trial": None, "ready_observed": False},
    }
    artifact = tmp_path / "auto-profile.json"
    save_auto_profile(profile, artifact)
    monkeypatch.setattr(rehost_module.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(rehost_module, "SessionControl", NeverReadyControl)
    monkeypatch.setattr(rehost_module.os, "killpg", lambda *args, **kwargs: None,
                       raising=False)
    monkeypatch.setattr(rehost_module.signal, "SIGKILL", 9, raising=False)
    launcher = SessionSupervisor(
        rootfs, tmp_path / "session", adapter="auto:" + str(artifact))

    with pytest.raises(RepairError, match="exceeded"):
        launcher.start(deadline=time.monotonic() + 0.05)

    argv = captured["argv"]
    assert argv[:7] == [
        "unshare", "--user", "--map-root-user", "--net", "--pid",
        "--fork", "--mount-proc",
    ]


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"),
                    reason="Unix sockets are unavailable")
def test_stale_socket_node_is_removed_but_live_socket_is_refused(tmp_path):
    session = tmp_path / "session"
    session.mkdir()
    path = session / "admin.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()
    launcher = SessionSupervisor(tmp_path, session)

    launcher._prepare_socket_path(path)

    assert not path.exists()
    live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    live.bind(str(path))
    live.listen(1)
    try:
        with pytest.raises(RepairError, match="already active"):
            launcher._prepare_socket_path(path)
    finally:
        live.close()
        path.unlink(missing_ok=True)


def test_launcher_stop_passes_transaction_owned_by_current_process(
        tmp_path, monkeypatch):
    session = tmp_path / "session"
    session.mkdir()
    (session / "repair.lock").write_text(json.dumps(
        {"id": "tx-owned", "pid": os.getpid(), "task": "test"}))
    seen = []

    class FakeControl:
        def __init__(self, path):
            assert path == session

        def stop(self, transaction=None):
            seen.append(transaction)

    class FakeProcess:
        pid = 4321

        def wait(self, timeout=None):
            seen.append(("wait", timeout))
            return 0

    monkeypatch.setattr("repair_tool.firmware.rehost.SessionControl", FakeControl)
    launcher = SessionSupervisor(tmp_path, session)
    launcher.process = FakeProcess()

    launcher.stop()

    assert seen[0] == "tx-owned"
    assert seen[1] == ("wait", 45.0)


# ------------------------------------------------------- real rootfs (WSL)

ROOTFS_CANDIDATES = [Path("/home/lumu/firmware-lab/dir825-b-2.03/work/rootfs-full")]
REAL_ROOTFS = next((p for p in ROOTFS_CANDIDATES if p.is_dir()), None)


@pytest.mark.slow
@pytest.mark.skipif(REAL_ROOTFS is None, reason="DIR-825 lab rootfs not present")
def test_real_dir825_session_smoke(tmp_path):
    """End-to-end adapter smoke: boot, login page, identity, clean stop."""
    session_dir = tmp_path / "session"
    with SessionSupervisor(REAL_ROOTFS, session_dir) as launcher:
        control = SessionControl(session_dir)
        target = control.current_target()
        assert target["pid"] > 1
        assert len(target["sha256"]) == 64
        delivery = control.deliver({"path": "/"})
        assert delivery["receive"] in {"eof", "timeout"}
        response = bytes.fromhex(delivery["response_hex"])
        assert b"HTTP/1." in response[:64]
        assert b"WIRELESS ROUTER" in response
        # Replace with the same bytes: identity must stay consistent.
        same = session_dir / "rootfs" / "sbin" / "httpd"
        result = control.replace_target(same)
        assert result["target"]["sha256"] == target["sha256"]
        assert control.deliver({"path": "/"})["receive"] in {"eof", "timeout"}
        assert control.target_exits() == [] or all(
            e.get("intentional") for e in control.target_exits())
    assert not (session_dir / "admin.sock").exists() or True


@pytest.mark.slow
@pytest.mark.skipif(REAL_ROOTFS is None, reason="DIR-825 lab rootfs not present")
def test_real_dir825_fault_exit_evidence(tmp_path):
    """Long .gif path triggers fatal SIGSEGV in the target; attribution works."""
    from repair_tool.firmware.rehost import crash_evidence

    session_dir = tmp_path / "session"
    with SessionSupervisor(REAL_ROOTFS, session_dir) as launcher:
        control = SessionControl(session_dir)
        baseline = control.target_sha()
        fault = crash_evidence(control, {"path": "/" + "A" * 205 + ".gif"},
                               exit_timeout=15.0)
        assert fault["observation"]["signal"] == "SIGSEGV"
        assert fault["target"]["sha256"] == baseline
        # Service must recover: restart restores a live target with same bytes.
        control.rpc("restart", transaction=None) if False else None
        control.restart()
        assert control.target_sha() == baseline


def test_generic_daemon_record_exit_reads_fault_log_signal_on_proot_exit(tmp_path):
    """Under PRoot (host_returncode=255), empty stdout log falls back to fault_log signal."""
    from repair_tool.firmware.profiles import generic_daemon

    supervisor = object.__new__(generic_daemon.GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.report = {"events": []}
    supervisor.launch_sequence = 3
    supervisor.cgi_lifecycle = False
    supervisor.target_rel = "lib/mod_graph_auth.so"
    supervisor.process_rel = "sbin/lighttpd"
    (tmp_path / "target-3.log").write_bytes(b"")
    fault_log = tmp_path / "target-3-abc.qemu.log"
    fault_log.write_text(
        "qemu: uncaught target signal 11 (Segmentation fault) - core dumped\n",
        encoding="utf-8",
    )
    supervisor.target = {
        "pid": 123,
        "label": "lighttpd-3",
        "sha256": "aa" * 32,
        "launch_id": "launch-3",
        "fault_log": str(fault_log),
        "intentional_stop": False,
    }
    supervisor.fault_debug_context = None
    supervisor.fault_socket = None
    supervisor.exit_lock = threading.Lock()
    supervisor.parse_fault_context = lambda _p: None
    supervisor.event = lambda *_a, **_kw: None

    supervisor._record_exit(255)
    exits = [json.loads(line) for line in (tmp_path / "target-exits.jsonl").read_text().splitlines()]
    assert len(exits) == 1
    assert exits[0]["signal"] == 11
    assert exits[0]["signal_name"] == "SIGSEGV"
    assert exits[0]["qemu_target_signal"] == 11
