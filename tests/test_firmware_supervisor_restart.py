"""Regression coverage for DIR-825 target restart after a fault."""
from __future__ import annotations

from pathlib import Path
import subprocess
import signal
import sys
from types import SimpleNamespace
import urllib.request

from repair_tool.firmware.profiles.dlink.dir825b_2_03 import (
    device_supervisor as supervisor_module,
)
from repair_tool.firmware.profiles.dlink.dir825b_2_03.device_supervisor import (
    Dir825Supervisor,
    TargetCleanupError,
    TargetStartError,
)


def test_default_lan_bridge_uses_safe_firmware_value(tmp_path: Path):
    nvram = tmp_path / "etc/nvram.default"
    nvram.parent.mkdir(parents=True)
    nvram.write_text("lan_ifnames=eth0 eth1\nlan_bridge=br1\n", encoding="utf-8")

    assert supervisor_module.default_lan_bridge(tmp_path) == "br1"


def test_default_lan_bridge_falls_back_on_missing_or_unsafe_value(tmp_path: Path):
    assert supervisor_module.default_lan_bridge(tmp_path) == "br0"

    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/nvram.default").write_text(
        "lan_bridge=bad bridge;command\n", encoding="utf-8")
    assert supervisor_module.default_lan_bridge(tmp_path) == "br0"


def test_ensure_lan_bridge_is_idempotent(tmp_path: Path, monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(list(args))
        if args[:3] == ["ip", "link", "show"]:
            return subprocess.CompletedProcess(args, 1)
        if args[:3] == ["ip", "addr", "add"]:
            return subprocess.CompletedProcess(
                args, 2, stderr="RTNETLINK answers: File exists")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(supervisor_module.subprocess, "run", fake_run)

    supervisor_module.ensure_lan_bridge("br0")

    assert calls == [
        ["ip", "link", "show", "dev", "br0"],
        ["ip", "link", "add", "br0", "type", "bridge"],
        ["ip", "addr", "add", "192.168.0.1/24", "dev", "br0"],
        ["ip", "link", "set", "br0", "up"],
    ]


def test_start_reuses_ready_rc_httpd(tmp_path: Path, monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    instance.runtime = tmp_path / "runtime"
    instance.root = tmp_path / "rootfs"
    instance.evidence = tmp_path / "wireless"
    instance.processes = []
    instance.target = None
    instance.pending_target = None
    instance.backend = None
    instance.tunnel = None
    calls = []
    events = []

    monkeypatch.setattr(
        supervisor_module, "default_lan_bridge", lambda root: "br0")
    monkeypatch.setattr(supervisor_module, "ensure_lan_bridge", lambda bridge: None)
    monkeypatch.setattr(
        supervisor_module.subprocess, "run",
        lambda args, **kwargs: subprocess.CompletedProcess(args, 0))
    monkeypatch.setattr(
        supervisor_module.WirelessControlBackend,
        "__init__", lambda self, socket, evidence: None)
    monkeypatch.setattr(
        supervisor_module.WirelessControlBackend, "start", lambda self: None)
    monkeypatch.setattr(instance, "launch", lambda args, label: calls.append(label))
    monkeypatch.setattr(instance, "guest_pid", lambda name: 132)
    monkeypatch.setattr(
        supervisor_module, "_is_httpd_process", lambda pid: pid == 132)
    monkeypatch.setattr(instance, "ready", lambda attempt=None: 132)

    def register_target(pid, label, attempt=None):
        instance.target = {"pid": pid, "label": label}
        calls.append(("register", pid, label))

    monkeypatch.setattr(instance, "register_target", register_target)
    monkeypatch.setattr(
        supervisor_module, "remove_socket_path", lambda path: calls.append("socket"))
    monkeypatch.setattr(
        supervisor_module, "isolated_http_tunnel", lambda path: object())
    monkeypatch.setattr(instance, "event",
                        lambda name, **fields: events.append((name, fields)))
    monkeypatch.setattr(instance, "stop_target",
                        lambda: calls.append("stopped"))
    monkeypatch.setattr(instance, "start_target",
                        lambda: calls.append("manual_start"))

    instance.start()

    assert calls == ["rc", ("register", 132, "rc"), "socket"]
    assert events[-1] == (
        "session_ready", {"target_pid": 132, "source": "rc"})


def test_restart_restores_session_ready_nvram(tmp_path: Path, monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.runtime = tmp_path / "runtime"
    nvram = instance.runtime / "etc/nvram.conf"
    nvram.parent.mkdir(parents=True)
    snapshot = b"countdown_time=40\n"
    nvram.write_bytes(snapshot)
    instance.initial_nvram = snapshot
    calls = []

    monkeypatch.setattr(instance, "stop_target", lambda: calls.append("stop"))
    monkeypatch.setattr(instance, "_start_target_via_rc",
                        lambda: calls.append("rc-start") or True)
    monkeypatch.setattr(instance, "guest_pid", lambda name: 133)
    monkeypatch.setattr(Dir825Supervisor, "event",
                        lambda self, name, **fields: calls.append(name))

    nvram.write_bytes(b"countdown_time=" + b"A" * 4096 + b"\n")
    instance.restart()

    assert nvram.read_bytes() == snapshot
    assert calls == ["stop", "runtime_state_restored", "rc-start", "restart"]


def test_rc_restart_polls_for_delayed_httpd_before_failing(tmp_path, monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.processes = []
    events = []
    launches = []
    sleeps = []
    clock = iter([0.0, 0.0, 0.1, 0.2])

    monkeypatch.setattr(instance, "launch", lambda args, label: (
        instance.processes.append({"label": label, "process": FakeProcess()}),
        launches.append(label))[1])
    monkeypatch.setattr(instance, "guest_pid",
                        lambda name: 44 if len(launches) else None)
    monkeypatch.setattr(instance, "ready", lambda attempt=None: 44)
    monkeypatch.setattr(instance, "register_target",
                        lambda pid, label, attempt=None: events.append(
                            ("registered", pid, label)))
    monkeypatch.setattr(instance, "event",
                        lambda name, **fields: events.append((name, fields)))
    monkeypatch.setattr(supervisor_module, "_is_httpd_process",
                        lambda pid: True)
    monkeypatch.setattr(supervisor_module.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(supervisor_module.time, "sleep", sleeps.append)

    assert instance._start_target_via_rc() is True
    assert launches == ["rc-restart-0"]
    assert ("registered", 44, "rc-restart-0") in events
    assert "rc_restart_httpd_not_found" not in [item[0] for item in events]


def test_restart_retries_rc_before_direct_httpd_fallback(tmp_path, monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    calls = []

    monkeypatch.setattr(instance, "stop_target", lambda: calls.append("stop"))
    rc_attempts = 0

    def fake_rc_start() -> bool:
        nonlocal rc_attempts
        rc_attempts += 1
        calls.append("rc")
        return rc_attempts == 2

    monkeypatch.setattr(instance, "_start_target_via_rc", fake_rc_start)
    monkeypatch.setattr(instance, "guest_pid", lambda name: 55)
    monkeypatch.setattr(Dir825Supervisor, "event", lambda self, *_args, **_fields: None)

    instance.restart()

    assert calls == ["stop", "rc", "rc"]


class FakeProcess:
    def __init__(self, returncode=None):
        self.pid = 101
        self.returncode = returncode

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return 0


def test_start_target_requires_registration_not_stale_readiness(
        tmp_path: Path, monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    instance.runtime = tmp_path / "runtime"
    instance.root = tmp_path / "rootfs"
    target = instance.root / "sbin/httpd"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"candidate")
    instance.processes = []
    instance.target = None
    instance.pending_target = None
    instance._launch_sequence = 0
    calls = []

    def fake_launch(args, label):
        instance.processes.append({"label": label, "process": FakeProcess()})
        calls.append(label)
        return FakeProcess()
    monkeypatch.setattr(instance, "launch", fake_launch)
    monkeypatch.setattr(instance, "ready", lambda attempt: 777)
    monkeypatch.setattr(instance, "register_target",
                        lambda pid, label, attempt: (_ for _ in ()).throw(RuntimeError(
                            "Cannot register a live target")))
    monkeypatch.setattr(Dir825Supervisor, "_cleanup_httpd_processes",
                        lambda self: calls.append("cleanup"))
    monkeypatch.setattr(supervisor_module, "_httpd_pids", lambda: set())

    try:
        instance.start_target()
    except TargetStartError as exc:
        assert "bound target" in str(exc)
        assert all("Cannot register" in failure["error"]
                   for failure in exc.failure["attempts"])
    else:
        raise AssertionError("start_target accepted stale readiness")
    assert calls == ["cleanup", "httpd-0", "cleanup", "httpd-1"]


def test_stop_target_reaps_all_httpd_groups(tmp_path: Path, monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.root = tmp_path / "rootfs"
    instance.root.mkdir()
    instance.processes = [
        {"label": "rc", "process": FakeProcess()},
        {"label": "httpd-1", "process": FakeProcess()},
    ]
    reaped = []
    monkeypatch.setattr(instance, "observe_exits", lambda: None)
    monkeypatch.setattr(instance, "guest_pid", lambda name: None)
    monkeypatch.setattr(Dir825Supervisor, "event",
                        lambda self, name, **fields: None)
    monkeypatch.setattr(Dir825Supervisor, "_cleanup_httpd_processes",
                        lambda self: reaped.append(True))

    instance.stop_target()

    assert reaped == [True]


def test_stop_target_also_stops_escaped_httpd_pidfile_owner(
        tmp_path: Path, monkeypatch):
    """A fault-forked pidfile owner must not retain the candidate's port."""
    from repair_tool.firmware.profiles.dlink.dir825b_2_03 import device_supervisor as supervisor

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.runtime = tmp_path / "runtime"
    (instance.runtime / "run").mkdir(parents=True)
    instance.processes = []
    instance.target = None
    instance.pending_target = None
    stopped = []

    monkeypatch.setattr(instance, "guest_pid", lambda name: 314)
    monkeypatch.setattr(instance, "listener_pids", lambda: set())
    monkeypatch.setattr(
        supervisor, "_is_httpd_process",
        lambda pid: pid == 314)
    monkeypatch.setattr(
        supervisor, "alive",
        lambda pid: pid != 314)
    monkeypatch.setattr(supervisor.os, "kill",
                        lambda pid, sig: stopped.append((pid, sig)))
    events = []
    monkeypatch.setattr(instance, "event",
                        lambda name, **fields: events.append((name, fields)))
    monkeypatch.setattr(instance, "_reap_httpd_groups",
                        lambda: stopped.append("reap"))

    instance._cleanup_httpd_processes()

    assert stopped == [(314, signal.SIGTERM), "reap"]
    assert events == []


def test_cleanup_terminates_listener_owner_even_without_httpd_cmdline(
        tmp_path: Path, monkeypatch):
    """A socket inherited by a helper is still a private-session asset."""
    from repair_tool.firmware.profiles.dlink.dir825b_2_03 import device_supervisor as supervisor

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.runtime = tmp_path / "runtime"
    (instance.runtime / "run").mkdir(parents=True)
    instance.processes = []
    instance.target = None
    instance.pending_target = None
    stopped = []
    listener_owners = iter(({777}, set()))

    monkeypatch.setattr(instance, "guest_pid", lambda name: None)
    def fake_listener_pids():
        try:
            return next(listener_owners)
        except StopIteration:
            return set()
    monkeypatch.setattr(instance, "listener_pids", fake_listener_pids)
    monkeypatch.setattr(supervisor, "_is_httpd_process", lambda pid: False)
    monkeypatch.setattr(supervisor, "alive", lambda pid: False)
    monkeypatch.setattr(
        supervisor.os, "getpgid",
        lambda pid: (_ for _ in ()).throw(OSError("no process group")),
        raising=False)
    monkeypatch.setattr(
        supervisor.os, "kill",
        lambda pid, sig: stopped.append((pid, sig)))
    monkeypatch.setattr(supervisor.time, "sleep", lambda _: None)
    monkeypatch.setattr(instance, "_reap_httpd_groups", lambda: None)

    instance._cleanup_httpd_processes()

    assert stopped == [(777, signal.SIGTERM)]


def test_cleanup_failure_keeps_listener_owner_diagnostics(
        tmp_path: Path, monkeypatch):
    """A persistent owner is reported with bounded /proc identity evidence."""
    from repair_tool.firmware.profiles.dlink.dir825b_2_03 import device_supervisor as supervisor

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.runtime = tmp_path / "runtime"
    (instance.runtime / "run").mkdir(parents=True)
    instance.processes = []
    instance.target = None
    instance.pending_target = None
    clock = {"now": 0.0}
    stopped = []
    events = []

    monkeypatch.setattr(instance, "guest_pid", lambda name: None)
    monkeypatch.setattr(instance, "listener_pids", lambda: {1338})
    monkeypatch.setattr(supervisor, "alive", lambda pid: False)
    monkeypatch.setattr(
        supervisor.time, "monotonic",
        lambda: (clock.__setitem__("now", clock["now"] + 1.0)
                 or clock["now"]))
    monkeypatch.setattr(
        supervisor.os, "getpgid",
        lambda pid: (_ for _ in ()).throw(OSError("no process group")),
        raising=False)
    monkeypatch.setattr(
        supervisor.os, "kill",
        lambda pid, sig: stopped.append((pid, sig)))
    monkeypatch.setattr(supervisor.time, "sleep", lambda _: None)
    monkeypatch.setattr(instance, "_reap_httpd_groups", lambda: None)
    monkeypatch.setattr(
        instance, "event", lambda name, **fields: events.append((name, fields)))

    try:
        instance._cleanup_httpd_processes()
    except TargetCleanupError as exc:
        assert exc.failure["kind"] == "target_cleanup_failed"
        assert exc.failure["listener_owners"] == [
            {"pid": 1338, "cmdline": None}]
        assert 1338 in exc.failure["attempted_pids"]
    else:
        raise AssertionError("cleanup accepted a persistent listener owner")
    assert (1338, signal.SIGTERM) in stopped
    assert events[-1][0] == "target_cleanup_failed"


def test_surviving_owner_gets_bounded_process_group_kill(
        tmp_path: Path, monkeypatch):
    """Direct PID evidence is preserved, then an unkillable owner's group dies."""
    from repair_tool.firmware.profiles.dlink.dir825b_2_03 import device_supervisor as supervisor

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.processes = []
    instance.target = None
    clock = {"now": 0.0}
    pid_signals = []
    group_signals = []
    monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(supervisor, "alive", lambda pid: True)
    monkeypatch.setattr(
        supervisor.time, "monotonic",
        lambda: (clock.__setitem__("now", clock["now"] + 1.0)
                 or clock["now"]))
    monkeypatch.setattr(supervisor.os, "getpgid",
                        lambda pid: 777 if pid else 1,
                        raising=False)
    monkeypatch.setattr(
        supervisor.os, "kill",
        lambda pid, sig: pid_signals.append((pid, sig)))
    monkeypatch.setattr(
        supervisor.os, "killpg",
        lambda group, sig: group_signals.append((group, sig)),
        raising=False)
    monkeypatch.setattr(supervisor.time, "sleep", lambda _: None)
    instance._terminate_session_pid(777)

    assert pid_signals == [
        (777, signal.SIGTERM), (777, signal.SIGKILL)]
    assert group_signals == [(777, signal.SIGKILL)]


def test_ready_polls_stale_listener_until_timeout(tmp_path: Path, monkeypatch):
    """A stale page is observed but cannot satisfy the new launch."""

    class Response:
        code = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b"WIRELESS ROUTER | LOGIN"

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.processes = [{"label": "httpd-1", "process": FakeProcess()}]
    instance.pending_target = None
    instance.runtime = tmp_path / "runtime"
    (instance.runtime / "run").mkdir(parents=True)
    instance.observe_exits = lambda: None
    instance.listener_pids = lambda: {88}
    attempt = {"launch_id": "launch-1", "label": "httpd-1",
               "expected_sha256": "a" * 64,
               "preexisting_httpd_pids": [88], "pid": None,
               "exit_recorded": False}
    calls = []

    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda *a, **k: calls.append(True) or Response())
    monkeypatch.setattr(instance, "guest_pid", lambda name: None)

    try:
        instance.ready(attempt, timeout=0.01)
    except TargetStartError as exc:
        assert exc.failure["stale_listener_pids"] == [88]
        assert exc.failure["listener_pids"] == [88]
    else:
        raise AssertionError("ready accepted a stale listener")
    assert calls


def test_ready_accepts_delayed_pid_only_after_listener_is_bound(
        tmp_path: Path, monkeypatch):
    """A valid delayed pidfile replaces, rather than races, a stale page."""

    class Response:
        code = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b"WIRELESS ROUTER | LOGIN"

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    process = FakeProcess()
    attempt = {"launch_id": "launch-2", "label": "httpd-2",
               "expected_sha256": "b" * 64,
               "preexisting_httpd_pids": [88], "pid": None,
               "exit_recorded": False}
    instance.pending_target = attempt
    instance.processes = [{"label": "httpd-2", "process": process,
                           "target_attempt": attempt}]
    instance.observe_exits = lambda: None
    pids = iter((None, 222))
    owners = iter(({88}, {222}))
    instance.guest_pid = lambda name: next(pids)
    instance.listener_pids = lambda: next(owners)

    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: Response())
    monkeypatch.setattr(supervisor_module, "_is_httpd_process",
                        lambda pid: pid == 222)
    monkeypatch.setattr(supervisor_module, "_process_start_id",
                        lambda pid: "start-222")
    monkeypatch.setattr(supervisor_module.time, "sleep", lambda _: None)

    assert instance.ready(attempt, timeout=1) == 222
    assert attempt["pid"] == 222
    assert attempt["process_start_id"] == "start-222"


def test_pre_ready_fatal_exit_is_preserved_as_launch_failure(tmp_path: Path):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    process_log = tmp_path / "httpd-1.log"
    process_log.write_text("pid 4321: terminated with signal 11\n")
    fault_log = tmp_path / "httpd-1.qemu.log"
    fault_log.write_text("pc=0x00400000\n")
    attempt = {"launch_id": "launch-3", "label": "httpd-1",
               "expected_sha256": "c" * 64,
               "preexisting_httpd_pids": [], "pid": 4321,
               "exit_recorded": False}
    instance.pending_target = attempt
    instance.target = None
    instance.processes = [{"label": "httpd-1", "process": FakeProcess(1),
                           "log": process_log, "fault_log": fault_log,
                           "offset": 0, "partial": b"",
                           "target_attempt": attempt}]
    instance.event = lambda *args, **kwargs: None
    instance.parse_fault_context = lambda path: {"pc": 0x00400000}

    instance.observe_exits()

    failure = attempt["failure"]
    assert failure["phase"] == "starting"
    assert failure["identity_confirmed"] is False
    assert failure["sha256"] == "c" * 64
    assert failure["signal_name"] == "SIGSEGV"
    assert failure["debug_context"] == {"pc": 0x00400000}
    assert (tmp_path / "target-launch-failures.jsonl").is_file()


def test_register_target_requires_pid_to_own_listener(tmp_path: Path,
                                                       monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    instance.root = tmp_path / "rootfs"
    target = instance.root / "sbin/httpd"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"candidate-bytes")
    instance.pending_target = None
    instance.event = lambda *args, **kwargs: None
    instance.listener_pids = lambda: {99}
    attempt = {"launch_id": "launch-4", "expected_sha256":
               supervisor_module.sha(target), "preexisting_httpd_pids": [],
               "process_start_id": "start-42"}

    monkeypatch.setattr(supervisor_module, "alive", lambda pid: pid == 42)
    original_read_bytes = Path.read_bytes

    def read_bytes(path):
        if str(path).replace("\\", "/").endswith("/proc/42/cmdline"):
            return b"qemu-mips\0/sbin/httpd\0"
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(supervisor_module, "_process_start_id",
                        lambda pid: "start-42")

    try:
        instance.register_target(42, "httpd-4", attempt)
    except RuntimeError as exc:
        assert "owner" in str(exc)
    else:
        raise AssertionError("registered a PID that did not own port 80")


def test_unlocked_stale_lock_record_does_not_block_stop(tmp_path: Path,
                                                        monkeypatch):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    (tmp_path / "repair.lock").write_text(
        '{"id":"old-transaction","pid":123,"task":"old"}')
    calls = []

    fake_fcntl = SimpleNamespace(
        LOCK_EX=1,
        LOCK_NB=2,
        flock=lambda descriptor, operation: calls.append((descriptor, operation)),
    )
    monkeypatch.setitem(sys.modules, "fcntl", fake_fcntl)

    descriptor = instance.authorize_mutation(None)
    try:
        assert isinstance(descriptor, int)
        assert calls
    finally:
        supervisor_module.os.close(descriptor)


def test_restart_debug_uses_rc_and_toggles_fault_debug(tmp_path: Path):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    instance.runtime = tmp_path / "runtime"
    instance.runtime.mkdir()
    instance._fault_debug_enabled = False
    calls = []
    instance.stop_target = lambda: calls.append("stop")
    instance._restore_runtime_state = lambda: calls.append("restore")
    instance.start_target = lambda: calls.append("direct_start")
    instance._restart_target = lambda: calls.append(("rc_restart", instance._fault_debug_enabled))
    instance.guest_pid = lambda _name: 4242
    instance.event = lambda *args, **kwargs: calls.append(("event", kwargs))

    instance.restart_debug(fault_debug=True)
    instance.restart_debug(fault_debug=False)

    assert "direct_start" not in calls
    assert ("rc_restart", True) in calls
    assert ("rc_restart", False) in calls
    assert instance._fault_debug_enabled is False


def test_restart_target_fails_fast_when_rc_httpd_unready(tmp_path: Path):
    import pytest

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    instance.runtime = tmp_path / "runtime"
    instance.runtime.mkdir()
    instance._fault_debug_enabled = False
    instance._ready_timeout_override = None
    instance._last_rc_httpd_seen = False
    calls = []
    instance.stop_target = lambda: calls.append("stop")
    instance._restore_runtime_state = lambda: calls.append("restore")
    instance._cleanup_httpd_processes = lambda: calls.append("cleanup")
    instance.start_target = lambda: calls.append("start_target")

    def fake_rc_unready():
        calls.append(("rc", instance._ready_timeout_override))
        instance._last_rc_httpd_seen = True
        return False

    instance._start_target_via_rc = fake_rc_unready

    with pytest.raises(TargetStartError, match="not ready after rc launch"):
        instance._restart_target()

    assert calls == [
        "stop", "restore",
        ("rc", supervisor_module.RESTART_READY_TIMEOUT_SECONDS), "cleanup",
    ]
    assert instance._ready_timeout_override is None


def test_restart_target_retries_rc_under_fault_debug_when_first_rc_unready(tmp_path: Path):
    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.out = tmp_path
    instance.runtime = tmp_path / "runtime"
    instance.runtime.mkdir()
    instance._fault_debug_enabled = True
    instance._ready_timeout_override = None
    instance._last_rc_httpd_seen = False
    instance.backend = None
    calls = []
    instance.stop_target = lambda: calls.append("stop")
    instance._restore_runtime_state = lambda: calls.append("restore")
    instance._cleanup_httpd_processes = lambda: calls.append("cleanup")
    instance.guest_pid = lambda _name: 4321
    instance.listener_pids = lambda: []
    instance.start_target = lambda: calls.append("start_target")

    attempts = 0

    def fake_rc():
        nonlocal attempts
        attempts += 1
        calls.append(("rc", attempts, instance._ready_timeout_override))
        if attempts == 1:
            instance._last_rc_httpd_seen = True
            return False
        return True

    instance._start_target_via_rc = fake_rc

    instance._restart_target()

    assert calls == [
        "stop",
        "restore",
        ("rc", 1, supervisor_module.FAULT_DEBUG_READY_TIMEOUT_SECONDS),
        "cleanup",
        ("rc", 2, supervisor_module.FAULT_DEBUG_READY_TIMEOUT_SECONDS),
    ]
    assert instance._ready_timeout_override is None


def test_ready_uses_extended_http_timeout_under_fault_debug(tmp_path: Path, monkeypatch):
    class Response:
        code = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b"WIRELESS ROUTER | LOGIN"

    instance = Dir825Supervisor.__new__(Dir825Supervisor)
    instance.runtime = tmp_path / "runtime"
    (instance.runtime / "run").mkdir(parents=True)
    instance.processes = [{"label": "httpd-1", "process": FakeProcess(), "fault_log": None}]
    instance.pending_target = None
    instance.observe_exits = lambda: None
    instance.listener_pids = lambda: {101}
    instance.guest_pid = lambda name: 101
    monkeypatch.setattr(supervisor_module, "_is_httpd_process", lambda pid: True)

    seen_timeouts = []

    def fake_urlopen(url, timeout=None):
        seen_timeouts.append(timeout)
        return Response()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    instance._fault_debug_enabled = False
    assert instance.ready(timeout=30.0) == 101

    instance._fault_debug_enabled = True
    assert instance.ready(timeout=30.0) == 101

    assert seen_timeouts == [
        supervisor_module.READY_HTTP_TIMEOUT_SECONDS,
        supervisor_module.FAULT_DEBUG_READY_HTTP_TIMEOUT_SECONDS,
    ]
