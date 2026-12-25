"""GO-RT-AC750 closed profile and per-request CGI contracts."""
from __future__ import annotations

import struct
import sys
import types
import json
import socket
import threading
import time
from pathlib import Path

import pytest
import yaml

if sys.platform.startswith("win"):
    _fcntl = types.ModuleType("fcntl")
    _fcntl.flock = lambda *args, **kwargs: None
    _fcntl.LOCK_EX = 2
    _fcntl.LOCK_NB = 4
    sys.modules.setdefault("fcntl", _fcntl)

from repair_tool.config import load_config
from repair_tool.config import RepairError
from repair_tool.arch.registry import architecture_backend
from repair_tool.firmware.profiles.dlink import (
    go_rt_ac750_1_01b03 as go_rt_module,
)
from repair_tool.firmware.profiles.dlink.go_rt_ac750_1_01b03.device_supervisor import (
    DISPATCH_TARGET, HNAP_PATH, GoRtAc750Supervisor,
    executable_mappings_from_bytes,
    _target_signal, cgi_environment, complete_cgi_response, response_from_cgi,
)
from repair_tool.firmware.profiles.registry import profile_names, resolve_profile
from repair_tool.firmware.protocol import HTTP_ASCII_HNAP_SOAPACTION_PORT80
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.tests import (
    required_trigger_scenarios, run_one_test, validate_tests,
)
from repair_tool.firmware.tests import tests_prompt as build_tests_prompt
from repair_tool.storage import sha


XML_BODY = (
    '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
    '<soap:Body><GetDeviceSettings/></soap:Body></soap:Envelope>'
)


def minimal_elf32() -> bytes:
    ident = b"\x7fELF" + bytes((1, 2, 1)) + b"\0" * 9
    header = struct.pack(
        ">HHIIIIIHHHHHH", 2, 8, 1, 0x400000, 52, 0, 0x1000,
        52, 32, 1, 40, 0, 0)
    program_header = struct.pack(
        ">IIIIIIII", 1, 84, 0x400000, 0x400000, 16, 16, 1, 0x1000)
    return ident + header + program_header + b"\0" * 16


def test_gort_profile_is_closed_to_the_expected_target() -> None:
    profile = resolve_profile("go-rt-ac750")

    assert profile.name == "dlink/go-rt-ac750-reva-1.01b03"
    assert profile_names()[-1] == profile.name
    assert profile.target == "htdocs/cgibin"
    assert profile.protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80
    assert profile.architecture == "mips32be"
    assert profile.firmware_version == "1.01b03"


def test_gort_case_loads_with_hnap_fixed_check(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "htdocs").mkdir(parents=True)
    (rootfs / "htdocs" / "cgibin").write_bytes(minimal_elf32())
    (tmp_path / "poc.json").write_text("{}\n", encoding="utf-8")
    data = {
        "firmware": {
            "mode": True, "rootfs": str(rootfs), "adapter": "go-rt-ac750",
            "target": "htdocs/cgibin",
            "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
            "checks": [{
                "request": {
                    "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                    "xml_body": XML_BODY,
                },
                "statuses": [200],
            }],
        },
        "poc": {"path": str(tmp_path / "poc.json")},
        "model": {"base_url": "https://example.test/v1", "name": "test",
                  "api_key": "k"},
    }
    path = tmp_path / "case.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")

    cfg = load_config(path)
    assert cfg["firmware"]["adapter"] == "go-rt-ac750"
    assert cfg["firmware"]["protocol"] == HTTP_ASCII_HNAP_SOAPACTION_PORT80


def test_gort_doctor_imports_supervisor_and_supports_capabilities(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil
    import subprocess
    from types import SimpleNamespace

    from repair_tool.firmware.case import firmware_doctor

    rootfs = tmp_path / "rootfs"
    (rootfs / "htdocs").mkdir(parents=True)
    (rootfs / "htdocs" / "cgibin").write_bytes(minimal_elf32())
    (tmp_path / "poc.json").write_text("{}\n", encoding="utf-8")
    data = {
        "firmware": {
            "mode": True, "rootfs": str(rootfs), "adapter": "go-rt-ac750",
            "target": "htdocs/cgibin",
            "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
            "checks": [{
                "request": {
                    "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                    "xml_body": XML_BODY,
                },
                "statuses": [200],
            }],
        },
        "poc": {"path": str(tmp_path / "poc.json")},
        "model": {"base_url": "https://example.test/v1", "name": "test",
                  "api_key": "k"},
    }
    path = tmp_path / "case.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="mips\n", stderr=""))

    result = firmware_doctor(load_config(path))

    assert result["firmware"]["supervisor_import"] is True
    assert result["capabilities"]["case"]["status"] == "supported"
    assert result["capabilities"]["case"]["protocol"]["selected"] == (
        HTTP_ASCII_HNAP_SOAPACTION_PORT80)


def test_gort_cgi_environment_and_response_are_explicit() -> None:
    environment = cgi_environment(
        "POST", "http://purenetworks.com/HNAP1/GetDeviceSettings")
    output = b"Content-Type: text/xml\r\n\r\n<body/>"

    assert environment["REQUEST_METHOD"] == "POST"
    assert environment["SCRIPT_NAME"] == HNAP_PATH
    assert environment["CONTENT_LENGTH"] == "0"
    assert environment["HTTP_SOAPACTION"].endswith("GetDeviceSettings")
    assert response_from_cgi(output).startswith(b"HTTP/1.1 200 OK\r\n")
    assert response_from_cgi(output).endswith(b"<body/>")


def test_gort_nonzero_exit_is_acceptable_only_with_complete_response() -> None:
    response = b"HTTP/1.1 200 OK\nContent-Type: text/xml\n\n<body/>"

    assert complete_cgi_response(response) is True


def test_gort_run_cgi_returns_self_delimiting_http_response(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    supervisor = object.__new__(GoRtAc750Supervisor)
    supervisor.root = tmp_path / "rootfs"
    target = supervisor.root / "htdocs/cgibin"
    target.parent.mkdir(parents=True)
    target.write_bytes(minimal_elf32())
    supervisor.out = tmp_path
    supervisor.runtime = supervisor.out / "runtime"
    (supervisor.runtime / "log").mkdir(parents=True, exist_ok=True)
    supervisor.processes = []
    supervisor.current_process = None
    supervisor.env = {}
    supervisor.prefix = ["proot", "-q", "qemu-mips"]
    supervisor.request_lock = threading.Lock()
    supervisor._mappings = []
    supervisor.report = {"events": []}
    supervisor.report_lock = threading.Lock()
    supervisor.event = lambda name, **details: None
    supervisor._record_exit = lambda *args, **kwargs: None

    class SuccessfulPopen:
        pid = 1
        returncode = 0

        def __init__(self, *args, **kwargs):
            pass

        def communicate(self, *args, **kwargs):
            return (b"HTTP/1.1 200 OK\nContent-Type: text/xml\n\n<body/>",
                    b"")

    monkeypatch.setattr(
        go_rt_module.device_supervisor.subprocess, "Popen", SuccessfulPopen)
    output, returncode = supervisor.run_cgi(
        "POST", "http://purenetworks.com/HNAP1/GetDeviceSettings")

    assert returncode == 0
    assert output == (b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n"
                     b"Content-Length: 7\r\nConnection: close\r\n\r\n"
                     b"<body/>")
    assert complete_cgi_response(b"") is False
    assert complete_cgi_response(b"HTTP/1.1 200 OK\n") is False


def test_gort_recovers_guest_signal_when_proot_masks_it(
        tmp_path: Path) -> None:
    stderr = tmp_path / "cgi.stderr"
    stderr.write_bytes(
        b"proot info: pid 383: terminated with signal 11\n"
        b"qemu: uncaught target signal 11 (Segmentation fault) - core dumped\n")

    assert _target_signal(1, stderr) == ("SIGSEGV", "qemu_stderr")
    assert _target_signal(-11, stderr) == ("SIGSEGV", "process_returncode")
    mismatch = tmp_path / "mismatch.stderr"
    mismatch.write_bytes(b"qemu: uncaught target signal 11 (SIGBUS)\n")
    assert _target_signal(1, mismatch) == (None, "unavailable")


def test_gort_parses_fatal_qemu_context() -> None:
    supervisor = object.__new__(GoRtAc750Supervisor)
    fault_log = Path("private-qemu.log")
    fault_log.write_text(
        "pc=0x004122e0 HI=0x00000000 LO=0x00000000\n"
        "GPR04: a0 00000001 a1 00000002 a2 00000003 a3 00000004\n"
        "GPR28: gp 10009000 sp 7fff2000 s8 00000000 ra 00412410\n",
        encoding="utf-8",
    )

    context = supervisor.parse_fault_context(fault_log)

    assert context == {
        "source": "qemu execution log tail",
        "log_path": str(fault_log),
        "pc": 0x004122E0,
        "ra": 0x00412410,
        "sp": 0x7FFF2000,
        "gp": 0x10009000,
        "a0": 1,
        "a1": 2,
        "a2": 3,
        "a3": 4,
    }
    fault_log.unlink()


def test_gort_cgi_fatal_request_keeps_debug_context(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    rootfs = tmp_path / "rootfs"
    (rootfs / "htdocs").mkdir(parents=True)
    target = rootfs / "htdocs" / "cgibin"
    target.write_bytes(minimal_elf32())
    out = tmp_path / "session"
    runtime = out / "runtime"
    (runtime / "log").mkdir(parents=True)
    supervisor = object.__new__(GoRtAc750Supervisor)
    supervisor.root = rootfs
    supervisor.out = out
    supervisor.runtime = runtime
    supervisor.processes = []
    supervisor.current_process = None
    supervisor.request_lock = threading.Lock()
    supervisor.target_lock = threading.Lock()
    supervisor.env = {"PATH": "/guest/bin"}
    supervisor.prefix = ["proot", "-q", "qemu-mips"]
    supervisor._mappings, _ = executable_mappings_from_bytes(
        target.read_bytes())
    supervisor.report = {"events": []}

    def event(name, **details):
        supervisor.report["events"].append({"event": name, **details})

    supervisor.event = event
    commands = []

    class FatalPopen:
        def __init__(self, argv, **kwargs):
            commands.append(argv)
            self.pid = 4242
            self.returncode = 1

        def communicate(self, *args, **kwargs):
            (out / "cgi-0000.stderr").write_bytes(
                b"qemu: uncaught target signal 11 "
                b"(Segmentation fault) - core dumped\n")
            fault_log = next(iter((runtime / "log").glob("*.qemu.log")))
            fault_log.write_text(
                "pc=0x004122e0 HI=0x00000000 LO=0x00000000\n"
                "GPR04: a0 00000001 a1 00000002 a2 00000003 "
                "a3 00000004\n"
                "GPR28: gp 10009000 sp 7fff2000 s8 00000000 "
                "ra 00412410\n",
                encoding="utf-8")
            return b"", b""

    monkeypatch.setattr(
        go_rt_module.device_supervisor.subprocess, "Popen", FatalPopen)

    with pytest.raises(RuntimeError, match="exited with 1"):
        supervisor.run_cgi(
            "POST", "http://purenetworks.com/HNAP1/GetDeviceSettings",
            body=XML_BODY.encode("ascii"))

    assert "-d cpu -dfilter 0x400000..0x40000f -D /tmp/log/" in commands[0][2]
    record = json.loads(
        (out / "target-exits.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert record["debug_context"]["pc"] == 0x4122E0
    assert Path(record["fault_log_path"]).is_file()


@pytest.mark.skipif(sys.platform.startswith("win"), reason="requires Unix sockets")
def test_gort_admin_status_is_not_blocked_by_slow_mutation(
        tmp_path: Path) -> None:
    from socketserver import BaseRequestHandler, UnixStreamServer

    supervisor = object.__new__(GoRtAc750Supervisor)
    supervisor.out = tmp_path
    supervisor.stop_requested = False
    supervisor.report = {"events": []}
    supervisor.report_lock = threading.Lock()
    supervisor.target_lock = threading.Lock()
    supervisor.root = tmp_path / "rootfs"
    supervisor.target_rel = "htdocs/cgibin"
    target = supervisor.root / supervisor.target_rel
    target.parent.mkdir(parents=True)
    target.write_bytes(minimal_elf32())

    release = threading.Event()
    def restart():
        release.wait(2)
        return None

    supervisor.restart = restart
    class AdminRequestHandler(BaseRequestHandler):
        def handle(self) -> None:
            supervisor._serve_admin_connection(self.request)

    server = UnixStreamServer(
        str(tmp_path / "admin.sock"), AdminRequestHandler)
    server.timeout = 0.2
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mutation:
            mutation.settimeout(2)
            mutation.connect(str(tmp_path / "admin.sock"))
            mutation.sendall(b'{"command":"restart"}\n')
            threading.Thread(target=server.handle_request, daemon=True).start()
            # Keep the mutation socket open while checking status on another
            # connection, matching the controller's independent RPC calls.

            with socket.socket(
                    socket.AF_UNIX, socket.SOCK_STREAM) as status:
                status.settimeout(0.5)
                status.connect(str(tmp_path / "admin.sock"))
                status.sendall(b'{"command":"status"}\n')
                threading.Thread(target=server.handle_request, daemon=True).start()
                reply = json.loads(status.makefile("rb").readline())

        assert reply["ok"] is True
    finally:
        release.set()
        server.server_close()


def test_gort_replace_does_not_wait_for_pending_cgi(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GoRtAc750Supervisor)
    supervisor.out = tmp_path
    supervisor.root = tmp_path / "rootfs"
    supervisor.root.mkdir()
    supervisor.target_rel = "htdocs/cgibin"
    target = supervisor.root / supervisor.target_rel
    target.parent.mkdir(parents=True)
    target.write_bytes(minimal_elf32())
    supervisor.report = {"events": []}
    supervisor.report_lock = threading.Lock()
    supervisor.request_lock = threading.Lock()
    supervisor.target_lock = threading.Lock()
    supervisor.stop_requested = False

    release = threading.Event()

    def run_cgi_locked():
        with supervisor.request_lock:
            release.wait(2)
            return b"", 0

    pending = threading.Thread(target=run_cgi_locked, daemon=True)
    pending.start()
    try:
        replacement = tmp_path / "replacement"
        replacement.write_bytes(minimal_elf32())
        completed = threading.Event()
        error: list[BaseException] = []

        def replace():
            try:
                supervisor.replace(replacement)
            except BaseException as exc:  # noqa: BLE001 - test capture
                error.append(exc)
            finally:
                completed.set()

        worker = threading.Thread(target=replace, daemon=True)
        worker.start()
        assert completed.wait(1.5)
        assert supervisor.stop_requested is False
        assert error == []
    finally:
        release.set()
        pending.join(2)
        worker.join(2)


def test_gort_vendor_response_gets_transport_framing_without_body_changes() -> None:
    vendor_response = (
        b"HTTP/1.1 200 OK\nContent-Type: text/xml\n\n<body/>")
    framed = response_from_cgi(vendor_response)

    assert b"Content-Length: 7\r\n" in framed
    assert b"Connection: close" in framed
    assert framed.endswith(b"<body/>")
    assert response_from_cgi(
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n<body/>"
    ) == b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n<body/>"


@pytest.mark.skipif(
    not hasattr(socket, "AF_UNIX"), reason="requires Unix-domain sockets")
def test_gort_starts_vendor_xmldb_and_loads_default_database(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    rootfs = tmp_path / "rootfs"
    config_dir = rootfs / "etc/config"
    script_dir = rootfs / "etc/scripts"
    runtime = tmp_path / "runtime"
    config_dir.mkdir(parents=True)
    script_dir.mkdir(parents=True)
    (runtime / "run").mkdir(parents=True)
    (config_dir / "image_sign").write_text("test-image\n", encoding="ascii")
    (script_dir / "dbload.sh").write_text("#!/bin/sh\n", encoding="ascii")

    supervisor = object.__new__(GoRtAc750Supervisor)
    supervisor.root = rootfs
    supervisor.runtime = runtime
    supervisor.out = tmp_path
    supervisor.processes = []
    supervisor.env = {"PATH": "/guest/bin"}
    supervisor.prefix = ["proot"]
    supervisor.events = []
    supervisor.event = lambda name, **details: supervisor.events.append(
        {"event": name, **details})

    commands = []

    class FakePopen:
        def __init__(self, argv, **kwargs):
            commands.append(argv)
            socket_path = runtime / "run/xmldb_sock"
            socket_path.unlink(missing_ok=True)
            service_socket = go_rt_module.device_supervisor.socket.socket(
                go_rt_module.device_supervisor.socket.AF_UNIX,
                go_rt_module.device_supervisor.socket.SOCK_STREAM)
            service_socket.bind(str(socket_path))
            service_socket.close()
            self.pid = 4242

        def poll(self):
            return None

        def kill(self):
            return None

        def wait(self, timeout=None):
            return 0

    def fake_run(argv, **kwargs):
        commands.append(argv)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(go_rt_module.device_supervisor.subprocess,
                        "Popen", FakePopen)
    monkeypatch.setattr(go_rt_module.device_supervisor.subprocess,
                        "run", fake_run)

    supervisor._start_runtime_services()

    assert commands[0][-5:] == [
        "/usr/sbin/xmldb", "-d", "-n", "test-image", "-t"]
    assert commands[1][-2:] == ["/bin/sh", "/etc/scripts/dbload.sh"]
    assert supervisor.events[-1]["event"] == "runtime_services_ready"


def test_gort_dispatches_via_original_hnap_alias() -> None:
    assert DISPATCH_TARGET == "/usr/sbin/hnap"


def test_hnap_fatal_plan_accepts_control_and_compact_trigger() -> None:
    plan = validate_plan({
        "analysis": "Long HNAP action name overflows the hnap_main stack buffer.",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {
                "id": "normal_control", "expect": "response",
                "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                "xml_body": XML_BODY,
            },
            {
                "id": "long_action", "expect": "fatal_exit",
                "soap_action": {
                    "prefix": "http://purenetworks.com/HNAP1/GetDeviceSettings/",
                    "text": "A", "count": 4000,
                },
                "xml_body": XML_BODY,
            },
        ],
        "confirmations": ["long_action"],
    })

    assert plan["protocol"] == HTTP_ASCII_HNAP_SOAPACTION_PORT80
    assert plan["requests"][1]["soap_action"]["prefix"].endswith(
        "GetDeviceSettings/")


def _hnap_plan() -> dict:
    return validate_plan({
        "analysis": "Long HNAP action name reaches the vulnerable sprintf.",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "control", "expect": "response",
             "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
             "xml_body": XML_BODY},
            {"id": "trigger", "expect": "fatal_exit",
             "soap_action": {"prefix": "http://purenetworks.com/HNAP1/"
                              "GetDeviceSettings/", "text": "A", "count": 4000},
             "xml_body": XML_BODY},
        ],
        "confirmations": ["trigger"],
    })


def test_hnap_patch_site_probe_replays_standalone_requests(
        tmp_path: Path, monkeypatch) -> None:
    from repair_tool.firmware import loop as loop_mod
    from repair_tool.firmware.loop import FirmwareWorkflow

    class Control:
        session = tmp_path / "session"

        def replace_target(self, source, transaction=None, target_rel=None):
            return {"target": {"sha256": sha(source)}}

        def current_target(self):
            return {"sha256": sha(candidate),
                    "pid": 123, "lifecycle": "resident-daemon"}

        def restart(self, transaction=None):
            return None

    marker_root = Control.session / "runtime"
    marker_root.mkdir(parents=True)
    marker_root.joinpath("PSH004122e0").write_bytes(
        b"PATCH_SITE_HIT:004122e0\n")
    baseline = tmp_path / "cgibin"
    baseline.write_bytes(minimal_elf32())
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    disk_target = Control.session / "rootfs" / "htdocs" / "cgibin"
    disk_target.parent.mkdir(parents=True)
    disk_target.write_bytes(b"candidate")
    flow = object.__new__(FirmwareWorkflow)
    flow.architecture_backend = architecture_backend("mips32be")
    flow.control = Control()
    flow.baseline_bytes = baseline
    flow.deadline = None
    flow.lock = None
    flow.session_dir = tmp_path
    flow.plan = _hnap_plan()
    flow.cfg = {"firmware": {"poc_request_timeout": 0.1,
                             "target": "htdocs/cgibin"}}
    flow._test_patch_site_record = {
        "sequence": "split_t9_jalr", "target": 0x00413AE8,
        "got_value": 0x00413AE8,
    }
    flow.control.timeout = 35.0

    calls = []

    def fake_hnap_executor(control, plan, *, stage_dir, exit_timeout,
                           deadline, response_timeout,
                           allow_fault_absent=False):
        calls.append(("hnap", plan["protocol"], stage_dir.name,
                      exit_timeout, deadline, response_timeout))
        if stage_dir.name == "layer-03-marker_wrapper":
            marker_root.joinpath("PSH004122e0").write_bytes(
                b"PATCH_SITE_HIT:004122e0\n")
        return {"confirmed": True, "stable_identity": True, "requests": [
            {"id": "control", "status": "ok"},
            {"id": "trigger", "status": "fault_confirmed"},
        ]}

    def fail_execute_steps(*args, **kwargs):
        raise AssertionError("HNAP probe must not use multi-step execution")

    def fake_restore(control, source, target, transaction=None):
        calls.append(("restore", source, target, transaction))

    from repair_tool.firmware import site_probe as site_probe_mod

    monkeypatch.setattr(
        site_probe_mod, "execute_hnap_fatal_plan", fake_hnap_executor)
    monkeypatch.setattr(site_probe_mod, "execute_steps", fail_execute_steps)
    monkeypatch.setattr(
        loop_mod, "build_candidate",
        lambda *_args, **_kwargs: {
            "candidate": candidate,
            "record": {
                "candidate_sha256": sha(candidate),
                "implants": [{"vaddr": 0x437000}],
            }})
    monkeypatch.setattr(loop_mod, "restore", fake_restore)

    observation = flow.patch_site_hit_probe(
        {"site": 0x4122E0, "expected_hex": "00" * 24, "evidence": ["e1"]},
        tmp_path / "probe")

    assert observation["outcome"] == "hit"
    assert observation["site"] == 0x4122E0
    assert observation["failed_steps"] == []
    assert observation["execution_passed"] is True
    hnap_calls = [item for item in calls if item[0] == "hnap"]
    assert hnap_calls
    assert all(item[1] == HTTP_ASCII_HNAP_SOAPACTION_PORT80
               and item[3:] == (0.1, None, 35.0)
               for item in hnap_calls)
    assert calls[-1] == ("restore", baseline, "htdocs/cgibin", None)


def test_hnap_execution_uses_session_response_window(tmp_path: Path) -> None:
    from repair_tool.firmware.reproduce import _execute_hnap_fatal_plan

    class Control:
        timeout = 35.0

        def current_target(self):
            return {"sha256": "target-sha"}

        def target_exits(self):
            return []

        def deliver(self, request, protocol=None, timeout=None):
            assert protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80
            assert timeout == 35.0
            return {"receive": "eof", "http_complete": True,
                    "response_hex": b"HTTP/1.1 200 OK\r\n\r\n".hex()}

    plan = {
        "requests": [{
            "id": "normal_control", "expect": "response",
            "soap_action": "http://purenetworks.com/HNAP1/"
                           "GetDeviceSettings",
            "xml_body": XML_BODY,
        }],
        "confirmations": [],
    }

    execution = _execute_hnap_fatal_plan(
        Control(), plan, stage_dir=tmp_path, exit_timeout=0.1,
        deadline=None)

    assert execution["confirmed"] is True
    assert execution["requests"][0]["status"] == "ok"


def test_hnap_candidate_allows_confirmed_fault_to_be_absent(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from repair_tool.firmware import reproduce as reproduce_module
    from repair_tool.firmware.reproduce import _execute_hnap_fatal_plan

    class Control:
        timeout = 35.0

        def current_target(self):
            return {"sha256": "target-sha"}

        def target_exits(self):
            return []

        def deliver(self, request, protocol=None, timeout=None):
            return {"sent": True, "receive": "eof", "http_complete": True,
                    "response_hex": b"HTTP/1.1 200 OK\r\n\r\n".hex()}

    plan = {
        "requests": [{
            "id": "trigger", "expect": "fatal_exit",
            "soap_action": "http://x/" + "A" * 4000,
            "xml_body": XML_BODY,
        }],
        "confirmations": ["trigger"],
    }

    def fault_absent(*_args, **_kwargs):
        raise RepairError("reproduction_failed", "target did not exit")

    monkeypatch.setattr(reproduce_module, "crash_evidence", fault_absent)

    with pytest.raises(RepairError):
        _execute_hnap_fatal_plan(
            Control(), plan, stage_dir=tmp_path, exit_timeout=0.1,
            deadline=None)

    execution = _execute_hnap_fatal_plan(
        Control(), plan, stage_dir=tmp_path, exit_timeout=0.1,
        deadline=None, allow_fault_absent=True)

    assert execution["confirmed"] is False
    assert execution["missing"] == ["trigger"]
    assert execution["requests"][0]["status"] == "trigger_delivered_no_fault"
    assert execution["requests"][0]["delivered"] is True
    assert execution["requests"][0]["exits"] == []
    assert execution["requests"][0]["fault_observation"] == "confirmed_no_fault"


def test_hnap_candidate_rejects_ambiguous_trigger_delivery(
        tmp_path: Path) -> None:
    from repair_tool.firmware.reproduce import _execute_hnap_fatal_plan

    class Control:
        timeout = 35.0

        def current_target(self):
            return {"sha256": "target-sha"}

        def target_exits(self):
            return []

        def deliver(self, request, protocol=None, timeout=None):
            return {"sent": True, "receive": "upstream_error",
                    "http_complete": False, "response_hex": ""}

    plan = {
        "requests": [{
            "id": "trigger", "expect": "fatal_exit",
            "soap_action": "http://x/" + "A" * 4000,
            "xml_body": XML_BODY,
        }],
        "confirmations": ["trigger"],
    }

    execution = _execute_hnap_fatal_plan(
        Control(), plan, stage_dir=tmp_path, exit_timeout=0.1,
        deadline=None, allow_fault_absent=True)

    assert execution["requests"][0]["status"] == "trigger_delivery_failed"
    assert execution["requests"][0]["delivered"] is False
    assert execution["requests"][0]["fault_observation"] == "unavailable"


def test_marker_hit_with_incomplete_control_is_contract_failure() -> None:
    from repair_tool.firmware.loop import FirmwareWorkflow

    observation = FirmwareWorkflow._refine_patch_probe_observation({
        "outcome": "hit",
        "found": True,
        "failed_steps": [
            {"id": "normal_control",
             "status": "control_incomplete_response"},
        ],
    })

    assert observation["outcome"] == "hit"
    assert observation["failure_kind"] == "probe_contract_failed"
    assert observation["control_incomplete"] is True


def test_hnap_reproduction_binds_per_request_fault_to_target_sha(
        tmp_path: Path) -> None:
    from repair_tool.firmware.reproduce import reproduce_and_report

    class Control:
        calls = 0

        def current_target(self):
            return {"pid": 0, "sha256": "target-sha",
                    "lifecycle": "per-request-cgi"}

        def target_exits(self):
            return [] if self.calls < 2 else [{
                "pid": 0, "actual_pid": 700 + self.calls,
                "sha256": "target-sha", "signal_name": "SIGSEGV",
                "intentional": False, "lifecycle": "per-request-cgi",
            }]

        def deliver(self, request, protocol=None):
            assert protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80
            self.calls += 1
            response = b"" if self.calls == 2 else b"HTTP/1.1 200 OK\r\n\r\n"
            return {"receive": "eof", "http_complete": self.calls == 1,
                    "response_hex": response.hex()}

    reproduction = reproduce_and_report(
        Control(), _hnap_plan(), tmp_path, exit_timeout=0.1)

    assert reproduction["confirmed"] is True
    assert reproduction["protocol"] == HTTP_ASCII_HNAP_SOAPACTION_PORT80
    assert reproduction["stable_identity"] is True
    summary = __import__("json").loads(
        (tmp_path / "fault-summary.json").read_text(encoding="utf-8"))
    assert summary["request"]["soap_action"]["count"] == 4000
    assert summary["exit_record"]["lifecycle"] == "per-request-cgi"


def test_hnap_candidate_replay_requires_survival_and_stable_sha(
        tmp_path: Path) -> None:
    from repair_tool.firmware.verify import replay_plan

    class Control:
        def current_target(self):
            return {"pid": 0, "sha256": "candidate-sha",
                    "lifecycle": "per-request-cgi"}

        def target_exits(self):
            return []

        def deliver(self, request, protocol=None):
            assert protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80
            return {"receive": "eof", "http_complete": True,
                    "response_hex": b"HTTP/1.1 200 OK\r\n\r\n".hex()}

    replay = replay_plan(
        Control(), _hnap_plan(), tmp_path, exit_timeout=0)

    assert replay["stable_identity"] is True
    assert [item["status"] for item in replay["results"]] == ["ok", "ok"]


def test_hnap_generated_tests_use_compact_standalone_requests() -> None:
    plan = _hnap_plan()
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trigger"]}
    scenarios = required_trigger_scenarios(reproduction, plan)
    trigger = scenarios[0]["request"]

    tests = validate_tests({
        "tests": [
            {"id": "reg-hnap", "kind": "regression", "expect": "pass",
             "basis": "Normal HNAP control remains functional.",
             "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
             "request": {"method": "POST", "path": "/HNAP1",
                         "soap_action": "http://purenetworks.com/HNAP1/"
                                        "GetDeviceSettings",
                         "xml_body": XML_BODY},
             "response": {"statuses": [200]}},
            {"id": "vuln-hnap", "kind": "vulnerability", "expect": "fatal_exit",
             "basis": "Replays the confirmed compact SOAPAction trigger.",
             "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
             "request": trigger},
            {"id": "independent-root", "kind": "independent", "expect": "pass",
             "basis": "Independent web-root reachability check.",
             "request": {"method": "GET", "path": "/"},
             "response": {"statuses": [200, 301, 401]}},
        ],
    }, required_trigger_scenarios=scenarios)

    assert scenarios[0]["protocol"] == HTTP_ASCII_HNAP_SOAPACTION_PORT80
    assert scenarios[0]["request"]["method"] == "POST"
    assert scenarios[0]["request"]["path"] == "/HNAP1"
    assert scenarios[0]["request"]["soap_action"]["count"] == 4000
    assert tests[0]["protocol"] == HTTP_ASCII_HNAP_SOAPACTION_PORT80
    assert tests[0]["request"]["soap_action"].endswith("GetDeviceSettings")
    assert tests[1]["request"] == trigger
    assert "protocol" not in tests[2]


def test_hnap_test_contract_rejects_protocol_and_shape_errors() -> None:
    plan = _hnap_plan()
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trigger"]}
    scenarios = required_trigger_scenarios(reproduction, plan)
    trigger = scenarios[0]["request"]
    base = {
        "tests": [
            {"id": "reg-hnap", "kind": "regression", "expect": "pass",
             "basis": "normal", "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
             "request": {"method": "POST", "path": "/HNAP1",
                         "soap_action": "http://purenetworks.com/HNAP1/"
                                        "GetDeviceSettings",
                         "xml_body": XML_BODY},
             "response": {"statuses": [200]}},
            {"id": "independent-root", "kind": "independent", "expect": "pass",
             "basis": "root", "request": {"method": "GET", "path": "/"},
             "response": {"statuses": [200]}},
        ],
    }

    def with_trigger(test_request: dict, protocol: str) -> dict:
        item = dict(base)
        item["tests"] = [*base["tests"], {
            "id": "vuln-hnap", "kind": "vulnerability", "expect": "fatal_exit",
            "basis": "trigger", "protocol": protocol, "request": test_request,
        }]
        return item

    wrong_protocol = with_trigger(
        trigger, "http-ascii-auth-form-multi-step-port80")
    with pytest.raises(RepairError, match="Standalone requests require"):
        validate_tests(wrong_protocol, required_trigger_scenarios=scenarios)

    expanded = dict(trigger)
    expanded["soap_action"] = (
        "http://purenetworks.com/HNAP1/GetDeviceSettings/" + "A" * 4000)
    with pytest.raises(RepairError, match="long repeated SOAPAction"):
        validate_tests(with_trigger(expanded, HTTP_ASCII_HNAP_SOAPACTION_PORT80),
                       required_trigger_scenarios=scenarios)

    ambiguous = with_trigger(trigger, HTTP_ASCII_HNAP_SOAPACTION_PORT80)
    ambiguous["tests"][-1]["steps"] = [dict(trigger)]
    with pytest.raises(RepairError, match="exactly one of request or steps"):
        validate_tests(ambiguous, required_trigger_scenarios=scenarios)


def test_hnap_test_contract_normalizes_http_protocol_alias() -> None:
    plan = _hnap_plan()
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trigger"]}
    scenarios = required_trigger_scenarios(reproduction, plan)
    trigger = scenarios[0]["request"]
    data = {"tests": [{
        "id": "regression-get", "kind": "regression", "expect": "pass",
        "basis": "standalone reachability control",
        "request": {"method": "GET", "path": "/HNAP1"},
        "protocol": "http",
        "response": {"statuses": [200, 404]},
    }, {
        "id": "independent-get", "kind": "independent", "expect": "pass",
        "basis": "standalone reachability control",
        "request": {"method": "GET", "path": "/HNAP1"},
        "protocol": "http",
        "response": {"statuses": [200, 404]},
    }, {
        "id": "vulnerability", "kind": "vulnerability", "expect": "fatal_exit",
        "basis": "confirmed trigger",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80, "request": trigger,
    }]}

    tests = validate_tests(data, required_trigger_scenarios=scenarios)

    assert tests[0]["request"] == {"method": "GET", "path": "/HNAP1"}
    assert "protocol" not in tests[0]


def test_fatal_exit_test_drops_empty_response_placeholder() -> None:
    plan = _hnap_plan()
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trigger"]}
    scenarios = required_trigger_scenarios(reproduction, plan)
    data = {"tests": [{
        "id": "regression", "kind": "regression", "expect": "pass",
        "basis": "normal", "request": {"method": "GET", "path": "/"},
        "response": {"statuses": [200]},
    }, {
        "id": "vulnerability", "kind": "vulnerability", "expect": "fatal_exit",
        "basis": "trigger", "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": scenarios[0]["request"], "response": {},
    }, {
        "id": "independent", "kind": "independent", "expect": "pass",
        "basis": "holdout", "request": {"method": "GET", "path": "/HNAP1"},
        "response": {"statuses": [200, 404]},
    }]}

    tests = validate_tests(data, required_trigger_scenarios=scenarios)

    assert "response" not in tests[1]


def test_hnap_test_contract_normalizes_default_protocol_alias() -> None:
    plan = _hnap_plan()
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trigger"]}
    scenarios = required_trigger_scenarios(reproduction, plan)
    data = {"tests": [{
        "id": "regression", "kind": "regression", "expect": "pass",
        "basis": "standalone", "request": {"method": "GET", "path": "/"},
        "protocol": "default", "response": {"statuses": [200]},
    }, {
        "id": "vulnerability", "kind": "vulnerability",
        "expect": "fatal_exit", "basis": "trigger",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": scenarios[0]["request"],
    }, {
        "id": "independent", "kind": "independent", "expect": "pass",
        "basis": "standalone", "request": {"method": "GET", "path": "/HNAP1"},
        "response": {"statuses": [200, 404]},
    }]}

    tests = validate_tests(data, required_trigger_scenarios=scenarios)

    assert tests[0]["request"] == {"method": "GET", "path": "/"}
    assert "protocol" not in tests[0]


def test_hnap_get_control_reports_protocol_mismatch() -> None:
    plan = _hnap_plan()
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trigger"]}
    scenarios = required_trigger_scenarios(reproduction, plan)
    trigger = scenarios[0]["request"]

    with pytest.raises(RepairError, match="protocol_method_mismatch") as exc:
        validate_tests({"tests": [{
            "id": "vuln-hnap", "kind": "vulnerability",
            "expect": "fatal_exit", "basis": "trigger",
            "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
            "request": {"method": "GET", "path": "/HNAP1",
                        "soap_action": trigger["soap_action"]},
        }]}, required_trigger_scenarios=scenarios)

    message = str(exc.value)
    assert "standalone GET/HEAD control" in message
    assert "omit protocol" in message


def test_hnap_tests_prompt_and_runner_preserve_protocol() -> None:
    plan = _hnap_plan()
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trigger"]}
    prompt = build_tests_prompt(reproduction, "Operator fixed checks: 1", plan)
    instruction = prompt["instruction"]

    assert HTTP_ASCII_HNAP_SOAPACTION_PORT80 in instruction
    assert "The protocol field is selected per test" in instruction
    assert "omit protocol" in instruction
    assert "http-ascii-auth-form-multi-step-port80" not in instruction
    assert '"count":4000' in instruction
    assert "never expand" in instruction

    class Control:
        def current_target(self):
            return {"pid": 0, "sha256": "target-sha"}

        def target_exits(self):
            return []

        def deliver(self, request, protocol=None):
            assert protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80
            assert request["soap_action"].endswith("GetDeviceSettings")
            return {"receive": "eof", "http_complete": True,
                    "response_hex": b"HTTP/1.1 200 OK\r\n\r\n".hex()}

    result = run_one_test(Control(), {
        "id": "reg-hnap", "kind": "regression", "expect": "pass",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": {"method": "POST", "path": "/HNAP1",
                    "soap_action": "http://purenetworks.com/HNAP1/"
                                   "GetDeviceSettings",
                    "xml_body": XML_BODY},
        "response": {"statuses": [200]},
    }, phase="candidate", exit_timeout=0)

    assert result["passed"] is True


def test_generated_hnap_pass_test_uses_session_response_window() -> None:
    class Control:
        timeout = 35.0

        def current_target(self):
            return {"pid": 0, "sha256": "target-sha"}

        def target_exits(self):
            return []

        def deliver(self, request, protocol=None, timeout=None, **_):
            assert protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80
            assert timeout == 35.0
            return {"receive": "eof", "http_complete": True,
                    "response_hex": b"HTTP/1.1 200 OK\r\n\r\n".hex()}

    result = run_one_test(Control(), {
        "id": "reg-hnap", "kind": "regression", "expect": "pass",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": {"method": "POST", "path": "/HNAP1",
                    "soap_action": "http://purenetworks.com/HNAP1/"
                                   "GetDeviceSettings",
                    "xml_body": XML_BODY},
        "response": {"statuses": [200]},
    }, phase="baseline", exit_timeout=10.0)

    assert result["passed"] is True


def test_exact_hnap_baseline_facts_reuse_reproduction_once(tmp_path) -> None:
    from repair_tool.firmware.tests import baseline_oracle

    request = {
        "method": "POST", "path": "/HNAP1",
        "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
        "xml_body": XML_BODY,
    }
    trigger = {
        "method": "POST", "path": "/HNAP1",
        "soap_action": {"prefix": "http://purenetworks.com/HNAP1/"
                                   "GetDeviceSettings/", "text": "A",
                        "count": 4000},
        "xml_body": XML_BODY,
    }
    tests = [
        {"id": "normal", "kind": "regression", "expect": "pass",
         "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
         "request": dict(request),
         "response": {"statuses": [200], "contains": "OK"}},
        {"id": "trigger", "kind": "vulnerability", "expect": "fatal_exit",
         "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
         "request": dict(trigger)},
    ]

    class Control:
        def __init__(self):
            self.calls = 0

        def current_target(self):
            return {"pid": 0, "sha256": "baseline"}

        def target_exits(self):
            return []

        def deliver(self, *_args, **_kwargs):
            self.calls += 1
            raise AssertionError("exact baseline facts must not be replayed")

        def restart(self, *_args, **_kwargs):
            raise AssertionError("reused facts must not restart baseline")

    reproduction = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "detail": [
            {"id": "normal_control", "expect": "response", "status": "ok",
             "request": request,
             "delivery": {"receive": "eof", "bytes": 42, "sha256": "normal"},
             "response_observation": {
                 "http_status": 200, "body_sha256": "body",
                 "body_hex": b"OK".hex(), "retained_bytes": 42}},
            {"id": "long_action_trigger", "expect": "fatal_exit",
             "status": "fault_confirmed", "request": trigger,
             "delivery": {"receive": "eof", "bytes": 43, "sha256": "trigger"},
             "exit_record": {"pid": 0, "sha256": "baseline",
                             "signal_name": "SIGSEGV"}},
        ],
    }
    root = tmp_path
    results = baseline_oracle(Control(), tests, root / "oracle",
                              baseline_sha="baseline",
                              reproduction=reproduction)
    assert [item["baseline_source"] for item in results] == [
        "reproduction", "reproduction"]
    oracle = json.loads((root / "oracle" / "baseline-oracle.json").read_text())
    assert oracle["reused_reproduction_facts"] == [
        {"id": "normal", "source": "reproduction",
         "attempt": "normal_control"},
        {"id": "trigger", "source": "reproduction",
         "attempt": "long_action_trigger"},
    ]


def test_reused_reproduction_assertion_mismatch_is_reported(tmp_path) -> None:
    """A wrong model assertion fails the oracle instead of crashing it."""
    from repair_tool.config import RepairError
    from repair_tool.firmware.tests import baseline_oracle

    request = {"method": "POST", "path": "/HNAP1",
               "soap_action": "http://purenetworks.com/HNAP1/Login",
               "xml_body": "<soap:Envelope/>"}
    tests = [{
        "id": "normal", "kind": "regression", "expect": "pass",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": dict(request),
        # The model asserts a string the baseline never returns.
        "response": {"statuses": [200], "contains": "NEVER_RETURNED"},
    }]

    class Control:
        def current_target(self):
            return {"pid": 0, "sha256": "baseline"}

        def target_exits(self):
            return []

        def deliver(self, *_args, **_kwargs):
            raise AssertionError("exact baseline facts must not be replayed")

    reproduction = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "detail": [{
            "id": "normal_control", "expect": "response", "status": "ok",
            "request": request,
            "delivery": {"receive": "eof", "bytes": 42, "sha256": "normal"},
            "response_observation": {
                "http_status": 200, "body_sha256": "body",
                "body_hex": b"OK".hex(), "retained_bytes": 42},
        }],
    }
    with pytest.raises(RepairError) as exc_info:
        baseline_oracle(Control(), tests, tmp_path / "oracle",
                        baseline_sha="baseline", reproduction=reproduction)
    assert exc_info.value.status == "baseline_oracle_failed"
    oracle = json.loads(
        (tmp_path / "oracle" / "baseline-oracle.json").read_text())
    assert oracle["reused_reproduction_facts"] == [{
        "id": "normal", "source": "reproduction",
        "attempt": "normal_control"}]
    assert oracle["failures"] == [{
        "id": "normal", "reason": "HTTP response assertion failed"}]


def test_per_request_cgi_exit_identity_remains_sha_bound() -> None:
    from repair_tool.firmware.rehost import crash_evidence

    class PerRequestControl:
        calls = 0

        def current_target(self):
            return {"pid": 0, "sha256": "target-sha",
                    "lifecycle": "per-request-cgi"}

        def target_exits(self):
            if self.calls == 0:
                return []
            return [{
                "pid": 0, "actual_pid": 4242, "sha256": "target-sha",
                "signal_name": "SIGSEGV", "intentional": False,
                "lifecycle": "per-request-cgi",
            }]

        def deliver(self, request, protocol=None):
            self.calls += 1
            return {"delivery": True}

    evidence = crash_evidence(PerRequestControl(), {"soap_action": "A"})

    assert evidence["target"]["pid"] == 0
    assert evidence["target"]["lifecycle"] == "per-request-cgi"
    assert evidence["observation"]["signal"] == "SIGSEGV"


def test_per_request_cgi_identity_is_narrow(tmp_path: Path) -> None:
    from repair_tool.config import RepairError
    from repair_tool.firmware.rehost import SessionControl

    class Admin:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def status(self):
            return {"target": {"pid": 0, "sha256": "target-sha"}}

    (tmp_path / "admin.sock").write_text("", encoding="utf-8")
    control = SessionControl(tmp_path)
    control.status = Admin().status

    with pytest.raises(RepairError, match="no valid target"):
        control.current_target()
