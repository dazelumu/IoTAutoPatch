"""Automatic data-profile onboarding contracts."""
from __future__ import annotations

import json
import signal
import socket
import struct
import threading
from pathlib import Path

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.profiles import generic_daemon as supervisor_module
from repair_tool.firmware.profiles.auto_profile import (
    AUTO_PROFILE_SCHEMA, auto_profile_candidates, build_auto_profile,
    _session_launch_dir, load_auto_profile, run_boot_trial_candidates,
    save_auto_profile,
)
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan
from repair_tool.firmware.profiles.generic_daemon import (
    GenericDaemonSupervisor, _parse_gdb_registers, _parse_gdb_stop,
    resolve_fault_debug_settings,
)


def elf32(machine: int = 8, *, big_endian: bool = True,
          e_flags: int = 0x1000) -> bytes:
    endian = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes((1, 2 if big_endian else 1, 1)) + b"\0" * 9
    header = struct.pack(
        endian + "HHIIIIIHHHHHH",
        2, machine, 1, 0x400000, 52, 0, e_flags,
        52, 32, 0, 0, 0, 0,
    )
    return ident + header + b"\0" * 12


def lighttpd_rootfs(root: Path) -> Path:
    rootfs = root / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "etc/lighttpd").mkdir(parents=True)
    (rootfs / "sbin/lighttpd").write_bytes(elf32())
    (rootfs / "etc/lighttpd/lighttpd.conf").write_text(
        'server.port = 80\nserver.document-root = "/www"\n', encoding="utf-8")
    return rootfs


def elf32_with_load(*, big_endian: bool = True) -> bytes:
    """Minimal ELF32 with one file-backed executable PT_LOAD segment."""
    endian = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes((1, 2 if big_endian else 1, 1)) + b"\0" * 9
    header = struct.pack(
        endian + "HHIIIIIHHHHHH",
        2, 8, 1, 0x400000, 52, 0, 0x1000,
        52, 32, 1, 0, 0, 0,
    )
    load = struct.pack(
        endian + "IIIIIIII", 1, 0, 0x400000, 0x400000,
        52 + 32 + 4, 52 + 32 + 4, 5, 0x1000)
    return ident + header + load + b"\0" * 4


def test_boot_plan_infers_sbin_lighttpd_with_config(tmp_path: Path) -> None:
    root = tmp_path
    plan = infer_boot_plan(lighttpd_rootfs(root))
    target = plan["targets"][0]

    assert target["path"] == "sbin/lighttpd"
    assert target["protocol_registered"] is True
    assert target["launch"] == {
        "mode": "daemon-with-generated-config",
        "argv": ["/sbin/lighttpd", "-f", "/tmp/lighttpd.conf", "-D"],
        "runtime_config": "lighttpd-minimal",
        "port": 80,
        "readiness_path": "/",
    }


def test_auto_profile_is_draft_sha_bound_and_not_authoritative(tmp_path: Path) -> None:
    root = tmp_path
    rootfs = lighttpd_rootfs(root)
    plan = infer_boot_plan(rootfs)
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="a" * 64,
        rehost_run_id="triage-test", brand="dlink")

    assert profile["schema"] == AUTO_PROFILE_SCHEMA
    assert profile["status"] == "draft"
    assert profile["supervisor_template"] == "generic-resident-http-daemon"
    assert profile["target"] == "sbin/lighttpd"
    assert len(profile["target_sha256"]) == 64
    path = root / "auto-profile.json"
    save_auto_profile(profile, path)
    with pytest.raises(RepairError, match="verified boot trial"):
        load_auto_profile(path)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["verification"]["ready_observed"] is False


def test_auto_profile_carries_verified_prestart_dependencies(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin/alphapd").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))
    (rootfs / "bin/nvram_daemon").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))
    (rootfs / "etc_ro/web").mkdir(parents=True)
    (rootfs / "etc_ro/web/wireless.htm").write_text(
        "<html>wireless</html>", encoding="utf-8")
    plan = infer_boot_plan(rootfs)

    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="b" * 64,
        rehost_run_id="triage-test", brand="dlink")

    assert profile["target"] == "bin/alphapd"
    assert profile["supervisor_config"]["prestart"] == ["/bin/nvram_daemon"]

    assert profile["supervisor_config"]["nvram_shim"] is True
    assert profile["supervisor_config"]["read_only_paths"] == ["/etc_ro/web"]
    assert profile["supervisor_config"]["fault_debug"] is False
    assert profile["supervisor_config"]["fault_debug_port"] == 0
    save_auto_profile(profile, tmp_path / "auto-profile.json")


def test_legacy_auto_profile_defaults_to_lightweight_boot() -> None:
    assert resolve_fault_debug_settings({}) == (False, 0)
    assert resolve_fault_debug_settings(
        {"fault_debug": False, "fault_debug_port": 12345}
    ) == (True, 12345)
    assert resolve_fault_debug_settings({"fault_debug": False}) == (False, 0)
    assert resolve_fault_debug_settings(
        {}, fault_debug_port=23456
    ) == (True, 23456)


def test_generic_daemon_debug_restart_modes_are_explicit() -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)

    supervisor._apply_fault_debug_settings(False, 0)
    assert (supervisor.fault_debug, supervisor.fault_debug_port) == (False, 0)

    supervisor._apply_fault_debug_settings(False, 12345)
    assert (supervisor.fault_debug, supervisor.fault_debug_port) == (True, 12345)

    for value in ("true", 1, None):
        with pytest.raises(ValueError, match="fault_debug must be boolean"):
            supervisor._apply_fault_debug_settings(value, 0)


def test_nvram_shim_replaces_only_nvram_prestart_daemons() -> None:
    effective, skipped = GenericDaemonSupervisor._effective_prestarts({
        "nvram_shim": True,
        "prestart": ["/bin/nvram_daemon", "/bin/watchdogd"],
    })

    assert effective == ["/bin/watchdogd"]
    assert skipped == ["/bin/nvram_daemon"]

    effective, skipped = GenericDaemonSupervisor._effective_prestarts({
        "nvram_shim": False,
        "prestart": ["/bin/nvram_daemon"],
    })
    assert effective == ["/bin/nvram_daemon"]
    assert skipped == []


def test_auto_profile_rejects_unsafe_prestart_paths(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin/alphapd").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))
    (rootfs / "bin/nvram_daemon").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))
    plan = infer_boot_plan(rootfs)
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="c" * 64,
        rehost_run_id="triage-test", brand="dlink")
    profile["supervisor_config"]["prestart"] = ["/../etc/shadow"]

    with pytest.raises(RepairError, match="Unsafe profile path"):
        save_auto_profile(profile, tmp_path / "auto-profile.json")


def test_auto_profile_rejects_unsafe_read_only_paths(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin/alphapd").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))
    (rootfs / "bin/nvram_daemon").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))
    (rootfs / "etc_ro/web").mkdir(parents=True)
    plan = infer_boot_plan(rootfs)
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="c" * 64,
        rehost_run_id="triage-test", brand="dlink")
    profile["supervisor_config"]["read_only_paths"] = ["//../etc"]

    with pytest.raises(RepairError, match="Invalid read-only content paths"):
        save_auto_profile(profile, tmp_path / "auto-profile.json")


def test_auto_profile_retargets_lighttpd_process_to_module(tmp_path: Path) -> None:
    from repair_tool.firmware.intake import _retarget_auto_profile
    from repair_tool.firmware.profiles.auto_profile import mark_boot_trial

    rootfs = lighttpd_rootfs(tmp_path)
    (rootfs / "lib").mkdir()
    (rootfs / "lib/mod_graph_auth.so").write_bytes(
        elf32())
    (rootfs / "etc/conf.d").mkdir(parents=True)
    (rootfs / "etc/conf.d/graph_auth.conf").write_text(
        'server.modules += ( "mod_graph_auth" )\n'
        'graph_auth.session_dir = "/tmp/graph"\n'
        'graph_auth.except_paths = (\n'
        '  "/css/" => ""\n'
        ')\n',
        encoding="utf-8")
    plan = infer_boot_plan(rootfs)
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="a" * 64,
        rehost_run_id="triage-test", brand="dlink")
    profile = mark_boot_trial(profile, {
        "schema": "boot-trial-v1", "status": "booted"
    })
    artifact = tmp_path / "auto-profile.json"
    save_auto_profile(profile, artifact)
    cfg = {
        "firmware": {
            "target": "lib/mod_graph_auth.so",
            "runtime_state": [
                {"path": "gh_nvram/setup_wizard_ap", "content": "0\n"}
            ],
        }
    }

    result = _retarget_auto_profile(rootfs, artifact, cfg)

    assert result["target"] == "lib/mod_graph_auth.so"
    assert result["process_target"] == "sbin/lighttpd"
    assert result["supervisor_config"]["argv"][0] == "/sbin/lighttpd"
    assert result["supervisor_config"]["runtime_config"]["modules"] == [
        "mod_graph_auth"
    ]
    assert result["supervisor_config"]["runtime_config"]["directives"] == [
        'graph_auth.session_dir = "/tmp/graph"'
    ]
    assert result["supervisor_config"]["runtime_state"] == [
        {"path": "gh_nvram/setup_wizard_ap", "content": "0\n"}
    ]


def test_auto_profile_binds_thttpd_cgi_target_and_keeps_rendered_config(
        tmp_path: Path) -> None:
    from repair_tool.firmware.intake import _retarget_auto_profile
    from repair_tool.firmware.profiles.auto_profile import mark_boot_trial
    from tests.test_firmware_boot_plan import thttpd_rootfs

    rootfs = thttpd_rootfs(tmp_path)
    plan = infer_boot_plan(rootfs, ["htdocs/cgibin"])
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="a" * 64,
        rehost_run_id="triage-test", brand="dlink")
    assert profile["target"] == "sbin/httpd"
    rendered = profile["supervisor_config"]["runtime_state"]
    assert rendered[0]["path"] == "var/run/httpd.conf"
    profile = mark_boot_trial(profile, {
        "schema": "boot-trial-v1", "status": "booted"})
    artifact = tmp_path / "auto-profile.json"
    save_auto_profile(profile, artifact)
    cfg = {
        "firmware": {
            "target": "htdocs/cgibin",
            "protocol": "http-ascii-auth-form-multi-step-port80",
            "runtime_state": [
                {"path": "var/run/nvram_state", "content": "1\n"},
                # Declared state for the same path overrides the rendered one.
                {"path": "var/run/httpd.conf", "content": "Port 80\n"},
            ],
        }
    }

    result = _retarget_auto_profile(rootfs, artifact, cfg, plan)

    assert result["target"] == "htdocs/cgibin"
    assert result["process_target"] == "sbin/httpd"
    assert result["target_lifecycle"] == "per-request-cgi"
    assert result["cgi_binding"]["served_by"] == "sbin/httpd"
    assert result["supervisor_config"]["argv"] == [
        "/sbin/httpd", "-f", "/var/run/httpd.conf", "-n"]
    state = {item["path"]: item["content"]
             for item in result["supervisor_config"]["runtime_state"]}
    assert state == {"var/run/nvram_state": "1\n",
                     "var/run/httpd.conf": "Port 80\n"}


def test_generic_daemon_generates_module_lighttpd_config() -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    config = supervisor._lighttpd_config({
        "modules": ["mod_graph_auth"],
        "directives": ['graph_auth.session_dir = "/tmp/graph"'],
    })

    assert 'server.modules = ("mod_graph_auth")' in config
    assert 'graph_auth.session_dir = "/tmp/graph"' in config


def test_fastcgi_vendor_config_survives_profile_build_and_load(
        tmp_path: Path) -> None:
    """The vendor lighttpd config path must round-trip through the whole
    automatic profile pipeline (build -> retarget -> save -> load)."""
    from repair_tool.firmware.intake import _retarget_auto_profile
    from repair_tool.firmware.profiles.auto_profile import mark_boot_trial
    from tests.test_firmware_boot_plan import write_fastcgi_rootfs

    rootfs = write_fastcgi_rootfs(tmp_path)
    plan = infer_boot_plan(
        rootfs, ["bin/prog.cgi"],
        {"bin/prog.cgi": "http-ascii-hnap-soapaction-port80"})
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="a" * 64,
        rehost_run_id="triage-test", brand="dlink")
    assert profile["target"] == "bin/lighttpd"
    launch = profile["supervisor_config"]
    assert launch["argv"] == [
        "/bin/lighttpd", "-f", "/tmp/lighttpd.conf",
        "-m", "/etc_ro/lighttpd/lib/", "-D"]
    assert launch["runtime_config"] == {
        "vendor_config": "/etc_ro/lighttpd/lighttpd.conf"}
    assert launch["runtime_dirs"] == [
        "/tmp/log", "/var", "/var/log/lighttpd", "/var/run"]

    profile = mark_boot_trial(profile, {
        "schema": "boot-trial-v1", "status": "booted"})
    artifact = tmp_path / "auto-profile.json"
    save_auto_profile(profile, artifact)
    result = _retarget_auto_profile(rootfs, artifact, {
        "firmware": {"target": "bin/prog.cgi"}}, plan)
    assert result["target"] == "bin/prog.cgi"
    assert result["process_target"] == "bin/lighttpd"
    assert result["target_lifecycle"] == "per-request-cgi"
    assert result["cgi_binding"]["served_by"] == "bin/lighttpd"
    # The vendor config reference is preserved and validated on load.
    assert result["supervisor_config"]["runtime_config"] == {
        "vendor_config": "/etc_ro/lighttpd/lighttpd.conf"}
    loaded = load_auto_profile(artifact, require_boot_trial=False)
    assert loaded["supervisor_config"]["runtime_config"] == {
        "vendor_config": "/etc_ro/lighttpd/lighttpd.conf"}


def test_auto_profile_rejects_unsafe_vendor_config_path(tmp_path: Path) -> None:
    from repair_tool.firmware.profiles.auto_profile import mark_boot_trial
    from tests.test_firmware_boot_plan import write_fastcgi_rootfs

    rootfs = write_fastcgi_rootfs(tmp_path)
    plan = infer_boot_plan(rootfs, ["bin/prog.cgi"],
                           {"bin/prog.cgi": "http-ascii-hnap-soapaction-port80"})
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="a" * 64,
        rehost_run_id="triage-test", brand="dlink")
    profile = mark_boot_trial(profile, {
        "schema": "boot-trial-v1", "status": "booted"})
    profile["supervisor_config"]["runtime_config"] = {
        "vendor_config": "/etc_ro/../etc_ro/lighttpd/lighttpd.conf"}
    artifact = tmp_path / "auto-profile.json"
    with pytest.raises(RepairError) as exc:
        # Validation happens on save, so an unsafe artifact never lands.
        save_auto_profile(profile, artifact)
    assert "vendor lighttpd configuration" in str(exc.value)


def test_auto_profile_rejects_unsupported_candidate(tmp_path: Path) -> None:
    root = tmp_path
    rootfs = root / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin/httpd").write_bytes(elf32(machine=40, big_endian=False, e_flags=0x05000400))
    plan = infer_boot_plan(rootfs)
    with pytest.raises(RepairError, match="No static boot target"):
        build_auto_profile(rootfs, plan, firmware_sha256="a" * 64,
                           rehost_run_id="triage-test", brand="dlink")


def test_auto_candidates_are_bounded_and_ordered(tmp_path: Path) -> None:
    rootfs = lighttpd_rootfs(tmp_path)
    (rootfs / "usr" / "sbin").mkdir(parents=True)
    (rootfs / "usr/sbin/httpd").write_bytes(elf32())
    (rootfs / "usr/sbin/lighttpd").write_bytes(elf32())
    (rootfs / "www").mkdir()
    plan = infer_boot_plan(rootfs)

    candidates = auto_profile_candidates(plan)

    assert candidates
    assert len(candidates) <= 3
    confidences = [item["confidence"] for item in candidates]
    assert confidences == sorted(confidences, reverse=True)
    assert all(item["architecture"]["registered"] is True
               and item["protocol_registered"] is True
               and item["launch"]["port"] == 80 for item in candidates)


def test_multi_candidate_trial_falls_back_and_keeps_failure_evidence(
        tmp_path: Path, monkeypatch) -> None:
    from repair_tool.firmware.profiles import auto_profile

    rootfs = lighttpd_rootfs(tmp_path)
    plan = infer_boot_plan(rootfs)
    artifact = tmp_path / "auto-profile.json"
    output = tmp_path / "trials"

    def failing_trial(profile_artifact, rootfs, candidate_output, **kwargs):
        assert Path(candidate_output).name == "candidate-01"
        raise RepairError("adaptation_required", "daemon did not become ready")

    monkeypatch.setattr(auto_profile, "run_boot_trial", failing_trial)
    selection = run_boot_trial_candidates(
        rootfs, plan, firmware_sha256="a" * 64,
        rehost_run_id="triage-test", brand="dlink",
        profile_artifact=artifact, output=output)

    assert selection["schema"] == "boot-trial-selection-v1"
    assert selection["status"] == "all_candidates_failed"
    assert selection["attempts"][0]["error"] == "daemon did not become ready"
    assert (output / "candidate-01" / "boot-trial.json").is_file()


def test_generic_daemon_readiness_uses_raw_localhost_http() -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.port = 80
    supervisor.readiness_path = "/"
    supervisor.readiness_statuses = {200, 401, 403, 404}

    def serve(server: socket.socket) -> None:
        with server:
            conn, _ = server.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(
                    b"HTTP/1.0 404 Not Found\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    supervisor.port = server.getsockname()[1]
    thread = threading.Thread(target=serve, args=(server,), daemon=True)
    thread.start()

    assert supervisor._readiness_ok() is True
    thread.join(timeout=2)


def test_generic_daemon_runtime_probe_gate_resets_between_launches(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.root = tmp_path / "private-rootfs"
    gate = supervisor.root / "tmp" / ".repair_runtime_probe_active"

    supervisor._enable_runtime_probe_gate()
    assert gate.read_text(encoding="ascii") == "ready\n"

    supervisor._clear_runtime_probe_gate()
    assert gate.exists() is False


def test_boot_trial_moves_long_case_sessions_to_short_af_unix_paths(
        tmp_path: Path) -> None:
    if not hasattr(supervisor_module.os, "getpgid"):
        pytest.skip("short AF_UNIX boot-session path requires POSIX temp paths")
    short = tmp_path / "case" / "session"
    assert _session_launch_dir(short) == short

    long_case = tmp_path / ("l" * 140) / "work" / "boot-trial"
    long_session = long_case / "candidate-01" / "session"
    actual = _session_launch_dir(long_session)

    try:
        assert actual != long_session
        assert actual.is_dir()
        assert str(actual).startswith("/tmp/repair-boot-")
        assert len(str(actual / "admin.sock").encode()) < 108
        assert len(str(actual / "http.sock").encode()) < 108
    finally:
        actual.rmdir()


def test_generic_daemon_restores_qemu_target_signal_from_proot_exit(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.launch_sequence = 1
    supervisor.target_rel = "sbin/lighttpd"
    supervisor.root = tmp_path / "rootfs"
    supervisor.root.mkdir()
    fault_log = tmp_path / "target-1.qemu.log"
    fault_log.write_text(
        "pc=0x00400004 HI=0x00000000 LO=0x00000000\n"
        "GPR04: a0 00000001 a1 00000002 a2 00000003 a3 00000004\n"
        "GPR28: gp 10009000 sp 7fff2000 s8 00000000 ra 00400000\n"
        "pc=0x00400000 HI=0x00000000 LO=0x00000000\n"
        "GPR04: a0 00000009 a1 0000000a a2 0000000b a3 0000000c\n"
        "GPR28: gp 10009000 sp 7fff2000 s8 00000000 ra 00400004\n")
    supervisor.target = {
        "pid": 3, "label": "target-1", "sha256": "a" * 64,
        "launch_id": "launch-1", "intentional_stop": False,
        "fault_log": fault_log,
    }
    supervisor.report = {"events": []}
    supervisor.exit_lock = threading.Lock()
    (tmp_path / "target-1.log").write_bytes(
        b"proot startup log\n"
        b"qemu: uncaught target signal 11 (Segmentation fault) - core dumped\n")

    supervisor._record_exit(255)

    record = json.loads(
        (tmp_path / "target-exits.jsonl").read_text(encoding="utf-8"))
    assert record["exit_code"] is None
    assert record["signal"] == 11
    assert record["signal_name"] == "SIGSEGV"
    assert record["host_returncode"] == 255
    assert record["qemu_target_signal"] == 11
    assert record["source"] == "PRoot wait + QEMU target signal log"
    assert record["fault_log_path"] == str(fault_log)
    assert record["debug_context"]["pc"] == 0x00400000
    assert record["debug_context"]["ra"] == 0x00400004


def test_generic_daemon_parses_qemu_fault_context_and_code_words(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.root = tmp_path / "rootfs"
    supervisor.root.mkdir()
    supervisor.target_rel = "sbin/lighttpd"
    code = bytes.fromhex("1122334455667788")
    target = supervisor.root / supervisor.target_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    mapping_offset = len(elf32()) + 0x100
    target.write_bytes(elf32() + b"\0" * 0x100 + code)
    supervisor._mappings = [{
        "guest_vaddr": 0x00400000,
        "file_offset": mapping_offset,
        "filesz": len(code),
        "flags": 1,
    }]
    fault_log = tmp_path / "target-1.qemu.log"
    fault_log.write_text(
        "pc=0x00400004 HI=0x00000000 LO=0x00000000\n"
        "GPR04: a0 00000001 a1 00000002 a2 00000003 a3 00000004\n"
        "GPR28: gp 10009000 sp 7fff2000 s8 00000000 ra 00400000\n"
        "pc=0x00400000 HI=0x00000000 LO=0x00000000\n"
        "GPR04: a0 00000009 a1 0000000a a2 0000000b a3 0000000c\n"
        "GPR28: gp 10009000 sp 7fff2000 s8 00000000 ra 00400004\n")

    context = supervisor.parse_fault_context(fault_log)

    assert context["pc"] == 0x00400000
    assert context["ra"] == 0x00400004
    assert context["a0"] == 9
    assert context["static_code_words"] == [
        {"register": "pc", "vaddr": 0x00400000,
         "bytes_hex": code[:4].hex()},
        {"register": "ra", "vaddr": 0x00400004,
         "bytes_hex": code[4:8].hex()},
    ]


def test_generic_daemon_launch_binds_bounded_qemu_cpu_log(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.qemu_base = "qemu-mipsel"
    supervisor.prefix = ["proot", "-q", "qemu-mipsel", "-r", "/rootfs"]
    supervisor.runtime = tmp_path / "runtime"
    (supervisor.runtime / "log").mkdir(parents=True)
    supervisor._mappings = [{
        "guest_vaddr": 0x00400000,
        "file_offset": 0x100,
        "filesz": 0x1000,
        "flags": 1,
    }]
    options = supervisor._fault_debug_qemu_options(Path("target-1.qemu.log"))

    assert options == (
        " -d cpu -dfilter 0x400000..0x400fff -D /runtime-log/target-1.qemu.log")


def test_generic_daemon_qemu_wrapper_source_is_target_scoped() -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)

    source = supervisor._qemu_wrapper_source()

    # Only listed guest programs receive QEMU diagnostics; the list is
    # ':'-separated so a per-request CGI can be tracked beside its daemon.
    assert 'in_list(target_list, argv[index], 0)' in source
    assert 'REPAIR_QEMU_WRAPPER_OPTIONS' in source
    assert 'REPAIR_QEMU_WRAPPER_TARGET' in source
    assert "execv(REPAIR_QEMU_PATH, expanded)" in source
    # The CGI branch owns the QEMU child so its exit can be recorded.
    assert 'REPAIR_CGI_EXIT_LOG' in source
    # PRoot invokes the wrapper as ``qemu -U NAME -0 <guest> ...``; the
    # CGI program is matched among all arguments, not only argv[1].
    assert 'in_list(target_list, argv[index], 1)' in source
    assert 'if (cgi_match) program = cgi_program;' in source
    assert 'waitpid(child, &status, 0)' in source
    # The daemon must keep the wrapper settings in its environment:
    # PRoot re-enters the wrapper for every CGI the daemon execs, and
    # those invocations read the same variables from the daemon's
    # environment.  Only the debug flag is cleared.
    assert 'unsetenv("REPAIR_QEMU_WRAPPER_TARGET")' not in source
    assert 'unsetenv("REPAIR_QEMU_WRAPPER_OPTIONS")' not in source
    assert 'unsetenv("REPAIR_CGI_EXIT_LOG")' not in source
    assert 'unsetenv("REPAIR_CGI_QEMU_LOG")' not in source
    assert 'unsetenv("REPAIR_QEMU_WRAPPER_DEBUG")' in source


def test_generic_daemon_fault_debug_qemu_options_handles_empty_mapping(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor._mappings = [{
        "guest_vaddr": 0x00400000,
        "file_offset": 0x100,
        "filesz": 0,
        "flags": 1,
    }]

    assert supervisor._fault_debug_qemu_options(
        Path("target-1.qemu.log")) == ""


def test_gdb_fault_context_packet_helpers() -> None:
    stop = _parse_gdb_stop(b"T0bthread:1;")
    assert stop == ("signal", 11)

    words = [0] * 38
    for index, value in {
        4: 1, 5: 2, 6: 3, 7: 4, 28: 0x10009000,
        29: 0x7FFF2000, 31: 0x00400004, 37: 0x00400000,
    }.items():
        words[index] = value
    registers = _parse_gdb_registers(
        b"".join(value.to_bytes(4, "big").hex().encode() for value in words))

    assert registers["pc"] == 0x00400000
    assert registers["ra"] == 0x00400004
    assert registers["sp"] == 0x7FFF2000
    assert registers["a0"] == 1


def test_gdb_fault_context_decodes_mips32le_registers() -> None:
    words = [0] * 38
    for index, value in {
        4: 0x10203040, 31: 0x00400004, 37: 0x00400000,
    }.items():
        words[index] = value
    payload = b"".join(
        value.to_bytes(4, "little").hex().encode() for value in words)

    registers = _parse_gdb_registers(payload, little_endian=True)

    assert registers["a0"] == 0x10203040
    assert registers["pc"] == 0x00400000
    assert registers["ra"] == 0x00400004


def test_gdbstub_connection_retries_until_handshake_is_ready(
        tmp_path: Path, monkeypatch) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.report = {"events": []}
    supervisor.fault_debug_port = 12345
    supervisor.fault_socket = None

    class FakeSocket:
        def __init__(self):
            self.timeout = None
            self.closed = False

        def settimeout(self, value):
            self.timeout = value

        def sendall(self, data):
            raise AssertionError("packet helper should be stubbed")

        def close(self):
            self.closed = True

    class FakeProcess:
        pid = 931
        returncode = None

        def poll(self):
            return None

    socket_ready = FakeSocket()
    connections = []

    def create_connection(address, timeout=5.0):
        assert address == ("127.0.0.1", 12345)
        assert timeout == 5.0
        if not connections:
            connections.append("refused")
            raise ConnectionRefusedError("listener not ready")
        connections.append("ready")
        return socket_ready

    monkeypatch.setattr(supervisor_module.socket, "create_connection",
                        create_connection)
    monkeypatch.setattr(supervisor, "_gdb_command",
                        lambda command: b"T05thread:1;")
    monkeypatch.setattr(supervisor, "_gdb_send_packet", lambda command: None)

    assert supervisor._connect_fault_debug_socket(FakeProcess()) is True
    assert connections == ["refused", "ready"]
    assert supervisor.fault_socket is socket_ready
    events = [item["event"] for item in supervisor.report["events"]]
    assert "gdbstub_connect_retry" in events
    assert events[-1] == "gdbstub_connected"


def test_gdbstub_connection_stops_when_target_exits_before_handshake(
        tmp_path: Path, monkeypatch) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.report = {"events": []}
    supervisor.fault_debug_port = 12345
    supervisor.fault_socket = None

    class FakeProcess:
        pid = 931
        returncode = 255

        def poll(self):
            return 255

    def create_connection(*args, **kwargs):
        raise AssertionError("must not connect after target exit")

    monkeypatch.setattr(supervisor_module.socket, "create_connection",
                        create_connection)

    assert supervisor._connect_fault_debug_socket(FakeProcess()) is False
    assert supervisor.fault_socket is None
    failure = supervisor.report["events"][-1]
    assert failure["event"] == "gdbstub_connect_failed"
    assert failure["reason"] == "target_exited_before_handshake"


def test_gdbstub_monitor_collects_fault_then_continues_target(
        tmp_path: Path, monkeypatch) -> None:
    if not hasattr(signal, "SIGKILL"):
        pytest.skip("fatal-stop termination requires POSIX SIGKILL")
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.report = {"events": []}
    supervisor.fault_debug_context = None
    supervisor.fault_socket = type("Socket", (), {
        "settimeout": lambda self, value: None,
    })()
    expected_context = {
        "source": "qemu gdbstub fault stop", "signal": 11,
        "pc": 0x00400000,
    }
    continued = []
    killed = []
    recorded = []

    class FakeProcess:
        pid = 931
        returncode = None

        def poll(self):
            return None if not killed else -9

        def wait(self):
            return -9

    supervisor.process = FakeProcess()
    monkeypatch.setattr(supervisor_module.select, "select",
                        lambda *args, **kwargs: ([supervisor.fault_socket], [], []))
    monkeypatch.setattr(supervisor, "_collect_gdb_fault_context",
                        lambda: expected_context)

    def kill_group(_process, signum):
        killed.append(signum)

    def send_packet(packet):
        continued.append(packet)

    def record_exit(returncode):
        recorded.append(returncode)
        assert supervisor.fault_debug_context == expected_context

    monkeypatch.setattr(supervisor, "_gdb_send_packet", send_packet)
    monkeypatch.setattr(supervisor, "_record_exit", record_exit)
    monkeypatch.setattr(supervisor, "_signal_process_group", kill_group)

    supervisor._monitor_process()

    assert continued == []
    assert killed == [signal.SIGKILL]
    assert recorded == [-9]
    assert supervisor.report["events"][-1]["event"] == "gdbstub_fault_stop"
    assert supervisor.report["events"][-1]["context"] == expected_context


def test_record_exit_preserves_collected_gdb_fault_context(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.report = {"events": []}
    supervisor.process_rel = "bin/alphapd"
    supervisor.target_rel = "bin/alphapd"
    supervisor.launch_sequence = 1
    supervisor.exit_lock = threading.Lock()
    supervisor.target = {
        "pid": 931, "label": "target-1", "program": "/bin/alphapd",
        "sha256": "a" * 64, "launch_id": "launch-1", "fault_log": None,
        "intentional_stop": False,
    }
    supervisor.fault_socket = None
    supervisor.fault_debug_context = {
        "source": "qemu gdbstub fault stop", "signal": 11,
        "pc": 0x00400000,
    }

    supervisor._record_exit(-9)

    exits = [json.loads(line) for line in
             (tmp_path / "target-exits.jsonl").read_text().splitlines()]
    assert exits[0]["signal_name"] == "SIGSEGV"
    assert exits[0]["debug_context"]["pc"] == 0x00400000
    assert supervisor.fault_debug_context is None


def test_generic_daemon_keeps_lightweight_mode_without_explicit_debug(
        tmp_path: Path) -> None:
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.fault_debug = False
    supervisor.fault_debug_port = 0
    supervisor._mappings = [{
        "guest_vaddr": 0x00400000, "file_offset": 0,
        "filesz": 0x1000, "flags": 1,
    }]
    supervisor.qemu_base = "qemu-mipsel"
    supervisor.prefix = ["proot", "-q", "qemu-mipsel", "-r", "/rootfs"]
    supervisor.trace = False
    supervisor.process = None
    supervisor.prestart_processes = []
    supervisor.read_only_mounted = True
    supervisor.readiness_path = "/"
    supervisor.readiness_statuses = {200}
    supervisor.port = 80
    supervisor.launch_sequence = 0
    supervisor.prestart = []
    supervisor.argv = ["/sbin/lighttpd"]
    supervisor.env = {"PATH": "/bin"}
    supervisor.out = tmp_path
    supervisor.report = {"events": []}
    supervisor.process_rel = "sbin/lighttpd"
    supervisor.target_rel = "sbin/lighttpd"
    supervisor.original_sha = {}
    supervisor.root = tmp_path / "rootfs"
    (supervisor.root / "tmp").mkdir(parents=True, exist_ok=True)
    supervisor.runtime = tmp_path / "runtime"
    supervisor.tunnel = None
    supervisor.stop_requested = False
    supervisor.exit_lock = threading.Lock()
    supervisor.working_directory = None
    (supervisor.runtime / "log").mkdir(parents=True, exist_ok=True)
    (supervisor.root / "sbin").mkdir(parents=True, exist_ok=True)
    (supervisor.root / "sbin/lighttpd").write_bytes(b"fixture")

    # Capture the final QEMU command before the target is spawned.
    captured = {}
    original_popen = supervisor_module.subprocess.Popen

    def capture_popen(argv, **kwargs):
        captured["argv"] = argv
        raise AssertionError("launch stopped after command construction")

    supervisor_module.subprocess.Popen = capture_popen
    try:
        with pytest.raises(AssertionError):
            supervisor.start_target()
    finally:
        supervisor_module.subprocess.Popen = original_popen

    qemu = supervisor.prefix[supervisor.prefix.index("-q") + 1]
    assert " -d cpu" not in qemu
    assert qemu == captured["argv"][captured["argv"].index("-q") + 1]


def test_generic_daemon_stop_kills_dedicated_proot_qemu_group(
        tmp_path: Path, monkeypatch) -> None:
    if not hasattr(supervisor_module.os, "getpgid"):
        pytest.skip("process-group cleanup requires POSIX os.getpgid")
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.launch_sequence = 1
    supervisor.target_rel = "sbin/lighttpd"
    supervisor.port = 80
    monkeypatch.setattr(supervisor_module, "listener_pids", lambda *_a, **_k: set())
    supervisor.target = {
        "pid": 123, "label": "target-1", "sha256": "a" * 64,
        "launch_id": "launch-1", "intentional_stop": False,
    }
    supervisor.report = {"events": []}
    supervisor.exit_lock = threading.Lock()
    (tmp_path / "target-1.log").write_bytes(b"ready\n")

    calls: list[tuple[int, int]] = []

    class Process:
        pid = 123
        returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = -15
            return self.returncode

    process = Process()
    monkeypatch.setattr(supervisor_module.os, "getpgid", lambda pid: 123)

    def killpg(pgid: int, signum: int) -> None:
        calls.append((pgid, signum))

    monkeypatch.setattr(supervisor_module.os, "killpg", killpg)
    supervisor.process = process
    supervisor.stop_target()

    import signal
    assert calls == [(123, signal.SIGTERM), (123, signal.SIGKILL)]
    record = json.loads(
        (tmp_path / "target-exits.jsonl").read_text(encoding="utf-8"))
    assert record["intentional"] is True
    assert record["host_returncode"] == -15
    assert supervisor.process is None
    assert supervisor.target is None


def _cgi_supervisor(tmp_path: Path) -> GenericDaemonSupervisor:
    """A per-request-CGI supervisor around a resident httpd, no processes."""
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.out = tmp_path
    supervisor.root = tmp_path / "rootfs"
    supervisor.runtime = tmp_path / "runtime"
    (supervisor.runtime / "log").mkdir(parents=True)
    (supervisor.root / "web/cgi-bin/hnap").mkdir(parents=True)
    supervisor.target_rel = "web/cgi-bin/hnap/hnap_service"
    supervisor.process_rel = "web/httpd"
    supervisor.cgi_lifecycle = True
    supervisor.cgi_target = "/web/cgi-bin/hnap/hnap_service"
    supervisor.cgi_aliases = ()
    supervisor.launch_sequence = 1
    supervisor.profile = {"architecture": "mips32be"}
    supervisor.cgi_target = "/web/cgi-bin/hnap/hnap_service"
    cgi = supervisor.root / supervisor.target_rel
    cgi.write_bytes(elf32_with_load())
    (supervisor.root / supervisor.process_rel).write_bytes(elf32_with_load())
    supervisor.target = {
        "pid": 123, "label": "target-1", "program": "/web/httpd",
        "sha256": supervisor_module.sha(cgi),
        "process_sha256": supervisor_module.sha(
            supervisor.root / supervisor.process_rel),
        "process_start_id": "start-1", "launch_id": "launch-1",
        "fault_log": None, "intentional_stop": False,
    }
    supervisor.report = {"events": []}
    supervisor.exit_lock = threading.Lock()
    supervisor.process = type("Process", (), {"pid": 123, "returncode": None,
                                              "poll": lambda self: None})()
    supervisor.port = 80
    supervisor._cgi_log_signal_offset = 0
    supervisor._cgi_exit_offset = 0
    supervisor._cgi_exit_sequence = 0
    return supervisor


def _daemon_log(supervisor: GenericDaemonSupervisor) -> Path:
    return supervisor.out / f"target-{supervisor.launch_sequence}.log"


def test_cgi_log_signals_become_sha_bound_exits_without_daemon_exit(
        tmp_path: Path) -> None:
    supervisor = _cgi_supervisor(tmp_path)
    _daemon_log(supervisor).write_bytes(
        b"Authentication Mode: Normal\n"
        b"qemu: uncaught target signal 11 (Segmentation fault) - core dumped\n"
        b"Login action: AAAA\n")

    supervisor._collect_cgi_log_signals()
    supervisor._collect_cgi_log_signals()

    exits = json.loads((tmp_path / "target-exits.jsonl").read_text(
        encoding="utf-8").splitlines()[0])
    lines = (tmp_path / "target-exits.jsonl").read_text(
        encoding="utf-8").splitlines()
    assert len(lines) == 1, "the same signal must not be counted twice"
    assert exits["pid"] == 0
    assert exits["lifecycle"] == "per-request-cgi"
    assert exits["program"] == supervisor.cgi_target
    assert exits["signal_name"] == "SIGSEGV"
    assert exits["sha256"] == supervisor.target["sha256"]
    assert exits["source"] == "daemon log QEMU target signal"
    assert supervisor.target["pid"] == 123, "the daemon itself stays alive"


def test_cgi_exit_line_via_symlink_alias_is_bound_to_the_target(
        tmp_path: Path) -> None:
    """A daemon may exec a symlink (``prog.fcgi -> /bin/prog.cgi``); the
    wrapper reports that path and it must still bind to the patch target."""
    supervisor = _cgi_supervisor(tmp_path)
    supervisor.cgi_aliases = ("/etc_ro/www/hnap1/prog.fcgi",)
    (supervisor.runtime / "log" / "cgi-exits.jsonl").write_text(
        '{"kind":"signal","code":11,"pid":77,"program":'
        '"/etc_ro/www/hnap1/prog.fcgi","log":""}\n'
        '{"kind":"exit","code":0,"pid":78,"program":"/sbin/myinfo.cgi",'
        '"log":""}\n',
        encoding="utf-8")

    supervisor._collect_cgi_exits()
    supervisor._collect_cgi_exits()

    lines = (tmp_path / "target-exits.jsonl").read_text(
        encoding="utf-8").splitlines()
    assert len(lines) == 1, "unrelated CGI exits and duplicates are dropped"
    record = json.loads(lines[0])
    assert record["program"] == supervisor.cgi_target
    assert record["signal_name"] == "SIGSEGV"
    assert record["actual_pid"] == 77
    assert record["sha256"] == supervisor.target["sha256"]


def test_cgi_replace_rebinds_identity_and_keeps_resident_daemon(
        tmp_path: Path, monkeypatch) -> None:
    supervisor = _cgi_supervisor(tmp_path)
    monkeypatch.setattr(supervisor_module, "process_start_id",
                        lambda pid: "start-1")
    before_pid = supervisor.target["pid"]
    started: list[int] = []
    stopped: list[int] = []
    monkeypatch.setattr(supervisor, "start_target",
                        lambda: started.append(1))
    monkeypatch.setattr(supervisor, "stop_target",
                        lambda: stopped.append(1))
    candidate = tmp_path / "candidate.elf"
    candidate.write_bytes(elf32_with_load())
    # Make the candidate differ from the baseline bytes.
    candidate.write_bytes(candidate.read_bytes()[:-1] + b"\x01")
    candidate_sha = supervisor_module.sha(candidate)

    class FakeControl:
        session = tmp_path

        def current_target(self):
            return supervisor.public_target()

        def target_exits(self):
            return supervisor._load_exits()

    supervisor.replace(candidate)

    assert started == [] and stopped == [], "CGI replace must not restart httpd"
    # The replace audit event must be JSON-serializable (no Path objects).
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    replace_events = [e for e in report["events"] if e["event"] == "replace"]
    assert replace_events and "fault_log" not in replace_events[0]["before_target"]
    assert supervisor.target["pid"] == before_pid
    assert supervisor.target["sha256"] == candidate_sha
    public = supervisor.public_target()
    assert public["pid"] == 0
    assert public["resident_pid"] == before_pid
    assert public["sha256"] == candidate_sha
    assert public["lifecycle"] == "per-request-cgi"
    from repair_tool.firmware.deployment import verify_replacement
    verified = verify_replacement(
        source=candidate, expected_sha256=candidate_sha,
        rpc_result={"target": public}, control=FakeControl(),
        target_rel=supervisor.target_rel, phase="unit")
    assert verified["status"] == "verified"
    assert verified["disk_target_sha256"] == candidate_sha
    assert supervisor.target_identity()["valid"] is True


def test_cgi_signal_collection_is_atomic_across_threads(tmp_path: Path) -> None:
    """Monitor thread + RPC thread may scan the same log concurrently."""
    supervisor = _cgi_supervisor(tmp_path)
    _daemon_log(supervisor).write_bytes(
        b"qemu: uncaught target signal 11 (Segmentation fault) - core dumped\n")
    barrier = threading.Barrier(4)

    def worker() -> None:
        barrier.wait()
        for _ in range(5):
            supervisor._collect_cgi_log_signals()
            supervisor._load_exits()

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    ledger = (tmp_path / "target-exits.jsonl").read_text(
        encoding="utf-8").splitlines()
    assert len(ledger) == 1


def test_cgi_restart_keeps_daemon_and_log_offsets(tmp_path: Path) -> None:
    supervisor = _cgi_supervisor(tmp_path)
    _daemon_log(supervisor).write_bytes(
        b"qemu: uncaught target signal 11 (Segmentation fault) - core dumped\n")
    supervisor._collect_cgi_log_signals()
    assert supervisor._cgi_log_signal_offset == 1
    before_pid = supervisor.target["pid"]

    supervisor.restart()

    assert supervisor.target["pid"] == before_pid
    assert supervisor.launch_sequence == 1
    assert supervisor._cgi_log_signal_offset == 1
    supervisor._collect_cgi_log_signals()
    assert len((tmp_path / "target-exits.jsonl").read_text(
        encoding="utf-8").splitlines()) == 1, "old crash must not be re-filed"
    assert any(event.get("event") == "restart"
               and event.get("lifecycle") == "per-request-cgi"
               for event in supervisor.report["events"])


def test_daemon_exit_does_not_inherit_cgi_signal(tmp_path: Path,
                                                 monkeypatch) -> None:
    supervisor = _cgi_supervisor(tmp_path)
    _daemon_log(supervisor).write_bytes(
        b"qemu: uncaught target signal 11 (Segmentation fault) - core dumped\n")
    supervisor.process = type("Process", (), {"pid": 123})()
    supervisor.process_rel = "web/httpd"
    monkeypatch.setattr(supervisor_module, "process_start_id",
                        lambda pid: "start-1")

    supervisor._record_exit(0)

    record = json.loads((tmp_path / "target-exits.jsonl").read_text(
        encoding="utf-8").splitlines()[-1])
    assert record["pid"] == 123
    assert record["program"] == "/web/httpd"
    assert record["signal"] is None
    assert record["exit_code"] == 0
    assert record["qemu_target_signal"] is None


def test_profile_rejects_target_argv_mismatch(tmp_path: Path) -> None:
    rootfs = lighttpd_rootfs(tmp_path)
    plan = infer_boot_plan(rootfs)
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="a" * 64,
        rehost_run_id="triage-test", brand="dlink")
    profile["supervisor_config"]["argv"][0] = "/bin/sh"
    with pytest.raises(RepairError, match="argv\\[0\\] must select"):
        save_auto_profile(profile, tmp_path / "bad.json")
