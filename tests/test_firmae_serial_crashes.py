"""Process attribution in live FirmAE serial evidence."""
from contextlib import closing, nullcontext
from dataclasses import replace
from unittest.mock import Mock

import pytest

from repair_tool.firmware.cli_patch_pipeline import _default_session_factory
from repair_tool.firmware.runtime_observations import parse_serial_crash_signals as parse
from repair_tool.firmware.runtimes import firmae_live as live
from test_pr4_endpoint_coverage import call_elf
from test_pr6_cli_pipeline import baseline_case


BACKGROUND = ("do_page_fault(): sending SIGSEGV to arpping for invalid read access "
              "from 77aea8c4")


def test_mips_crash_preserves_rows_and_offsets():
    prefix = "boot SIGILL\r\n"
    target = BACKGROUND.replace("arpping", "httpd")
    text = prefix + BACKGROUND + "\r\n" + target + "\n"
    rows = parse(text, start_offset=len(prefix))
    assert rows == parse(text, start_offset=len(prefix), target_comms=())
    assert rows == [{"line": line, "offset": offset, "source": "serial", "signal_name": name}
                    for line, offset in [(BACKGROUND, len(prefix)), (target, text.index(target))]
                    for name in ("SIGSEGV", "do_page_fault")]
    assert parse(text, start_offset=len(prefix), target_comms={"httpd"}) == rows[2:]


@pytest.mark.parametrize("signal", ["SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"])
def test_signal_delivery_matches_exact_or_truncated_basename(signal):
    name = "long-worker-process"
    targets = {"/usr/sbin/" + name, "httpd"}
    for comm in ("httpd", name, name[:15], "httpd2", name[:14], name[:15] + "x", "HTTPD"):
        line = f"<4>[  12.345] sending {signal} to {comm}"
        rows = parse(line, target_comms=targets)
        assert [r["signal_name"] for r in rows] == ([signal] if comm in ("httpd", name, name[:15]) else [])


@pytest.mark.parametrize("reason", [
    "segfault at 0 ip 001122", "general protection fault", "unhandled fault",
    "traps: invalid opcode", "unhandled SIGBUS",
])
def test_pid_fault(reason):
    line = f"[  1.01] worker-1.cgi[23]: {reason}"
    assert parse(line, target_comms={"worker-1.cgi"})[0]["line"] == line
    assert not parse(line, target_comms={"httpd"})


def test_unclear_pid_comm_and_legacy_pid_behavior():
    line = "two words[12]: segfault at 0"
    assert parse(line) == parse(line, target_comms=()) == []
    assert parse(line, target_comms={"httpd"})[0]["signal_name"] == "SIGSEGV"
    assert parse("httpd[12]: segfault at 0", start_offset=1, target_comms={"httpd"})


@pytest.mark.parametrize("line", [
    "Segmentation fault", "Bus error", "Illegal instruction", "do_page_fault",
    "do_page_fault(): sending SIGBUS", "sending SIGILL to", "sending SIGSEGV to two words",
    "sending SIGBUS to <unknown>", "sending SIGBUS to worker? for invalid read",
    "sending SIGSEGV to worker for invalid read Kernel panic",
    "worker[123]: Unhandled kernel fault", "Kernel panic: " + BACKGROUND,
    BACKGROUND + " Bus error", BACKGROUND + " sending SIGSEGV to httpd",
    "httpd[4]: segfault at 0 " + BACKGROUND,
])
def test_ambiguous_or_kernel_evidence_is_never_dropped(line):
    assert parse(line)
    assert parse(line, target_comms={"httpd"}) == parse(line)


@pytest.mark.parametrize("monitored", [None, (), ("worker",)])
def test_service_liveness_and_direct_serial_reads(tmp_path, baseline_case, monitored):
    with closing(live.FirmAELiveSession(baseline_case.firmae_config, tmp_path,
                                      monitored_comms=monitored)) as session:
        session.telemetry.check_process_alive = Mock(return_value=True)
        session._probe_http = Mock(return_value=(None, True))
        session.serial_log = tmp_path / "serial.log"
        session.serial_log.write_text("boot SIGILL\n")
        offset = session.serial_offset()
        for comm in ("arpping", "httpd", "worker"):
            session.serial_log.write_text("boot SIGILL\n" + BACKGROUND.replace("arpping", comm))
            assert bool(session.serial_crash_signals(offset)) == (not monitored or comm == "worker")
            evidence = session.check_service_alive(process_name="httpd", serial_offset=offset)
            assert evidence.service_alive_after == (bool(monitored) and comm == "arpping")
            assert evidence.serial_crash_signals == (() if evidence.service_alive_after
                                                     else ("SIGSEGV", "do_page_fault"))
        session.serial_log.write_text(BACKGROUND)
        session.telemetry.check_process_alive.return_value = False
        assert not session.check_service_alive(process_name="httpd").service_alive_after


@pytest.mark.parametrize("target,process,kind", [
    ("bin/httpd", None, "elf"), ("bin/httpd", "httpd", "shell"),
    ("htdocs/cgibin", "httpd", "elf"), ("www/prog.cgi", "httpd", "auto"),
    *[("bin/app" + ext, "app" + ext, "auto") for ext in
      (".so", ".SO.1.2", ".sh", ".php", ".lua", ".py", ".conf", ".ini", ".cfg", ".xml", ".json")],
])
def test_factory_keeps_all_signals_for_uncertain_targets(tmp_path, baseline_case, target, process, kind):
    case = replace(baseline_case, target_rel=target, process_name=process, artifact_kind=kind)
    with closing(_default_session_factory(case, tmp_path)) as session:
        assert not session.monitored_comms
        session._log_text = Mock(return_value=BACKGROUND.replace("arpping", "hedwig.cgi"))
        assert session.serial_crash_signals()


@pytest.mark.parametrize("name,kind,content,filtered", [
    ("httpd", "auto", call_elf(), True), ("prog.cgi", "elf", call_elf(), True),
    ("httpd", "auto", b"#!/bin/sh\n", False), ("prog.cgi", "auto", b"#!/bin/sh\n", False),
    ("httpd", "elf", b"\x7fELF", False),
    ("httpd", "elf", call_elf()[:16] + b"\x03\x00" + call_elf()[18:], False),
])
def test_factory_verifies_guest_executable(tmp_path, baseline_case, monkeypatch, name, kind, content, filtered):
    root = tmp_path / "root"
    (root / "firmadyne").mkdir(parents=True)
    target = root / name
    target.write_bytes(content)
    target.chmod(0o755)
    case = replace(baseline_case, target_rel=name, process_name=name, artifact_kind=kind,
                   mount_backend="libguestfs")

    def initialize(images):
        images.prepare_guest_image(root)
        images.base_sha256 = "a" * 64
        images.work.touch()

    monkeypatch.setattr(live._LiveImages, "initialize", initialize)
    with closing(_default_session_factory(case, tmp_path / "box")) as session:
        session._log_text = Mock(return_value=BACKGROUND)
        assert session.serial_crash_signals()
        session._images()
        assert bool(session.serial_crash_signals()) is not filtered
        session._log_text = Mock(return_value=BACKGROUND.replace("arpping", name))
        assert session.serial_crash_signals()
        if filtered:
            target.write_bytes(b"#!/bin/sh\n")
            session.images.mount_work_image = Mock(return_value=nullcontext(root))
            session.start = Mock(side_effect=TimeoutError)
            with pytest.raises(TimeoutError):
                session._reboot_verified(name, live.sha(target), "/", 80, 1)
            session._log_text = Mock(return_value=BACKGROUND)
            assert session.serial_crash_signals()


def test_executable_check_rejects_aliases_and_nonexecutables(tmp_path):
    target = tmp_path / "service"
    target.write_bytes(call_elf())
    target.chmod(0o644)
    assert not live._executable_elf(tmp_path, target.name)
    target.chmod(0o755)
    (tmp_path / "alias").symlink_to(target)
    assert not live._executable_elf(tmp_path, "alias")
    (tmp_path / "other").hardlink_to(target)
    assert not live._executable_elf(tmp_path, target.name)
