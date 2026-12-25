"""Unit tests for DHCP/L2TPv2/NetBIOS protocol drivers, daemon boot plans, and triage cascade."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware import triage
from repair_tool.firmware.http_multi_step import validate_steps
from repair_tool.firmware.profiles.auto_profile import _readiness_request_for_protocol
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan
from repair_tool.firmware.protocol import (
    HTTP_ASCII_SOAP_MULTI_PORT,
    UDP_DHCP_PORT67,
    UDP_L2TP_PORT1701,
    UDP_NETBIOS_PORT137,
    protocol_driver,
)
from repair_tool.firmware.runtime import capability_report as runtime_capability_report


def _minimal_elf32_be(extra: bytes = b"") -> bytes:
    header = bytearray(52)
    header[0:4] = b"\x7fELF"
    header[4] = 1  # ELF32
    header[5] = 2  # big-endian
    header[6] = 1
    struct.pack_into(">HH", header, 16, 2, 8)  # ET_EXEC, EM_MIPS
    struct.pack_into(">I", header, 36, 0x70001007)  # o32
    return bytes(header) + extra


def test_dhcp_driver_validation_encoding_and_decoding() -> None:
    drv = protocol_driver(UDP_DHCP_PORT67)
    caps = drv.capability_report()
    assert caps["transport"] == "udp"
    assert caps["default_port"] == 67

    pkt = drv.encode_request({
        "method": "REQUEST",
        "client_mac": "aa:bb:cc:dd:ee:ff",
        "xid": 0x11223344,
        "hostname": "hostA",
        "requested_ip": "192.168.0.120",
        "server_id": "192.168.0.1",
    })
    assert pkt[0] == 1
    assert pkt[4:8] == b"\x11\x22\x33\x44"
    assert pkt[28:34] == bytes.fromhex("aabbccddeeff")
    assert pkt[236:240] == b"\x63\x82\x53\x63"
    assert b"\x35\x01\x03" in pkt
    assert b"\x0c\x05hostA" in pkt

    reply = bytearray(244)
    reply[0] = 2
    reply[4:8] = b"\x11\x22\x33\x44"
    reply[16:20] = bytes((192, 168, 0, 120))
    reply[236:240] = b"\x63\x82\x53\x63"
    parsed = drv.parse_response(bytes(reply), "REQUEST")
    assert parsed is not None
    assert b"yiaddr=192.168.0.120" in parsed.body

    with pytest.raises(RepairError):
        drv.validate_request({"method": "BOGUS"})
    with pytest.raises(RepairError):
        drv.validate_request({"method": "DISCOVER", "client_mac": "invalid"})


def test_l2tp_driver_validation_encoding_and_decoding() -> None:
    drv = protocol_driver(UDP_L2TP_PORT1701)
    caps = drv.capability_report()
    assert caps["transport"] == "udp"
    assert caps["default_port"] == 1701

    pkt = drv.encode_request({
        "method": "SCCRQ",
        "tunnel_id": 0,
        "session_id": 0,
        "host_name": "peer1",
        "assigned_tunnel_id": 42,
    })
    flags_ver, total_len, tid, sid = struct.unpack_from(">HHHH", pkt, 0)
    assert flags_ver == 0xC802
    assert total_len == len(pkt)
    assert tid == 0 and sid == 0
    assert b"peer1" in pkt

    reply = struct.pack(">HHHHHH", 0xC802, 12, 42, 0, 0, 1)
    parsed = drv.parse_response(reply, "SCCRQ")
    assert parsed is not None
    assert b"tid=42" in parsed.body

    with pytest.raises(RepairError):
        drv.validate_request({"method": "SCCRQ", "tunnel_id": 70000})


def test_netbios_driver_validation_encoding_and_decoding() -> None:
    drv = protocol_driver(UDP_NETBIOS_PORT137)
    caps = drv.capability_report()
    assert caps["transport"] == "udp"
    assert caps["default_port"] == 137

    pkt = drv.encode_request({"method": "QUERY", "name": "ROUTER", "transaction_id": 0x1234})
    txid, flags, qd = struct.unpack_from(">HHH", pkt, 0)
    assert txid == 0x1234 and flags == 0x0110 and qd == 1
    assert pkt[12] == 0x20
    assert len(pkt) == 50

    reply = struct.pack(">HHHHHH", 0x1234, 0x8580, 0, 1, 0, 0)
    parsed = drv.parse_response(reply, "QUERY")
    assert parsed is not None
    assert b"answers=1" in parsed.body

    with pytest.raises(RepairError):
        drv.validate_request({"method": "QUERY", "name": "THISNAMEISTOOLONG16"})


def test_new_protocols_registered_in_runtimes_multistep_and_readiness() -> None:
    for rt in (
        "native-proot-mips32be",
        "native-proot-mips32le",
        "native-proot-mips64n32be",
        "native-proot-arm32le",
        "native-proot-aarch64le",
    ):
        supported = runtime_capability_report(rt)["supported_protocols"]
        assert UDP_DHCP_PORT67 in supported
        assert UDP_L2TP_PORT1701 in supported
        assert UDP_NETBIOS_PORT137 in supported

    assert validate_steps([{"id": "d1", "method": "DISCOVER", "hostname": "ok"}], protocol=UDP_DHCP_PORT67)
    assert validate_steps([{"id": "l1", "method": "SCCRQ", "host_name": "p1"}], protocol=UDP_L2TP_PORT1701)
    assert validate_steps([{"id": "n1", "method": "QUERY", "name": "ROUTER"}], protocol=UDP_NETBIOS_PORT137)

    assert _readiness_request_for_protocol({"protocol": UDP_DHCP_PORT67}, "/", 67)["method"] == "INFORM"
    assert _readiness_request_for_protocol({"protocol": UDP_L2TP_PORT1701}, "/", 1701)["method"] == "HELLO"
    assert _readiness_request_for_protocol({"protocol": UDP_NETBIOS_PORT137}, "/", 137)["name"] == "ROUTER"


def test_boot_plan_infers_miniupnpd_nmbd_udhcpd_and_l2tpd(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "usr/sbin").mkdir(parents=True)
    (rootfs / "sbin/miniupnpd").write_bytes(_minimal_elf32_be(b"nvram_get"))
    (rootfs / "sbin/nmbd").write_bytes(_minimal_elf32_be())
    (rootfs / "usr/sbin/udhcpd").write_bytes(_minimal_elf32_be())
    (rootfs / "usr/sbin/openl2tpd").write_bytes(_minimal_elf32_be())

    bp = infer_boot_plan(rootfs)
    by_path = {item["path"]: item for item in bp["targets"]}

    assert by_path["sbin/miniupnpd"]["protocol"] == HTTP_ASCII_SOAP_MULTI_PORT
    assert by_path["sbin/miniupnpd"]["protocol_registered"] is True
    assert by_path["sbin/miniupnpd"]["launch"]["port"] == 5000
    assert by_path["sbin/miniupnpd"]["launch"]["nvram_shim"] is True

    assert by_path["sbin/nmbd"]["protocol"] == UDP_NETBIOS_PORT137
    assert by_path["sbin/nmbd"]["launch"]["transport"] == "udp"
    assert by_path["sbin/nmbd"]["launch"]["port"] == 137

    assert by_path["usr/sbin/udhcpd"]["protocol"] == UDP_DHCP_PORT67
    assert by_path["usr/sbin/udhcpd"]["launch"]["transport"] == "udp"
    assert by_path["usr/sbin/udhcpd"]["launch"]["port"] == 67

    assert by_path["usr/sbin/openl2tpd"]["protocol"] == UDP_L2TP_PORT1701
    assert by_path["usr/sbin/openl2tpd"]["launch"]["argv"] == ["/usr/sbin/openl2tpd", "-f"]


def test_rehost_cascade_continues_past_shrs_format_error(tmp_path: Path, monkeypatch) -> None:
    cfg = {
        "config_path": str(tmp_path / "case.yaml"),
        "triage": {"output_root": str(tmp_path / "results")},
    }
    calls: list[str] = []

    def fail_shrs(*args, **kwargs):
        calls.append("shrs")
        raise RepairError("unsupported_firmware_format", "Image is not an SHRS container")

    def ok_squashfs(*args, **kwargs):
        calls.append("squashfs")
        return {
            "backend": "squashfs",
            "status": "diagnostics_generated",
            "run_id": "sq-1",
            "output": str(tmp_path / "sq-1"),
        }

    monkeypatch.setattr(triage, "run_shrs_triage", fail_shrs)
    monkeypatch.setattr(triage, "run_squashfs_triage", ok_squashfs)

    report = triage.run_rehost_cascade(cfg, tmp_path / "fw.bin", brand="dlink", service="sbin/httpd")
    assert calls == ["shrs", "squashfs"]
    assert report["status"] == "rehost_selected"
    assert report["selected_backend"] == "squashfs"
    assert report["failures"][0]["backend"] == "shrs"
    assert report["failures"][0]["status"] == "unsupported_firmware_format"


def test_execute_steps_forwards_udp_protocol_fields(tmp_path: Path, monkeypatch) -> None:
    from repair_tool.firmware import http_multi_step
    from repair_tool.firmware import rehost

    class StubControl:
        def __init__(self, root: Path) -> None:
            self.session = root

        def current_target(self) -> dict:
            return {"pid": 42, "sha256": "deadbeef", "lifecycle": "resident-daemon"}

        def target_exits(self) -> list[dict]:
            return []

    (tmp_path / "rootfs").mkdir()
    sent_requests: list[tuple[str, dict]] = []

    nbns_reply = bytearray(62)
    struct.pack_into(">HHHHHH", nbns_reply, 0, 0x2222, 0x8500, 0, 1, 0, 0)
    nbns_reply[12] = 0
    dhcp_reply = bytearray(244)
    dhcp_reply[0] = 2
    dhcp_reply[4:8] = b"\x12\x34\x56\x78"
    dhcp_reply[236:240] = b"\x63\x82\x53\x63"
    l2tp_reply = struct.pack(">HHHHHH", 0xC802, 12, 1, 0, 0, 1)

    replies = {
        UDP_NETBIOS_PORT137: nbns_reply.hex(),
        UDP_DHCP_PORT67: dhcp_reply.hex(),
        UDP_L2TP_PORT1701: l2tp_reply.hex(),
    }

    def fake_deliver(control, request, *, protocol=None, timeout=None):
        sent_requests.append((protocol, dict(request)))
        return {"bytes": 100, "sha256": "abc", "receive": "eof",
                "protocol": protocol, "response_hex": replies[protocol]}

    monkeypatch.setattr(http_multi_step, "deliver_request", fake_deliver)
    monkeypatch.setattr(rehost, "observe_exits", lambda *a, **kw: [])

    ctrl = StubControl(tmp_path)
    http_multi_step.execute_steps(
        ctrl,
        [{
            "id": "nb1",
            "method": "QUERY",
            "name": "ROUTER",
            "transaction_id": 0x2222,
            "flags": 0x0111,
            "extra_payload_hex": "42" * 90,
        }],
        protocol=UDP_NETBIOS_PORT137,
    )
    http_multi_step.execute_steps(
        ctrl,
        [{
            "id": "dh1",
            "method": "REQUEST",
            "client_mac": "00:11:22:33:44:56",
            "xid": 0x12345678,
            "hostname": "clientA",
            "requested_ip": "192.168.0.123",
            "vendor_specific_hex": "aabb",
        }],
        protocol=UDP_DHCP_PORT67,
    )
    http_multi_step.execute_steps(
        ctrl,
        [{
            "id": "l21",
            "method": "SCCRQ",
            "tunnel_id": 1,
            "host_name": "lac",
            "assigned_tunnel_id": 2,
        }],
        protocol=UDP_L2TP_PORT1701,
    )

    assert len(sent_requests) == 3
    assert sent_requests[0][1]["extra_payload_hex"] == "42" * 90
    assert sent_requests[0][1]["flags"] == 0x0111
    assert sent_requests[0][1]["name"] == "ROUTER"
    assert sent_requests[1][1]["hostname"] == "clientA"
    assert sent_requests[1][1]["vendor_specific_hex"] == "aabb"
    assert sent_requests[1][1]["requested_ip"] == "192.168.0.123"
    assert sent_requests[2][1]["host_name"] == "lac"
    assert sent_requests[2][1]["assigned_tunnel_id"] == 2


def test_marker_request_view_and_step_identity_preserve_udp_fields() -> None:
    from repair_tool.firmware.reproduce import _marker_request_view
    from repair_tool.firmware.tests import _step_identity

    view = _marker_request_view({
        "request": {
            "method": "QUERY",
            "name": "ROUTER",
            "extra_payload_hex": "42" * 10,
            "hostname": "x;>/tmp/m;#",
            "vendor_specific_hex": "dead",
            "host_name": "lac",
            "cookies": {"sid": "secret"},
            "basic_auth": {"username": "admin", "password": "pw"},
        },
    })
    assert view["extra_payload_hex"] == "42" * 10
    assert view["hostname"] == "x;>/tmp/m;#"
    assert view["vendor_specific_hex"] == "dead"
    assert view["host_name"] == "lac"
    assert "cookies" not in view
    assert "basic_auth" not in view

    nb_a = _step_identity({"id": "s1", "method": "QUERY", "name": "ROUTER", "extra_payload_hex": "41"})
    nb_b = _step_identity({"id": "s1", "method": "QUERY", "name": "ROUTER", "extra_payload_hex": "42" * 90})
    assert nb_a != nb_b

    dh_a = _step_identity({"id": "s1", "method": "REQUEST", "hostname": "client"})
    dh_b = _step_identity({"id": "s1", "method": "REQUEST", "hostname": "x;>/tmp/m;#"})
    assert dh_a != dh_b


def test_process_helpers_descendants_and_udp_listeners(tmp_path: Path, monkeypatch) -> None:
    from repair_tool.firmware.session import processes

    assert processes.descendant_pids(0) == set()

    fake_proc = tmp_path / "proc"
    (fake_proc / "10").mkdir(parents=True)
    (fake_proc / "10" / "stat").write_text("10 (proot) S 1 10 10 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 100")
    (fake_proc / "20").mkdir()
    (fake_proc / "20" / "stat").write_text("20 (qemu-mips) S 10 10 10 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 101")
    (fake_proc / "30").mkdir()
    (fake_proc / "30" / "stat").write_text("30 (nmbd) S 20 30 30 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 102")
    (fake_proc / "40").mkdir()
    (fake_proc / "40" / "stat").write_text("40 (other) S 1 40 40 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 103")
    (fake_proc / "net").mkdir()
    (fake_proc / "net" / "udp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0089 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 99999 2 0\n"
    )
    (fake_proc / "net" / "udp6").write_text("sl\n")
    (fake_proc / "30" / "fd").mkdir()

    orig_path = processes.Path

    def patched_path(arg: str) -> Path:
        if isinstance(arg, str) and arg.startswith("/proc"):
            rel = arg[len("/proc"):].lstrip("/")
            return fake_proc / rel if rel else fake_proc
        return orig_path(arg)

    monkeypatch.setattr(processes, "Path", patched_path)
    monkeypatch.setattr(processes.os, "readlink", lambda p: "socket:[99999]" if "30" in str(p) else "")
    (fake_proc / "30" / "fd" / "3").write_text("")

    assert processes.descendant_pids(10) == {20, 30}
    assert processes.listener_pids(137, transport="udp") == {30}


def test_dhcp_and_l2tp_accept_empty_tunnel_delivery_and_reject_malformed() -> None:
    empty_http = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    dhcp_drv = protocol_driver(UDP_DHCP_PORT67)
    l2tp_drv = protocol_driver(UDP_L2TP_PORT1701)

    dhcp_ok = dhcp_drv.parse_response(empty_http, "DISCOVER")
    l2tp_ok = l2tp_drv.parse_response(empty_http, "SCCRQ")
    assert dhcp_ok is not None and dhcp_ok.status == 200
    assert b"DHCP_DATAGRAM_DELIVERED" in dhcp_ok.body
    assert l2tp_ok is not None and l2tp_ok.status == 200
    assert b"L2TP_DATAGRAM_DELIVERED" in l2tp_ok.body

    bad_http = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbad!"
    assert dhcp_drv.parse_response(bad_http, "DISCOVER") is None
    assert l2tp_drv.parse_response(bad_http, "SCCRQ") is None
    assert dhcp_drv.parse_response(b"", "DISCOVER") is None
    assert l2tp_drv.parse_response(b"", "SCCRQ") is None


def test_patch_l2tp_peer_reply_and_await_peer_sccrq_forwarding(tmp_path: Path, monkeypatch) -> None:
    from repair_tool.firmware import http_multi_step, rehost
    from repair_tool.firmware.session.http_tunnel import patch_l2tp_peer_reply

    l2tp_drv = protocol_driver(UDP_L2TP_PORT1701)
    sccrq = l2tp_drv.encode_request({
        "method": "SCCRQ",
        "tunnel_id": 0,
        "session_id": 0,
        "ns": 5,
        "nr": 0,
        "assigned_tunnel_id": 0x4321,
        "host_name": "router",
    })
    template_sccrp = l2tp_drv.encode_request({
        "method": "SCCRP",
        "tunnel_id": 1,
        "session_id": 0,
        "ns": 0,
        "nr": 1,
        "assigned_tunnel_id": 2,
        "host_name": "lac",
    })
    patched = patch_l2tp_peer_reply(sccrq, template_sccrp)
    tid, sid, ns, nr = struct.unpack_from(">HHHH", patched, 4)
    assert tid == 0x4321
    assert sid == 0
    assert ns == 0
    assert nr == 6

    steps = validate_steps(
        [{
            "id": "reply_sccrp",
            "method": "SCCRP",
            "host_name": "lac",
            "assigned_tunnel_id": 2,
            "await_peer_sccrq": True,
        }],
        protocol=UDP_L2TP_PORT1701,
    )
    assert steps[0]["await_peer_sccrq"] is True

    class StubControl:
        def __init__(self, root: Path) -> None:
            self.session = root

        def current_target(self) -> dict:
            return {"pid": 42, "sha256": "deadbeef", "lifecycle": "resident-daemon"}

        def target_exits(self) -> list[dict]:
            return []

    (tmp_path / "rootfs").mkdir()
    captured: list[dict] = []

    def fake_deliver(control, request, *, protocol=None, timeout=None):
        captured.append(dict(request))
        return {
            "bytes": len(sccrq),
            "sha256": "abc",
            "receive": "eof",
            "protocol": protocol,
            "response_hex": (
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(sccrq)}\r\n\r\n".encode("ascii") + sccrq
            ).hex(),
        }

    monkeypatch.setattr(http_multi_step, "deliver_request", fake_deliver)
    monkeypatch.setattr(rehost, "observe_exits", lambda *a, **kw: [])
    res = http_multi_step.execute_steps(StubControl(tmp_path), steps, protocol=UDP_L2TP_PORT1701)
    assert res["passed"] is True
    assert captured[0]["await_peer_sccrq"] is True


def test_miniupnpd_launch_evidence_uses_explicit_cli_flags(tmp_path: Path) -> None:
    from repair_tool.firmware.profiles.boot_plan_rules import miniupnpd_launch_evidence

    bin_path = tmp_path / "sbin" / "miniupnpd"
    bin_path.parent.mkdir(parents=True)
    bin_path.write_bytes(_minimal_elf32_be(b"nvram_get"))
    evidence = miniupnpd_launch_evidence(tmp_path, Path("sbin/miniupnpd"))
    launch = evidence["launch"]
    assert launch["mode"] == "direct-daemon"
    assert launch["argv"] == [
        "/sbin/miniupnpd",
        "-i", "lo",
        "-o", "127.0.0.1",
        "-a", "127.0.0.1",
        "-p", "5000",
        "-u", "11111111-2222-3333-4444-555555555555",
        "-P", "/tmp/miniupnpd.pid",
        "-d",
    ]
    assert launch["nvram_shim"] is True
    assert launch["ipv6_disable_shim"] is True

    mini_bin = tmp_path / "sbin" / "miniupnpd"
    mini_bin.write_bytes(_minimal_elf32_be(b"nvram_get int_ifname"))
    ip6_launch = miniupnpd_launch_evidence(tmp_path, Path("sbin/miniupnpd"))["launch"]
    assert ip6_launch["argv"][:5] == ["/sbin/miniupnpd", "-f", "/etc/miniupnpd.conf", "-i", "dummy0"]
    assert "int_ifname=dummy0" in ip6_launch["runtime_state"][0]["content"]


def test_pppd_l2tp_rule_requires_l2tp_marker_and_sets_client_shims(tmp_path: Path) -> None:
    plain_pppd = tmp_path / "usr" / "sbin" / "pppd"
    plain_pppd.parent.mkdir(parents=True)
    plain_pppd.write_bytes(_minimal_elf32_be(b"plain ppp daemon"))
    bp_plain = infer_boot_plan(tmp_path)
    assert all(item["path"] != "usr/sbin/pppd" for item in bp_plain["targets"])

    plain_pppd.write_bytes(_minimal_elf32_be(b"pty_l2tp l2tp_peer"))
    bp_l2tp = infer_boot_plan(tmp_path)
    matches = [item for item in bp_l2tp["targets"] if item["path"] == "usr/sbin/pppd"]
    assert len(matches) == 1
    assert matches[0]["protocol"] == UDP_L2TP_PORT1701
    assert matches[0]["launch"]["ppp_shim"] is True
    assert matches[0]["launch"]["client_mode"] is True
    assert "192.0.2.1" in matches[0]["launch"]["argv"]
    assert "127.0.0.1" not in matches[0]["launch"]["argv"]


def test_compile_ppp_shim_emits_both_hash_styles(monkeypatch, tmp_path: Path) -> None:
    import shutil
    import subprocess
    from types import SimpleNamespace
    from repair_tool.firmware.profiles.daemon_toolchain import compile_ppp_shim

    captured_cmds: list[list[str]] = []

    def _fake_run(cmd, **kwargs):
        del kwargs
        captured_cmds.append(list(cmd))
        out_path = Path(cmd[cmd.index("-o") + 1])
        out_path.write_bytes(b"shim")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/clang" if name == "clang" else None)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    arm_out = tmp_path / "arm_ppp.so"
    assert compile_ppp_shim("arm32le", arm_out) is True
    assert len(captured_cmds) == 1
    assert "-Wl,--hash-style=both" in captured_cmds[0]


def test_compile_ipv6_disable_shim_uses_arch_sock_dgram(monkeypatch, tmp_path: Path) -> None:
    import shutil
    import subprocess
    from types import SimpleNamespace
    from repair_tool.firmware.profiles.daemon_toolchain import compile_ipv6_disable_shim

    captured: dict[str, str] = {}

    def _fake_run(cmd, **kwargs):
        del kwargs
        out_path = Path(cmd[cmd.index("-o") + 1])
        src_path = Path(cmd[-1])
        captured[out_path.name] = src_path.read_text(encoding="utf-8")
        out_path.write_bytes(b"shim")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/clang" if name == "clang" else None)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    mips_out = tmp_path / "mips_ipv6.so"
    arm_out = tmp_path / "arm_ipv6.so"
    assert compile_ipv6_disable_shim("mips32be", mips_out) is True
    assert compile_ipv6_disable_shim("arm32le", arm_out) is True

    assert "#define REPAIR_SYS_SETSOCKOPT 4181" in captured["mips_ipv6.so"]
    assert "level == 0 && (optname == 32" in captured["mips_ipv6.so"]
    assert "level == 41 && (optname == 17" in captured["mips_ipv6.so"]
    assert "int socket(" not in captured["mips_ipv6.so"]
    assert "#define REPAIR_SYS_SETSOCKOPT 294" in captured["arm_ipv6.so"]
    assert "int socket(" not in captured["arm_ipv6.so"]


def test_generic_daemon_minissdpd_stub_lifecycle(tmp_path: Path) -> None:
    import socket
    from repair_tool.firmware.profiles.generic_daemon import GenericDaemonSupervisor

    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("AF_UNIX not available on this platform")

    sup = object.__new__(GenericDaemonSupervisor)
    sup.prefix = ["proot", "-r", str(tmp_path), "-w", "/"]
    sup.out = tmp_path
    sup.tunnel = None
    sup._minissdpd_sock = None
    sup._minissdpd_sock_path = None
    sup.stop_target = lambda: None
    sup.original_sha = {}
    sup.root = tmp_path
    sup.report = {}
    sup._closed = False

    sup._start_minissdpd_stub()
    sock_path = sup._minissdpd_sock_path
    assert sock_path is not None and sock_path.exists()
    idx = sup.prefix.index("-w")
    assert sup.prefix[idx - 2:idx] == ["-b", f"{sock_path}:/var/run/minissdpd.sock"]

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2.0)
        client.connect(str(sock_path))
        client.sendall(b"\x04test-service")

    sup.close()
    assert not sock_path.exists()
