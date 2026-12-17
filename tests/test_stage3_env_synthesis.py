"""Stage 3 unit tests: slimmed boot_plan, RTSP/SNMP rules, and env_synthesis."""
from __future__ import annotations

import struct
from pathlib import Path

from repair_tool.firmware.profiles.auto_profile import _readiness_request_for_protocol
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan
from repair_tool.firmware.profiles.env_synthesis import (
    discover_elf_library_paths,
    synthesize_boot_failure_recovery,
    synthesize_preboot_profile_env,
)
from repair_tool.firmware.protocol import (
    RTSP_ASCII_PORT554,
    UDP_SNMP_V2C_GET_PORT161,
)


def _minimal_elf32_le(machine: int = 8, flags: int = 0x50001007) -> bytes:
    hdr = bytearray(52)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 1
    hdr[5] = 1
    hdr[6] = 1
    struct.pack_into("<HHIIIIIHHHHHH", hdr, 16, 2, machine, 1, 0x400000, 52, 0, flags, 52, 32, 0, 40, 0, 0)
    return bytes(hdr)


def test_boot_plan_line_count_under_1200_and_rtsp_snmp_rules(tmp_path: Path) -> None:
    """boot_plan.py stays <= 1,200 lines and supports RTSP/SNMP daemon rules."""
    bp_path = Path(__file__).resolve().parents[1] / "repair_tool" / "firmware" / "profiles" / "boot_plan.py"
    assert len(bp_path.read_text(encoding="utf-8").splitlines()) <= 1200

    rootfs_rtsp = tmp_path / "rtsp_root"
    (rootfs_rtsp / "sbin").mkdir(parents=True)
    (rootfs_rtsp / "etc").mkdir(parents=True)
    (rootfs_rtsp / "sbin" / "rtspd").write_bytes(_minimal_elf32_le())
    (rootfs_rtsp / "etc" / "rtspd.conf").write_text("port 554\n", encoding="ascii")
    plan_rtsp = infer_boot_plan(rootfs_rtsp)
    t_rtsp = plan_rtsp["targets"][0]
    assert t_rtsp["protocol"] == RTSP_ASCII_PORT554
    assert t_rtsp["launch"]["port"] == 554
    assert t_rtsp["launch"]["readiness_path"] == "*"
    assert _readiness_request_for_protocol({"protocol": RTSP_ASCII_PORT554}, "*", 554)["method"] == "OPTIONS"

    rootfs_snmp = tmp_path / "snmp_root"
    (rootfs_snmp / "usr" / "sbin").mkdir(parents=True)
    (rootfs_snmp / "etc" / "snmp").mkdir(parents=True)
    (rootfs_snmp / "usr" / "sbin" / "snmpd").write_bytes(_minimal_elf32_le())
    (rootfs_snmp / "etc" / "snmp" / "snmpd.conf").write_text("rocommunity public\n", encoding="ascii")
    plan_snmp = infer_boot_plan(rootfs_snmp)
    t_snmp = plan_snmp["targets"][0]
    assert t_snmp["protocol"] == UDP_SNMP_V2C_GET_PORT161
    assert t_snmp["launch"]["port"] == 161
    assert "-f" in t_snmp["launch"]["argv"]
    req_snmp = _readiness_request_for_protocol({"protocol": UDP_SNMP_V2C_GET_PORT161}, "/", 161)
    assert req_snmp["oids"] == ["1.3.6.1.2.1.1.1.0"]


def test_env_synthesis_dt_needed_and_failure_recovery(tmp_path: Path, monkeypatch) -> None:
    """env_synthesis discovers DT_NEEDED library dirs and recovers ENOENT without mutating rootfs."""
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "lib" / "custom_vendor").mkdir(parents=True)
    (rootfs / "etc_ro").mkdir(parents=True)
    (rootfs / "bin" / "alphapd").write_bytes(_minimal_elf32_le())
    (rootfs / "lib" / "custom_vendor" / "libfoo.so.1").write_bytes(b"\x7fELF")
    (rootfs / "etc_ro" / "daemon.cfg").write_text("port=80\n", encoding="ascii")

    monkeypatch.setattr(
        "repair_tool.firmware.profiles.env_synthesis._iter_dt_needed",
        lambda _p: ["libfoo.so.1"],
    )
    libs = discover_elf_library_paths(rootfs, ["bin/alphapd"])
    assert libs == ["/lib/custom_vendor"]

    profile = {
        "target": "bin/alphapd",
        "supervisor_config": {"argv": ["/bin/alphapd"], "port": 80},
    }
    preboot = synthesize_preboot_profile_env(rootfs, profile)
    assert "/lib/custom_vendor" in preboot["supervisor_config"]["library_path"]

    recovered, actions = synthesize_boot_failure_recovery(
        rootfs,
        preboot,
        "can't open /etc/daemon.cfg: No such file or directory\n"
        "No such file or directory /var/run/app.pid\n",
    )
    assert actions
    assert not (rootfs / "etc" / "daemon.cfg").exists()
    assert not (rootfs / "var" / "run").exists()
    state_paths = {item["path"]: item["content"] for item in recovered["supervisor_config"]["runtime_state"]}
    assert state_paths["etc/daemon.cfg"] == "port=80\n"
    assert "/var/run" in recovered["supervisor_config"]["runtime_dirs"]
