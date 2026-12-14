"""Unit tests for Batch 2 SquashFS extractor, csman shim, and boot-plan helpers."""
from __future__ import annotations

import json
import os
import struct
import zlib
from pathlib import Path

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware.diagnostics_intake import (
    SQUASHFS_REPORT_SCHEMA,
    normalize_report,
)
from repair_tool.firmware.profiles.auto_profile_schema import (
    BOOT_PLAN_SCHEMA,
    build_auto_profile,
    validate_auto_profile,
)
from repair_tool.firmware.profiles.boot_plan import _lighttpd_vendor_config_launch, infer_boot_plan
from repair_tool.firmware.profiles.boot_plan_extensions import (
    csman_httpd_launch_evidence,
    expand_lighttpd_config_text,
    find_lighttpd_module_dir,
    mini_httpd_cgi_map,
    mini_httpd_launch_evidence,
    missing_lighttpd_cgi_symlinks,
    resolve_lighttpd_cgi_paths,
    rgdb_mathopd_cgi_map,
    rgdb_mathopd_launch_evidence,
)
from repair_tool.firmware.profiles.csman_shim import (
    detect_csman_daemon,
    parse_csman_defaults,
    uses_legacy_linuxthreads,
)
from repair_tool.firmware.triage_adapters import squashfs as squashfs_mod
from repair_tool.firmware.triage_adapters.squashfs import (
    SquashfsAdapter,
    find_squashfs_offsets,
)


def _fake_sqsh(block_size: int = 65536, inodes: int = 128) -> bytes:
    header = bytearray(64)
    header[0:4] = b"hsqs"
    struct.pack_into("<III", header, 4, inodes, 1700000000, block_size)
    struct.pack_into("<HH", header, 28, 4, 0)
    return bytes(header) + b"\x00" * 64


def _fake_sqsh3(block_log: int = 16, inodes: int = 128) -> bytes:
    header = bytearray(64)
    header[0:4] = b"shsq"
    struct.pack_into("<III", header, 4, inodes, 1700000000, 0xBC000000)
    struct.pack_into("<HHH", header, 28, 3, 0, 0x8C06)
    struct.pack_into("<H", header, 34, block_log)
    return bytes(header) + b"\x00" * 64


def test_squashfs_adapter_rejects_shrs_and_extracts_dual_partition_with_mv2ram(
    tmp_path, monkeypatch
):
    shrs_fw = tmp_path / "shrs.bin"
    shrs_fw.write_bytes(b"SHRS" + b"\x00" * 128)
    monkeypatch.setattr(squashfs_mod.shutil, "which", lambda name: "/usr/bin/sasquatch")
    adapter = SquashfsAdapter(tmp_path / "work")
    with pytest.raises(RepairError, match="SHRS"):
        adapter.validate_execution(shrs_fw, brand="dlink")

    dual_fw = tmp_path / "dwr512.bin"
    sq0 = _fake_sqsh3(16, 400)
    sq1 = _fake_sqsh3(16, 150)
    dual_fw.write_bytes(b"DLK6E2412" + b"\x00" * 20 + sq0 + sq1)
    assert len(find_squashfs_offsets(dual_fw.read_bytes())) == 2

    part_index = 0

    def fake_extract(blob_path: Path, destination: Path) -> str:
        nonlocal part_index
        destination.mkdir(parents=True, exist_ok=True)
        if part_index == 0:
            (destination / "bin").mkdir()
            (destination / "lib").mkdir()
            (destination / "usr" / "etc").mkdir(parents=True)
            (destination / "usr" / "sbin").mkdir(parents=True)
            (destination / "usr" / "www").mkdir(parents=True)
            (destination / "usr" / "mv2ram" / "etc").mkdir(parents=True)
            (destination / "usr" / "mv2ram" / "etc" / "httpd.conf").write_text("port=80\n")
            (destination / "usr" / "etc" / "rcS").write_text(
                "mount -t squashfs /dev/mtdblock4 /usr/www\ncp -a /usr/mv2ram/* /ram\n"
            )
            os.symlink("ram/etc", destination / "etc")
        else:
            (destination / "index.htm").write_text("<html>ok</html>")
        part_index += 1
        return "sasquatch"

    monkeypatch.setattr(squashfs_mod, "_extract_squashfs_slice", fake_extract)
    out = tmp_path / "out"
    out.mkdir()
    report = adapter.execute(dual_fw, output=out, run_id="triage-test-sqfs", brand="dlink")
    assert report["status"] == "diagnostics_generated"
    exported = Path(report["squashfs"]["rootfs"])
    assert (exported / "usr" / "www" / "index.htm").is_file()
    assert (exported / "etc" / "httpd.conf").is_file()
    assert not (exported / "etc").is_symlink()

    raw = json.loads((out / "raw" / f"{SQUASHFS_REPORT_SCHEMA}.json").read_text())
    records = normalize_report(raw, out / "raw" / f"{SQUASHFS_REPORT_SCHEMA}.json")
    assert records and all(item["backend"] == "squashfs" for item in records)


def test_csman_shim_parses_zlib_defaults_and_detects_linuxthreads(tmp_path):
    rootfs = tmp_path / "rootfs"
    (rootfs / "lib").mkdir(parents=True)
    (rootfs / "usr" / "sbin").mkdir(parents=True)
    (rootfs / "usr" / "www").mkdir(parents=True)
    (rootfs / "lib" / "libcsman.so").write_bytes(b"\x7fELF")
    (rootfs / "lib" / "libpthread.so.0").write_bytes(b"__pthread_manager\x00")
    (rootfs / "usr" / "sbin" / "httpd").write_bytes(b"\x7fELF...libcsman.so...open_csman")
    (rootfs / "usr" / "www" / "index.htm").write_text("hi")

    records = struct.pack("<IH", 0x0001000B, 6) + b"admin\x00" + struct.pack("<IH", 0, 0)
    (rootfs / "usr" / "www" / "reset.dat").write_bytes(
        b"CS" + b"\x00" * 14 + zlib.compress(records)
    )
    assert detect_csman_daemon(rootfs, "usr/sbin/httpd") is True
    assert uses_legacy_linuxthreads(rootfs) is True
    defaults = parse_csman_defaults(rootfs)
    assert defaults[0x0001000B] == b"admin\x00"
    assert defaults[0x80020110] == struct.pack("<I", 1)

    launch = csman_httpd_launch_evidence(rootfs, Path("usr/sbin/httpd"))
    assert launch is not None
    assert launch["launch"]["csman_shim"] is True
    assert launch["launch"]["readiness_path"] == "/index.htm"

    elf32le_bin = bytearray(64)
    elf32le_bin[0:4] = b"\x7fELF"
    (rootfs / "usr" / "sbin" / "httpd").write_bytes(bytes(elf32le_bin))
    boot_plan = {
        "schema": BOOT_PLAN_SCHEMA,
        "targets": [{
            "path": "usr/sbin/httpd",
            "protocol": "http-ascii-get-head-port80",
            "protocol_registered": True,
            "architecture": {"candidate": "mips32le", "registered": True},
            "confidence": 0.8,
            "launch": launch["launch"],
        }],
    }
    profile = build_auto_profile(
        rootfs, boot_plan, firmware_sha256="a" * 64, rehost_run_id="triage-1", brand="dlink"
    )
    assert profile["supervisor_config"]["csman_shim"] is True
    validate_auto_profile(profile, require_boot_trial=False)


def test_boot_plan_extensions_expand_lighttpd_includes_and_mini_httpd(tmp_path):
    rootfs = tmp_path / "rootfs"
    (rootfs / "mnt" / "lighttpd" / "conf.d").mkdir(parents=True)
    (rootfs / "usr" / "local" / "lib").mkdir(parents=True)
    (rootfs / "usr" / "bin").mkdir(parents=True)
    (rootfs / "usr" / "local" / "lib" / "mod_cgi.so").write_bytes(b"\x7fELF")
    (rootfs / "usr" / "bin" / "my_cgi.cgi").write_bytes(b"\x7fELF")
    conf = (
        'var.conf_dir = "/etc/lighttpd"\n'
        'var.server_root = "/www/"\n'
        'include "conf.d/cgi.conf"\n'
    )
    (rootfs / "mnt" / "lighttpd" / "lighttpd.conf").write_text(conf)
    (rootfs / "mnt" / "lighttpd" / "conf.d" / "cgi.conf").write_text(
        'server.modules += ("mod_cgi")\n'
        'cgi.assign = ("my_cgi.cgi" => server_root + "my_cgi.cgi")\n'
    )

    expanded = expand_lighttpd_config_text(rootfs, "mnt/lighttpd/lighttpd.conf", conf)
    assert '"mod_cgi"' in expanded
    assert find_lighttpd_module_dir(rootfs) == "/usr/local/lib/"
    assert resolve_lighttpd_cgi_paths(rootfs, expanded) == ["/usr/bin/my_cgi.cgi"]
    assert missing_lighttpd_cgi_symlinks(rootfs, expanded) == [
        {"link": "/www/my_cgi.cgi", "target": "/usr/bin/my_cgi.cgi"}
    ]

    (rootfs / "usr" / "sbin").mkdir(parents=True)
    (rootfs / "usr" / "www" / "cgi-bin").mkdir(parents=True)
    (rootfs / "usr" / "sbin" / "mini_httpd").write_bytes(b"\x7fELF -u user")
    (rootfs / "usr" / "www" / "index.html").write_text("ok")
    (rootfs / "usr" / "www" / "cgi-bin" / "webproc").write_bytes(b"\x7fELF")
    assert mini_httpd_cgi_map(rootfs) == {"usr/www/cgi-bin/webproc": "usr/sbin/mini_httpd"}
    mini_launch = mini_httpd_launch_evidence(rootfs, Path("usr/sbin/mini_httpd"))
    assert mini_launch["launch"]["argv"] == [
        "/usr/sbin/mini_httpd", "-D", "-d", "/usr/www", "-c", "cgi-bin/*", "-u", "root"
    ]


def test_squashfs_secondary_mount_replaces_broken_symlink_and_rgdb_boot_plan(
    tmp_path, monkeypatch
):
    fw = tmp_path / "dwr921.bin"
    fw.write_bytes(b"DLK" + _fake_sqsh3(16, 400) + _fake_sqsh3(16, 150))
    monkeypatch.setattr(squashfs_mod.shutil, "which", lambda name: "/usr/bin/sasquatch")
    part_idx = 0

    def fake_extract(blob_path: Path, destination: Path) -> str:
        nonlocal part_idx
        destination.mkdir(parents=True, exist_ok=True)
        if part_idx == 0:
            (destination / "bin").mkdir()
            (destination / "lib").mkdir()
            (destination / "usr" / "etc").mkdir(parents=True)
            (destination / "usr" / "sbin").mkdir(parents=True)
            os.symlink("/tmp/www", destination / "usr" / "www")
            (destination / "usr" / "etc" / "rcS").write_text(
                "mount -t squashfs /dev/mtdblock4 /usr/www\n"
            )
            os.symlink("../../outside", destination / "bin" / "escape_dir")
        else:
            (destination / "index.htm").write_text("<html>dwr921</html>")
        part_idx += 1
        return "sasquatch"

    monkeypatch.setattr(squashfs_mod, "_extract_squashfs_slice", fake_extract)
    out = tmp_path / "sqout"
    out.mkdir()
    report = SquashfsAdapter(tmp_path / "sqwork").execute(
        fw, output=out, run_id="triage-sym", brand="dlink"
    )
    assert report["status"] == "diagnostics_generated"
    exported = Path(report["squashfs"]["rootfs"])
    assert (exported / "usr" / "www" / "index.htm").is_file()
    assert not (exported / "bin" / "escape_dir").is_symlink()

    rootfs = tmp_path / "rgdb_rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "etc" / "templates" / "httpd").mkdir(parents=True)
    (rootfs / "www" / "sys").mkdir(parents=True)
    (rootfs / "sbin" / "httpd").write_bytes(b"\x7fELF" + b"\x00" * 60 + b"usage: %s [ -ndsvt ] [ -f configuration_file ]\x00")
    (rootfs / "sbin" / "atp").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (rootfs / "www" / "sys" / "wrongImg.htm").write_text("<html>err</html>")
    (rootfs / "etc" / "templates" / "httpd" / "webs_run.php").write_text("httpd -f /var/etc/httpd.cfg\n")
    (rootfs / "etc" / "templates" / "httpd" / "httpd.php").write_text(
        "External {\n\t/sbin/atp { php txt }\n}\n"
    )
    assert rgdb_mathopd_cgi_map(rootfs) == {"sbin/atp": "sbin/httpd"}
    rgdb_launch = rgdb_mathopd_launch_evidence(rootfs, Path("sbin/httpd"))
    assert rgdb_launch is not None
    assert rgdb_launch["launch"]["argv"] == ["/sbin/httpd", "-n", "-f", "/var/etc/httpd.cfg"]
    assert rgdb_launch["launch"]["readiness_path"] == "/sys/wrongImg.htm"
    assert "/sbin/atp { php txt }" in rgdb_launch["launch"]["runtime_state"][0]["content"]

    php_rootfs = tmp_path / "php_svc"
    (php_rootfs / "etc" / "services").mkdir(parents=True)
    (php_rootfs / "sbin").mkdir()
    (php_rootfs / "htdocs").mkdir()
    (php_rootfs / "sbin" / "httpd").write_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 57)
    (php_rootfs / "htdocs" / "cgibin").write_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 57)
    (php_rootfs / "etc" / "services" / "HTTP.php").write_text("httpd -f /var/run/httpd.conf\n")
    plan = infer_boot_plan(php_rootfs)
    assert plan["schema"] == BOOT_PLAN_SCHEMA

    lt_rootfs = tmp_path / "lt_plus"
    (lt_rootfs / "etc" / "conf.d").mkdir(parents=True)
    (lt_rootfs / "etc_ro" / "lighttpd" / "lib").mkdir(parents=True)
    (lt_rootfs / "bin").mkdir(parents=True)
    (lt_rootfs / "www").mkdir(parents=True)
    (lt_rootfs / "etc_ro" / "lighttpd" / "lib" / "mod_cgi.so").write_bytes(b"\x7fELF")
    (lt_rootfs / "bin" / "lighttpd").write_bytes(b"\x7fELF")
    (lt_rootfs / "etc" / "lighttpd_base.conf").write_text(
        'server.modules = ("mod_staticfile")\n'
        'server.pid-file = "/lighttpd.pid"\n'
        'server.document-root = "/www"\n'
        'include "conf.d/cgi.conf"\n'
    )
    (lt_rootfs / "etc" / "conf.d" / "cgi.conf").write_text(
        'server.modules += ("mod_cgi")\n'
        'cgi.assign = (".cgi" => "")\n'
    )
    assert find_lighttpd_module_dir(lt_rootfs) == "/etc_ro/lighttpd/lib/"
    lt_launch = _lighttpd_vendor_config_launch(lt_rootfs, Path("bin/lighttpd"))
    assert lt_launch is not None
    assert "/" not in lt_launch["launch"].get("runtime_dirs", [])
    assert "-m" in lt_launch["launch"]["argv"]
    assert "/etc_ro/lighttpd/lib/" in lt_launch["launch"]["argv"]
