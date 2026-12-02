"""Targeted tests for the built-in SHRS local extraction backend."""
from __future__ import annotations

import hashlib
import json
import lzma
import os
import struct
from pathlib import Path

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.triage_adapters.shrs import (
    ShrsAdapter, _CPIO_NEWC, _CPIO_TRAILER, _SHRS_CIPHERTEXT_OFFSET,
    _SHRS_KEY, _UIMAGE_MAGIC)


def _cpio(entries: list[tuple[str, int, bytes]]) -> bytes:
    """Build a newc cpio archive from ``(name, mode, data)`` triples."""
    out = bytearray()
    ino = 100
    for name, mode, data in entries:
        nb = name.encode() + b"\0"
        header = _CPIO_NEWC + "".join(f"{v:08x}" for v in (
            ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0)).encode()
        out += header + nb
        while len(out) % 4:
            out += b"\0"
        out += data
        while len(out) % 4:
            out += b"\0"
        ino += 1
    nb = _CPIO_TRAILER + b"\0"
    out += _CPIO_NEWC + "".join(f"{v:08x}" for v in (
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(nb), 0)).encode() + nb
    while len(out) % 4:
        out += b"\0"
    return bytes(out)


def _lzma_alone(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 25}])


def _shrs(plaintext: bytes, *, tamper: str | None = None) -> bytes:
    from Crypto.Cipher import AES

    padded = (len(plaintext) + 15) // 16 * 16
    iv = bytes(range(16))
    ciphertext = AES.new(_SHRS_KEY, AES.MODE_CBC, iv).encrypt(
        plaintext + b"\0" * (padded - len(plaintext)))
    s1 = hashlib.sha512(plaintext + _SHRS_KEY).digest()
    s2 = hashlib.sha512(plaintext).digest()
    s3 = hashlib.sha512(ciphertext).digest()
    if tamper == "plaintext_digest":
        s2 = bytes(64)
    if tamper == "ciphertext_digest":
        s3 = bytes(64)
    # 0xDC of fields, then the documented 512 B zero pad and 2x512 B
    # signature block, up to the ciphertext offset 0x6DC.
    header = (b"SHRS" + struct.pack(">II", len(plaintext), padded) + iv
              + s1 + s2 + s3)
    header += b"\0" * (_SHRS_CIPHERTEXT_OFFSET - len(header))
    return header + ciphertext


def _image(tmp: Path, *, tamper=None, rootfs_name: str = "bin/prog.cgi") -> Path:
    cpio = _cpio([
        ("bin", 0o040755, b""),
        (rootfs_name, 0o100755, b"\x7fELF-fake-target"),
        ("etc_ro/lighttpd/www/web/HNAP1/prog.fcgi", 0o120777, b"/bin/prog.cgi"),
    ])
    kernel = _lzma_alone(cpio)
    dlink = b"DIR-TEST".ljust(32, b"\0") + b"\0" * 32 + b"V1.00".ljust(16, b"\0") \
        + b"A1".ljust(16, b"\0")
    payload = dlink + _lzma_alone(kernel)
    uimage = struct.pack(">IIIIIIIBBBB", _UIMAGE_MAGIC, 0, 0, len(payload),
                         0x81001000, 0x81001000, 0, 5, 5, 2, 3) + b"test\0".ljust(32, b"\0")
    fw = tmp / "fw.bin"
    fw.write_bytes(_shrs(uimage + payload, tamper=tamper))
    return fw


def _run(tmp: Path, fw: Path, **kw) -> dict:
    return ShrsAdapter(tmp / "work").execute(
        fw, output=tmp / "out", run_id="triage-test", brand="dlink", **kw)


def test_shrs_extracts_rootfs_with_rehost_export_layout(tmp_path):
    report = _run(tmp_path, _image(tmp_path))
    assert report["status"] == "diagnostics_generated"
    assert report["execution"]["returncode"] == 0
    rootfs = Path(report["shrs"]["rootfs"])
    assert rootfs == tmp_path / "work" / "triage-test" / "export" / "shrs" / "minimal" / "fs"
    assert (rootfs / "bin/prog.cgi").read_bytes() == b"\x7fELF-fake-target"
    link = rootfs / "etc_ro/lighttpd/www/web/HNAP1/prog.fcgi"
    # Vendor absolute links are kept verbatim here; the rehost intake
    # rewrites them to chroot-equivalent relative links on materialization.
    assert link.is_symlink() and os.readlink(link) == "/bin/prog.cgi"
    steps = {s["step"] for s in report["shrs"]["steps"]}
    assert steps == {"decrypt", "uimage", "kernel", "initramfs", "rootfs"}
    decrypt = next(s for s in report["shrs"]["steps"] if s["step"] == "decrypt")
    assert all(decrypt["checks"].values())
    raw = json.loads((tmp_path / "out/raw/shrs-report-v1.json").read_text())
    assert raw["results"] == {"rehost": "success", "exported": True}
    assert raw["input"]["firmware_sha256"] == report["firmware"]["sha256"]


def test_shrs_reports_dlink_header_and_integrity_checks(tmp_path):
    report = _run(tmp_path, _image(tmp_path))
    kernel = next(s for s in report["shrs"]["steps"] if s["step"] == "kernel")
    assert kernel["product"] == "DIR-TEST" and kernel["version"] == "V1.00"


@pytest.mark.parametrize("tamper", ["plaintext_digest", "ciphertext_digest"])
def test_shrs_rejects_tampered_digests(tmp_path, tamper):
    report = _run(tmp_path, _image(tmp_path, tamper=tamper))
    assert report["status"] == "unsupported_firmware_format"
    assert "integrity check failed" in report["error"]
    assert not (tmp_path / "work" / "triage-test").exists()


def test_shrs_rejects_non_shrs_image(tmp_path):
    fw = tmp_path / "notshrs.bin"
    fw.write_bytes(b"\x27\x05\x19\x56" + b"\0" * 4096)
    with pytest.raises(RepairError) as exc:
        _run(tmp_path, fw)
    assert exc.value.status == "unsupported_firmware_format"


def test_shrs_rejects_unsafe_cpio_path(tmp_path):
    fw = _image(tmp_path, rootfs_name="../../escape")
    report = _run(tmp_path, fw)
    assert report["status"] == "preparation_failed"
    assert "Unsafe cpio entry path" in report["error"]
    assert not (tmp_path / "escape").exists()


def test_shrs_is_diagnostic_only_and_writes_capability(tmp_path):
    report = _run(tmp_path, _image(tmp_path))
    assert report["authoritative"] is False
    cap = json.loads((tmp_path / "out/capability-report.json").read_text())
    assert cap["capabilities"]["authoritative_verification"] is False
    assert report["security"] == {"privileged_container_required": False,
                                  "network_required": False,
                                  "executes_image_content": False}


def test_shrs_work_root_default_follows_triage_output(tmp_path):
    cfg = {"config_path": str(tmp_path / "case.yaml"),
           "triage": {"output_root": str(tmp_path / "triage-results")}}
    adapter = ShrsAdapter.from_config(cfg)
    # The default sits beside the triage output, never inside it.
    assert adapter.work_root == tmp_path / "triage-results-shrs-work"
    assert adapter.configuration_status() == (True, None)


def test_shrs_disabled_backend_is_not_configured(tmp_path):
    adapter = ShrsAdapter(tmp_path, enabled=False)
    assert adapter.configuration_status() == (False, "shrs_disabled")


def test_shrs_default_work_root_passes_triage_layout_validation(tmp_path):
    from repair_tool.firmware.triage import _validate_output_layout

    cfg = {"config_path": str(tmp_path / "case.yaml"),
           "triage": {"output_root": str(tmp_path / "triage-results")}}
    ShrsAdapter.from_config(cfg)
    # Must not raise: output and work root are siblings.
    _validate_output_layout(cfg, tmp_path / "triage-results")
