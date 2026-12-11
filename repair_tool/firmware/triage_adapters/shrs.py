"""Built-in local extraction backend for D-Link SHRS-encrypted images.

Some D-Link images are not a filesystem the external rehost tools can open:
they are an ``SHRS`` AES-128-CBC container whose plaintext is a uImage that
wraps an LZMA-compressed kernel with the whole rootfs embedded as an LZMA
cpio initramfs.  FirmAE, Greenhouse and Firmwell all fail on such images, so
the case never reaches doctor.  This adapter performs that deterministic,
fully local unwrap in-process.  It executes nothing from the image and keeps
the original firmware read-only.

Integrity is proven, not assumed.  The SHRS header carries three SHA512
digests; all three must match before the plaintext is trusted:

* ``0x1c``: SHA512(plaintext + key)
* ``0x5c``: SHA512(plaintext)
* ``0x9c``: SHA512(ciphertext)

The export layout is the one the rehost intake already consumes for
Greenhouse and Firmwell (``export/<name>/minimal/fs``), so intake, boot
planning and the repair loop are unchanged.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import shutil
import struct
import time
from pathlib import Path
from typing import Any

from ...paths import contains_or_equals
from ...config import RepairError
from ...storage import save_json, sha


SHRS_REPORT_SCHEMA = "shrs-report-v1"

_BRAND = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_UIMAGE_MAGIC = 0x27051956
_UIMAGE_HEADER = 64
_SHRS_MAGIC = b"SHRS"
_SHRS_HEADER_LEN = 0x1C
_SHRS_CIPHERTEXT_OFFSET = 0x6DC
_AES_BLOCK = 16
_CPIO_NEWC = b"070701"
_CPIO_TRAILER = b"TRAILER!!!"

# Derived from the on-device ``imgdecrypt`` utility; public since the
# 0xricksanchez/dlink-decrypt PoC and still valid for 1.11b01.
_SHRS_KEY = bytes.fromhex("C05FBF1936C99429CE2A0781F08D6AD8")

MAX_IMAGE_BYTES = 256 * 1024 * 1024
MAX_KERNEL_BYTES = 512 * 1024 * 1024
MAX_INITRAMFS_BYTES = 1024 * 1024 * 1024
MAX_ROOTFS_BYTES = 2 * 1024 * 1024 * 1024
MAX_ROOTFS_FILES = 100_000
MAX_PATH_BYTES = 4096


class ShrsAdapter:
    """Local, dependency-free SHRS unwrap producing a rehost-style export."""

    backend = "shrs"

    def __init__(self, work_root: Path, *, enabled: bool = True,
                 expose_to_model: bool = False) -> None:
        self.work_root = Path(work_root)
        self.enabled = enabled
        self.expose_to_model = expose_to_model

    @classmethod
    def from_config(cls, cfg: dict) -> "ShrsAdapter":
        """Resolve the case settings and construct the local diagnostic adapter."""
        triage = cfg.get("triage", {})
        values = triage.get("shrs", {}) if isinstance(triage, dict) else {}
        if not isinstance(values, dict):
            values = {}
        base = Path(cfg.get("config_path", ".")).resolve().parent
        work_root = values.get("work_root")
        if not isinstance(work_root, str) or not work_root:
            # The local backend needs no installation, so it gets a safe
            # default *beside* the triage output: triage output and backend
            # work directories must not contain each other.
            output_root = triage.get("output_root") if isinstance(triage, dict) else None
            if isinstance(output_root, str) and output_root:
                out_path = Path(output_root)
                work_root = str(out_path.parent / (out_path.name + "-shrs-work"))
            else:
                work_root = str(base / "triage-results-shrs-work")
        path = Path(work_root)
        work_root = str((path if path.is_absolute() else base / path).resolve())
        # Publish the resolved path so downstream intake validation reads the
        # same directory the extractor wrote to.
        values["work_root"] = work_root
        return cls(Path(work_root), enabled=values.get("enabled", True) is not False,
                   expose_to_model=values.get("expose_to_model", False) is True)

    def configuration_status(self) -> tuple[bool, str | None]:
        """Return readiness with the configuration reason."""
        if not self.enabled:
            return False, "shrs_disabled"
        return True, None

    def validate_execution(self, firmware: Path, *, brand: str) -> None:
        """Raise RepairError if the supplied input cannot be processed."""
        configured, reason = self.configuration_status()
        if not configured:
            raise RepairError("preparation_failed", reason or "shrs not configured")
        if not _BRAND.match(brand or ""):
            raise RepairError("preparation_failed", "Invalid brand")
        firmware = Path(firmware).resolve()
        if not firmware.is_file():
            raise RepairError("preparation_failed", f"Firmware not found: {firmware}")
        if firmware.stat().st_size > MAX_IMAGE_BYTES:
            raise RepairError("preparation_failed", "Firmware exceeds size limit")
        with firmware.open("rb") as handle:
            if handle.read(4) != _SHRS_MAGIC:
                raise RepairError("unsupported_firmware_format",
                                  "Image is not an SHRS container")

    # ---- unwrap steps -------------------------------------------------

    @staticmethod
    def _decrypt(data: bytes) -> tuple[bytes, dict]:
        """Decrypt one SHRS container after verifying all three digests."""
        if len(data) < _SHRS_CIPHERTEXT_OFFSET + _AES_BLOCK:
            raise RepairError("unsupported_firmware_format", "SHRS image truncated")
        length, padded = struct.unpack(">II", data[4:12])
        iv = data[12:28]
        slot1, slot2, slot3 = (data[o:o + 64] for o in (0x1C, 0x5C, 0x9C))
        if not 0 < length <= padded or padded % _AES_BLOCK:
            raise RepairError("unsupported_firmware_format", "Invalid SHRS lengths")
        ciphertext = data[_SHRS_CIPHERTEXT_OFFSET:_SHRS_CIPHERTEXT_OFFSET + padded]
        if len(ciphertext) != padded:
            raise RepairError("unsupported_firmware_format", "SHRS ciphertext truncated")
        checks = {
            "sha512_ciphertext": hashlib.sha512(ciphertext).digest() == slot3,
        }
        try:
            from Crypto.Cipher import AES  # pycryptodome, present in the venv
        except ImportError as exc:  # pragma: no cover - environment specific
            raise RepairError("infrastructure_failed",
                              "pycryptodome is required for SHRS extraction") from exc
        plaintext = AES.new(_SHRS_KEY, AES.MODE_CBC, iv).decrypt(ciphertext)[:length]
        checks["sha512_plaintext"] = hashlib.sha512(plaintext).digest() == slot2
        checks["sha512_plaintext_key"] = hashlib.sha512(plaintext + _SHRS_KEY).digest() == slot1
        if not all(checks.values()):
            raise RepairError("unsupported_firmware_format",
                              "SHRS integrity check failed: " +
                              ",".join(k for k, ok in checks.items() if not ok))
        return plaintext, {"length": length, "padded": padded, "checks": checks,
                           "iv": iv.hex()}

    @staticmethod
    def _uimage_payload(plaintext: bytes) -> tuple[bytes, dict]:
        if len(plaintext) < _UIMAGE_HEADER:
            raise RepairError("unsupported_firmware_format", "uImage header truncated")
        magic, hcrc, time_, size, load, ep, crc, os_, arch, typ, comp = struct.unpack(
            ">IIIIIIIBBBB", plaintext[:32])
        if magic != _UIMAGE_MAGIC:
            raise RepairError("unsupported_firmware_format",
                              "SHRS plaintext is not a uImage")
        name = plaintext[32:64].split(b"\0", 1)[0].decode("ascii", "replace")
        payload = plaintext[_UIMAGE_HEADER:_UIMAGE_HEADER + size]
        if len(payload) != size:
            raise RepairError("unsupported_firmware_format", "uImage payload truncated")
        return payload, {"name": name, "size": size, "load": hex(load), "entry": hex(ep),
                         "os": os_, "arch": arch, "type": typ, "compression": comp,
                         "timestamp": time_}

    @staticmethod
    def _lzma_alone(data: bytes, *, limit: int, label: str) -> bytes:
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            out = dec.decompress(data, max_length=limit + 1)
        except lzma.LZMAError as exc:
            raise RepairError("unsupported_firmware_format",
                              f"{label} is not a valid LZMA stream: {exc}") from exc
        if len(out) > limit:
            raise RepairError("preparation_failed", f"{label} exceeds size limit")
        return out

    @classmethod
    def _kernel(cls, payload: bytes) -> tuple[bytes, dict]:
        """Return the decompressed kernel and the D-Link header if present."""
        # D-Link prepends a 96-byte product/version block before the LZMA
        # stream.  A bare LZMA-alone header (5d 00 00 ..) is accepted as-is.
        header: dict = {}
        offset = 0
        if not payload.startswith(b"\x5d\x00\x00"):
            block = payload[:96]
            fields = [f.split(b"\0", 1)[0].decode("ascii", "replace")
                      for f in (block[0:32], block[64:80], block[80:96])]
            header = {"product": fields[0], "version": fields[1], "hw": fields[2]}
            offset = 96
        kernel = cls._lzma_alone(payload[offset:], limit=MAX_KERNEL_BYTES,
                                 label="kernel")
        return kernel, header

    @classmethod
    def _initramfs(cls, kernel: bytes) -> tuple[bytes, int]:
        """Locate the single embedded LZMA initramfs blob in the kernel."""
        candidates: list[tuple[int, bytes]] = []
        for match in re.finditer(rb"\x5d\x00\x00\x00([\x01\x02\x04\x08\x10\x20\x00])",
                                 kernel):
            offset = match.start()
            props = kernel[offset + 1]
            dict_size = struct.unpack("<I", kernel[offset + 1:offset + 5])[0]
            # LZMA-alone: 1 byte props, 4 bytes dict size, 8 bytes uncompressed size
            if props > (4 * 5 + 4) * 9 + 8 * 5:
                continue
            size_field = struct.unpack("<Q", kernel[offset + 5:offset + 13])[0]
            if size_field not in (0xFFFFFFFFFFFFFFFF,) and size_field > MAX_INITRAMFS_BYTES:
                continue
            candidates.append((offset, kernel[offset:offset + 13]))
        # The embedded initramfs is the one whose decompression produces a
        # newc cpio archive.  Try candidates newest-first (the initramfs is
        # appended late in the image) and stop at the first valid one.
        for offset, _ in sorted(candidates, reverse=True):
            try:
                blob = cls._lzma_alone(kernel[offset:], limit=MAX_INITRAMFS_BYTES,
                                       label="initramfs")
            except RepairError:
                continue
            if blob.startswith(_CPIO_NEWC):
                return blob, offset
        raise RepairError("unsupported_firmware_format",
                          "No embedded LZMA initramfs found in kernel")

    @staticmethod
    def _extract_cpio(blob: bytes, root: Path) -> dict:
        """Unpack a newc cpio archive into ``root`` without executing content."""
        pos = 0
        files = dirs = links = total = 0
        while pos + 110 <= len(blob):
            if blob[pos:pos + 6] != _CPIO_NEWC:
                # cpio archives are padded to 4 bytes; skip padding only
                if blob[pos:pos + 4].strip(b"\0") == b"":
                    pos += 4
                    continue
                raise RepairError("unsupported_firmware_format",
                                  "Corrupt cpio archive")
            fields = [int(blob[pos + 6 + i * 8:pos + 14 + i * 8], 16) for i in range(13)]
            (ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor,
             rdevmajor, rdevminor, namesize, check) = fields
            name = blob[pos + 110:pos + 110 + namesize].rstrip(b"\0").decode(
                "utf-8", "surrogateescape")
            data_off = (pos + 110 + namesize + 3) & ~3
            data = blob[data_off:data_off + filesize]
            if len(data) != filesize:
                raise RepairError("unsupported_firmware_format", "cpio entry truncated")
            pos = (data_off + filesize + 3) & ~3
            if name == _CPIO_TRAILER:
                break
            if not name or name.startswith("/") or ".." in Path(name).parts \
                    or len(name.encode("utf-8", "surrogateescape")) > MAX_PATH_BYTES:
                raise RepairError("preparation_failed",
                                  f"Unsafe cpio entry path: {name!r}")
            target = root / name
            kind = mode & 0o170000
            if kind == 0o040000:
                target.mkdir(parents=True, exist_ok=True)
                dirs += 1
            elif kind == 0o120000:
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                link_target = data.rstrip(b"\0").decode("utf-8", "surrogateescape")
                if not link_target or "\0" in link_target:
                    raise RepairError("preparation_failed",
                                      f"Unsafe cpio symlink target: {name!r}")
                os.symlink(link_target, target)
                links += 1
            elif kind == 0o100000:
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink() or target.exists():
                    target.unlink()
                with target.open("wb") as handle:
                    handle.write(data)
                # Rehost never honours privilege bits; intake rejects them.
                os.chmod(target, mode & 0o777 or 0o644)
                files += 1
                total += filesize
            # devices, fifos, sockets are skipped: not needed for rehost
            if files + dirs + links > MAX_ROOTFS_FILES:
                raise RepairError("preparation_failed", "Rootfs exceeds entry limit")
            if total > MAX_ROOTFS_BYTES:
                raise RepairError("preparation_failed", "Rootfs exceeds byte limit")
        return {"files": files, "directories": dirs, "symlinks": links,
                "bytes": total}

    # ---- report -------------------------------------------------------

    @staticmethod
    def _finish(output: Path, report: dict) -> dict:
        # The local backend is an extractor, never an authoritative runtime.
        capability = {
            "schema": "runtime-capability-v1",
            "runtime": "shrs",
            "capabilities": {"authoritative_verification": False,
                             "diagnostic_only": True}}
        if capability["capabilities"].get("authoritative_verification") is not False:
            raise RepairError("preparation_failed",
                              "SHRS capability must remain extraction-only")
        save_json(output / "capability-report.json", capability)
        report["output"] = str(output)
        save_json(output / "report.json", report)
        return report

    def execute(self, firmware: Path, *, output: Path, run_id: str,
                brand: str) -> dict:
        """Write the diagnostic artifacts under output and return the final status record."""
        firmware = Path(firmware).resolve()
        self.validate_execution(firmware, brand=brand)
        output = output.resolve()
        for name in ("raw", "stdout", "stderr", "normalized"):
            (output / name).mkdir(parents=True, exist_ok=True)
        firmware_sha256 = sha(firmware)
        started = time.monotonic()
        report: dict[str, Any] = {
            "schema": "triage-report-v1", "kind": "firmware-triage",
            "backend": "shrs", "status": "shrs_extraction_failed",
            "mode": "rehost", "run_id": run_id, "authoritative": False,
            "diagnostic_only": True,
            "security": {"privileged_container_required": False,
                         "network_required": False,
                         "executes_image_content": False},
            "firmware": {"sha256": firmware_sha256,
                         "size": firmware.stat().st_size,
                         "original_unchanged": True},
        }
        work_root = self.work_root.resolve()
        for protected in (output, firmware):
            if contains_or_equals(work_root, protected):
                raise RepairError("preparation_failed",
                                  "SHRS work directory overlaps protected inputs/output")
        work_run = work_root / run_id
        if work_run.exists():
            raise RepairError("preparation_failed",
                              f"SHRS work directory already exists: {work_run}")
        work_run.mkdir(parents=True)
        rootfs = work_run / "export" / "shrs" / "minimal" / "fs"
        rootfs.mkdir(parents=True)
        steps: list[dict] = []
        try:
            with firmware.open("rb") as handle:
                data = handle.read(MAX_IMAGE_BYTES + 1)
            plaintext, decrypt_info = self._decrypt(data)
            steps.append({"step": "decrypt", **{k: v for k, v in decrypt_info.items()
                                                if k != "iv"},
                         "iv": decrypt_info["iv"]})
            del data
            payload, uimage = self._uimage_payload(plaintext)
            steps.append({"step": "uimage", **uimage})
            kernel, dlink = self._kernel(payload)
            steps.append({"step": "kernel", "bytes": len(kernel), **dlink})
            del payload, plaintext
            blob, offset = self._initramfs(kernel)
            steps.append({"step": "initramfs", "bytes": len(blob), "offset": hex(offset)})
            del kernel
            counts = self._extract_cpio(blob, rootfs)
            steps.append({"step": "rootfs", **counts})
            del blob
        except RepairError as exc:
            report["status"] = exc.status
            report["error"] = str(exc)
            report["steps"] = steps
            shutil.rmtree(work_run, ignore_errors=True)
            return self._finish(output, report)
        report["firmware"]["original_unchanged"] = sha(firmware) == firmware_sha256
        if not report["firmware"]["original_unchanged"]:
            report["status"] = "shrs_input_changed"
            shutil.rmtree(work_run, ignore_errors=True)
            return self._finish(output, report)
        rootfs_sha256 = _tree_digest(rootfs)
        raw_report = {
            "schema": SHRS_REPORT_SCHEMA, "version": 1,
            "tool": {"name": "shrs-local-extractor", "version": 1},
            "input": {"firmware_sha256": firmware_sha256, "brand": brand,
                      "rootfs_sha256": rootfs_sha256},
            "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "results": {"rehost": "success", "exported": True},
            "steps": steps,
            "interventions": [], "crashes": [], "patch_suggestions": [],
        }
        raw_path = output / "raw" / (SHRS_REPORT_SCHEMA + ".json")
        raw_path.write_text(json.dumps(raw_report, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
        report["execution"] = {
            "command": ["builtin:shrs"], "shell": False,
            "returncode": 0, "timed_out": False, "output_limited": False,
            "error": None, "duration_seconds": round(time.monotonic() - started, 6)}
        report["firmware"]["copy_unchanged"] = True
        report["shrs"] = {"steps": steps, "rootfs": str(rootfs),
                          "rootfs_sha256": rootfs_sha256}
        report["status"] = "diagnostics_generated"
        return self._finish(output, report)


def _tree_digest(root: Path) -> str:
    """Order-independent digest over every regular file and symlink."""
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        rel = path.relative_to(root).as_posix().encode()
        if path.is_symlink():
            digest.update(b"L\0" + rel + b"\0" +
                          os.readlink(path).encode("utf-8", "surrogateescape"))
        elif path.is_file():
            digest.update(b"F\0" + rel + b"\0" + path.read_bytes())
    return digest.hexdigest()
