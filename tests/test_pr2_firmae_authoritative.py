"""Offline contracts for FirmAE image handling and canonical runtime records."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import Mock, patch

from repair_tool.arch.names import ARM32LE, MIPS32BE, MIPS32LE
from repair_tool.errors import RepairError
from repair_tool.firmware import runtime
from repair_tool.firmware.runtime_observations import (
    HttpObservation, MarkerObservation, NvramEntry, NvramSnapshot,
    ServiceLivenessObservation, diff_nvram, parse_nvram_dump, parse_serial_crash_signals,
)
from repair_tool.firmware.runtimes import firmae_authoritative as firmae
from repair_tool.storage import sha

SHA = "a" * 64
MD5 = "b" * 32
DUMP = f"""boot
__V3_NVRAM_BEGIN__
MOUNT_TYPE:tmpfs
SECTION:NVRAM
KEY:example:3:sha256:{SHA}:discard-this
SECTION:OVERRIDE
KEY:example:2:md5:{MD5}:discard-this-too
__V3_NVRAM_END__
prompt
"""


class ObservationTests(unittest.TestCase):
    def test_dump_and_json(self):
        snap = parse_nvram_dump(DUMP)
        self.assertTrue(snap.available and snap.complete and snap.is_volatile_tmpfs)
        self.assertEqual(snap.persistence_scope, "volatile_tmpfs")
        self.assertEqual(snap.keys["example"], NvramEntry(3, "sha256", SHA))
        self.assertEqual(snap.override_keys["example"], NvramEntry(2, "md5", MD5))
        archived = json.dumps(snap.to_dict())
        self.assertNotIn("discard", archived)
        self.assertNotIn("discard", repr(snap))
        self.assertEqual(NvramSnapshot.from_dict(json.loads(archived)), snap)
        with self.assertRaises(ValueError):
            replace(snap, persistence_scope="persistent_disk", is_volatile_tmpfs=False)
        with self.assertRaises(TypeError):
            NvramEntry.from_dict(dict(size=3, digest_alg="md5", digest=MD5, preview="bad"))

    def test_no_ambiguous_evidence(self):
        snap = parse_nvram_dump(DUMP)
        for malformed in (
            DUMP[:DUMP.index("__V3_NVRAM_END__")],
            DUMP.replace("__V3_NVRAM_BEGIN__", "echo __V3_NVRAM_BEGIN__"),
            DUMP.replace("__V3_NVRAM_END__", ""),
            "SECTION:NVRAM\nSECTION:OVERRIDE",
            DUMP + DUMP, DUMP.replace("SECTION:OVERRIDE", ""),
            DUMP.replace(MD5, ""), DUMP.replace(SHA, "  "), DUMP.replace("md5", "sha256"),
            DUMP.replace("md5", "magic"), DUMP.replace("3:sha256", "-1:sha256"),
            DUMP.replace("SECTION:OVERRIDE", f"example:3:md5:{MD5}\nSECTION:OVERRIDE"),
            DUMP.replace("SECTION:NVRAM", "SECTION:NVRAM\njunk"),
        ):
            with self.subTest(malformed=malformed):
                missing = parse_nvram_dump(malformed)
                self.assertFalse(missing.available)
                self.assertFalse(missing.complete)
                self.assertEqual(missing.keys, {})
                for left, right in ((missing, snap), (snap, missing), (missing, missing)):
                    result = diff_nvram(left, right)
                    self.assertFalse(result.comparable)
                    self.assertTrue(result.incomparable_reason)
                    self.assertFalse(result.has_changes)
        self.assertFalse(diff_nvram(snap, replace(snap, complete=False)).comparable)

    def test_scope_and_empty_sections(self):
        for mount, scope in (("disk", "persistent_disk"), ("ext2", "persistent_disk"),
                             ("overlay", "unknown"), ("tmpfs", "volatile_tmpfs")):
            snap = parse_nvram_dump(DUMP.replace("tmpfs", mount))
            self.assertEqual(snap.persistence_scope, scope)
            self.assertEqual(snap.is_volatile_tmpfs, mount == "tmpfs")
        empty = parse_nvram_dump("\r\n".join(
            row for row in DUMP.splitlines() if not row.startswith("KEY:")))
        self.assertTrue(empty.complete)
        self.assertFalse(diff_nvram(empty, empty).has_changes)
        self.assertEqual(diff_nvram(empty, empty).unchanged_count, 0)

    def test_diff_namespaces_and_equality(self):
        snap = parse_nvram_dump(DUMP)
        same = diff_nvram(snap, snap)
        self.assertTrue(same.comparable)
        self.assertFalse(same.has_changes)
        self.assertEqual(same.unchanged_count, 2)
        for field, prefix in (("keys", ""), ("override_keys", "override_")):
            old = getattr(snap, field)["example"]
            other_alg = (NvramEntry(old.size, "md5", MD5) if old.digest_alg == "sha256"
                         else NvramEntry(old.size, "sha256", SHA))
            for name, new, expected in (
                ("added", {"example": old, "z": old, "a": old}, ["a", "z"]),
                ("removed", {}, ["example"]),
                ("changed", {"example": replace(old, size=9)}, ["example"]),
                ("changed", {"example": replace(old, digest="f" * len(old.digest))}, ["example"]),
                ("changed", {"example": other_alg}, ["example"]),
            ):
                with self.subTest(field=field, name=name):
                    delta = diff_nvram(snap, replace(snap, **{field: new}))
                    self.assertTrue(delta.comparable and delta.has_changes)
                    self.assertEqual(delta.to_dict()[prefix + name], expected)
                    self.assertEqual(delta.unchanged_count, 2 if name == "added" else 1)
                    self.assertEqual(type(delta).from_dict(delta.to_dict()), delta)

    def test_nested_records_are_detached_and_strict(self):
        headers = {"Type": "text"}
        http = HttpObservation("GET", "/", 80, 200, 2, "ok", headers,
                               "complete", True, False, 0.25, "http")
        headers.clear()
        self.assertEqual(http.headers["Type"], "text")
        with self.assertRaises(FrozenInstanceError):
            http.port = 88
        with self.assertRaises(TypeError):
            http.headers["Type"] = "altered"
        with self.assertRaises(ValueError):
            replace(http, duration_ms=float("nan"))
        with self.assertRaises(TypeError):
            replace(http, timed_out=1)
        data = {"path": {"present": True, "size": 0}}
        markers = MarkerObservation(True, True, True, data)
        data["path"]["size"] = 1
        self.assertEqual(markers.markers["path"]["size"], 0)
        with self.assertRaises(TypeError):
            markers.markers["path"]["size"] = 1
        unavailable = MarkerObservation(False, False, False, {})
        absent = MarkerObservation(True, True, False, {"path": {"present": False, "size": None}})
        self.assertNotEqual(unavailable, absent)
        with self.assertRaises(ValueError):
            replace(markers, any_present=False)
        service = ServiceLivenessObservation(True, False, None, ("SIGBUS",), False)
        for item in (http, markers, unavailable, absent, service):
            self.assertEqual(type(item).from_dict(json.loads(json.dumps(item.to_dict()))), item)
        snap = parse_nvram_dump(DUMP)
        snap.to_dict()["keys"]["example"]["size"] = 0
        self.assertEqual(snap.keys["example"].size, 3)
        with self.assertRaises(TypeError):
            snap.keys["bad"] = None

    def test_serial_lines(self):
        prefix = "boot SIGILL\r\n"
        lines = ["SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE", "do_page_fault",
                 "Unhandled kernel fault", "Segmentation fault", "Bus error",
                 "Illegal instruction", "Kernel panic"]
        signals = parse_serial_crash_signals(prefix + "\r\n".join(lines), start_offset=len(prefix))
        self.assertEqual([item["line"] for item in signals], lines)
        self.assertEqual(signals[0]["offset"], len(prefix))
        self.assertEqual([item["signal_name"] for item in signals[7:10]],
                         ["SIGSEGV", "SIGBUS", "SIGILL"])
        self.assertEqual(parse_serial_crash_signals("SIGBUSY\nhealthy"), [])
        with self.assertRaises(ValueError):
            parse_serial_crash_signals("", start_offset=-1)


class ImageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "image.raw"
        self.source.write_bytes(b"original")
        self.config = firmae.FirmAECaseConfig(MIPS32BE, "raw_scratch", self.source, self.root,
                                              network_type="normal", net_bridge="br0")
        self.sandbox = self.root / "private"

    def test_config_data_only(self):
        script = self.root / "run.sh"
        script.write_text(f"""export ARCH='mips' # comment
ENDIAN=el
IP_ADDRESS=192.0.2.1
NETWORK_TYPE="normal"
BAD=$(touch {self.root}/executed)
""")
        self.assertNotIn("BAD", firmae.parse_run_sh(script))
        config = firmae.load_firmae_case_config(
            self.root, kernel_dir=self.root, report={"nvram_prereqs": {"key": "discard"}})
        self.assertEqual(config.arch, MIPS32LE)
        self.assertEqual(config.host_cidr, "192.0.2.2/24")
        self.assertEqual(config.network_type, "normal")
        self.assertEqual(config.nvram_prereqs, ("key",))
        self.assertFalse((self.root / "executed").exists())
        self.assertEqual(firmae.derive_host_cidr("192.0.2.14/29"), "192.0.2.9/29")
        with self.assertRaises(ValueError):
            firmae.derive_host_cidr("192.0.2.255")
        with self.assertRaises(ValueError):
            firmae.normalize_firmae_arch("unsupported")
        script.unlink()
        (self.root / "architecture").write_text("armel\n")
        self.assertEqual(firmae.load_firmae_case_config(self.root, kernel_dir=self.root).arch, ARM32LE)

    def test_source_precedence(self):
        verified = self.root / "verified"
        scratch = self.root / "scratch"
        verified.mkdir()
        scratch.mkdir()
        cases = [("raw_verified_work", verified / "image.work.raw"),
                 ("raw_base", scratch / "image.base.raw"),
                 ("raw_scratch", scratch / "image.raw"), ("tarball", self.root / "image.tar.gz")]
        for _, path in cases:
            path.touch()
        for kind, path in cases:
            self.assertEqual(firmae.resolve_image_source(
                self.root, verified_dir=verified, scratch_dir=scratch), (kind, path))
            path.unlink()
        with self.assertRaises(FileNotFoundError):
            firmae.resolve_image_source(self.root, verified_dir=verified, scratch_dir=scratch)

    def test_boot_flags(self):
        for arch, binary, kernel in ((MIPS32BE, "qemu-system-mips", "vmlinux.mipseb.4"),
                                     (MIPS32LE, "qemu-system-mipsel", "vmlinux.mipsel.4"),
                                     (ARM32LE, "qemu-system-arm", "zImage.armel")):
            for wrapper in (False, True):
                for flag in (False, True):
                    cmd = firmae.build_qemu_command(
                        replace(self.config, arch=arch), self.source, self.root / "log",
                        use_init_flag=flag, has_wrapper_init=wrapper)
                    self.assertEqual(cmd[0], binary)
                    self.assertEqual(cmd[cmd.index("-kernel") + 1], str(self.root / kernel))
                    init = "init" if flag or wrapper or arch == ARM32LE else "rdinit"
                    self.assertIn(init + "=/firmadyne/preInit.sh", cmd[cmd.index("-append") + 1].split())
                    self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
                    self.assertEqual(cmd[cmd.index("-monitor") + 1], "none")

    def test_preserve_wrapper_metadata(self):
        manager = firmae.SandboxImageManager(self.config, self.sandbox)
        directory = self.root / "firmadyne"
        directory.mkdir()
        network = directory / "network_type"
        network.write_text("default")
        wrapper = directory / "wrapperInit.sh"
        wrapper.touch()
        self.assertTrue(manager.prepare_guest_image(self.root))
        self.assertEqual(network.read_text(), "default")
        wrapper.unlink()
        self.assertFalse(manager.prepare_guest_image(self.root))
        self.assertEqual(network.read_text(), "normal\n")
        network.unlink()
        network.symlink_to(self.source)
        with self.assertRaises(RepairError):
            manager.prepare_guest_image(self.root)
        self.assertEqual(self.source.read_bytes(), b"original")

    def test_tarball_import(self):
        manager = firmae.SandboxImageManager(replace(self.config, image_source="tarball"),
                                             self.sandbox, disk_mib=64, mount_backend="libguestfs")
        with patch.object(firmae.subprocess, "run") as run, patch.object(manager, "_reset"):
            manager.initialize()
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[0], "guestfish")
        self.assertIn("mbr", cmd)
        self.assertIn("ext2", cmd)
        self.assertEqual(cmd[cmd.index("tar-in") + 1], str(self.source.resolve()))
        self.assertEqual(manager.base.stat().st_size, 64 << 20)
        self.assertEqual(manager.base_sha256, sha(manager.base))
        self.assertEqual(self.source.read_bytes(), b"original")

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux")
    def test_linux_ext2_round_trip(self):
        backends = []
        if (os.access("/dev/fuse", os.R_OK | os.W_OK)
                and all(shutil.which(tool) for tool in ("guestfish", "guestmount", "guestunmount"))):
            probe = self.root / "probe.raw"
            with probe.open("xb") as stream:
                stream.truncate(64 << 20)
            try:
                subprocess.run(["guestfish", "--ro", "--format=raw", "-a", str(probe), "run"],
                               timeout=120, check=True, capture_output=True)
            except (OSError, subprocess.SubprocessError):
                pass
            else:
                backends.append("libguestfs")
        if (all(shutil.which(tool) for tool in ("sudo", "losetup", "mount", "umount",
                                                "mkfs.ext2", "sfdisk"))
                and subprocess.run(["sudo", "-n", "losetup", "-f"], capture_output=True,
                                   timeout=10).returncode == 0):
            backends.append("losetup")
        if not backends:
            self.skipTest("requires usable libguestfs or passwordless sudo losetup")

        target = self.root / "program"
        target.write_bytes(b"baseline")
        archive = self.root / "image.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for name, kind, mode, data in (("firmadyne", tarfile.DIRTYPE, 0o755, b""),
                                           ("program", tarfile.REGTYPE, 0o751, target.read_bytes())):
                entry = tarfile.TarInfo(name)
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = "root"
                entry.type, entry.mode, entry.size = kind, mode, len(data)
                tar.addfile(entry, io.BytesIO(data))
        original = sha(archive)
        config = replace(self.config, image_source="tarball", image_path=archive)
        variants = [(backend, "raw") for backend in backends]
        if "libguestfs" in backends and shutil.which("qemu-img"):
            variants.append(("libguestfs", "qcow2"))
        for backend, fmt in variants:
            with self.subTest(backend=backend, fmt=fmt):
                manager = firmae.SandboxImageManager(
                    config, self.sandbox / backend / fmt, prefer_qcow2=fmt == "qcow2",
                    disk_mib=64, mount_backend=backend)
                manager.initialize()
                self.assertEqual(manager.format, fmt)
                self.assertEqual(manager.replace_target_in_image("program", self.source), sha(self.source))
                with manager.mount_work_image() as root:
                    self.assertEqual(manager.guest_digest(root, "program"), sha(self.source))
                    self.assertEqual((root / "program").stat().st_mode & 0o777, 0o751)
                self.assertEqual(manager.rollback("program"), sha(target))
                self.assertEqual(sha(manager.base), manager.base_sha256)
                self.assertEqual(sha(archive), original)

    @contextmanager
    def fake_mount(self, disk, *, read_only):
        # A single-file disk model keeps read-only reopenings independent of
        # the previous mount, and exercises actual rename and fsync calls.
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            root = Path(directory)
            (root / "firmadyne").mkdir()
            target = root / "program"
            target.write_bytes(disk.read_bytes())
            target.chmod(0o751)
            yield root
            if not read_only:
                self.assertEqual(target.stat().st_mode & 0o777, 0o751)
                disk.write_bytes(target.read_bytes())

    def test_transaction_and_fresh_rollback(self):
        manager = firmae.SandboxImageManager(self.config, self.sandbox)
        binary = self.root / "patched"
        binary.write_bytes(b"new program")
        with patch.object(manager, "_mount", self.fake_mount), patch.object(
                firmae, "_copy_disk", shutil.copyfile):
            manager.initialize()
            self.assertEqual(manager.base_sha256, sha(self.source))
            with manager.mount_work_image(), self.assertRaises(RuntimeError):
                manager.replace_target_in_image("program", binary)
            with self.assertRaises(RepairError):
                manager.replace_target_in_image("../program", binary)
            self.assertEqual(manager.replace_target_in_image("program", binary), sha(binary))
            self.assertEqual(sha(manager.work), sha(binary))
            self.assertEqual(sha(manager.base), sha(self.source))
            with patch.object(manager, "_target_digest", return_value="corrupt") as read:
                with self.assertRaisesRegex(OSError, "Restored"):
                    manager.rollback("program")
                read.assert_called_once()
            self.assertEqual(sha(manager.work), sha(binary))
            self.assertEqual(manager.rollback("program"), sha(self.source))
            self.assertEqual(sha(manager.work), sha(self.source))
            with patch.object(firmae, "_replace_file", return_value=None):
                with self.assertRaisesRegex(OSError, "Replacement"):
                    manager.replace_target_in_image("program", binary)
            self.assertEqual(manager.work.read_bytes(), b"original")
            manager.base.chmod(0o600)
            manager.base.write_bytes(b"corrupt")
            with self.assertRaisesRegex(OSError, "Base image"):
                manager.rollback("program")
            self.assertEqual(manager.work.read_bytes(), b"original")

    def test_qcow2_overlay(self):
        with patch.object(shutil, "which", return_value="/usr/bin/qemu-img"):
            manager = firmae.SandboxImageManager(self.config, self.sandbox, prefer_qcow2=True,
                                                  mount_backend="libguestfs")
        def create(cmd, **kwargs):
            self.assertEqual(cmd[0:6], ["qemu-img", "create", "-f", "qcow2", "-F", "raw"])
            self.assertEqual(cmd[7], str(manager.base))
            Path(cmd[-1]).write_bytes(b"overlay")
        with patch.object(manager, "_mount", self.fake_mount), patch.object(
                firmae, "_copy_disk", shutil.copyfile), patch.object(
                firmae.subprocess, "run", side_effect=create):
            manager.initialize()
        self.assertEqual(manager.work.read_bytes(), b"overlay")
        self.assertEqual(manager.base.read_bytes(), b"original")

    @patch.object(os, "geteuid", return_value=1000, create=True)
    def test_child_cleanup(self, uid):
        child = Mock(pid=100)
        child.poll.return_value = None
        child.wait.side_effect = [subprocess.TimeoutExpired("qemu", 1), -9]
        with patch.object(firmae.SandboxImageManager, "initialize",
                          lambda manager: manager.work.touch()), patch.object(
                subprocess, "Popen", return_value=child) as launch:
            with firmae.FirmAEAuthoritativeSession(self.config, self.sandbox, cleanup=True) as session:
                self.assertIn("--net", launch.call_args.args[0])
                self.assertIsNone(session.status()["target"])
                session.serial_log.write_text("SIGBUS\n")
                self.assertEqual(session.serial_crash_signals()[0]["signal_name"], "SIGBUS")
                with self.assertRaises(RuntimeError):
                    with session.images.reserve_disk():
                        self.fail("disk available while in use")
        child.terminate.assert_called_once()
        child.kill.assert_called_once()
        self.assertFalse(self.sandbox.exists())

    @patch.object(os, "geteuid", return_value=1000, create=True)
    def test_refuse_foreign_sandbox(self, uid):
        self.sandbox.mkdir()
        with self.assertRaises(FileExistsError):
            with firmae.FirmAEAuthoritativeSession(self.config, self.sandbox, cleanup=True):
                self.fail("unexpected boot")
        self.assertTrue(self.sandbox.exists())
        self.sandbox.rmdir()
        with patch.object(firmae.SandboxImageManager, "initialize", side_effect=OSError("setup")):
            with self.assertRaisesRegex(OSError, "setup"):
                with firmae.FirmAEAuthoritativeSession(self.config, self.sandbox, cleanup=True):
                    self.fail("unexpected boot")
        self.assertFalse(self.sandbox.exists())

    @patch.object(os, "geteuid", return_value=1000, create=True)
    def test_cleanup_checks_identity_after_directory_swap(self, uid):
        session = firmae.FirmAEAuthoritativeSession(self.config, self.sandbox, cleanup=True)
        with patch.object(firmae.SandboxImageManager, "initialize",
                          lambda manager: manager.work.touch()), patch.object(
                subprocess, "Popen", side_effect=OSError("launch")):
            with self.assertRaisesRegex(OSError, "launch"):
                session.start()
        owned = self.root / "owned"
        self.sandbox.rename(owned)
        self.sandbox.mkdir()
        sentinel = self.sandbox / "keep"
        sentinel.touch()
        with self.assertRaisesRegex(RuntimeError, "different sandbox"):
            session.close()
        self.assertTrue(sentinel.exists())
        self.assertTrue(owned.is_dir())

    def test_capabilities_do_not_equate_disk_with_process(self):
        name = "firmae-authoritative"
        report = runtime.capability_report(name)
        self.assertEqual(runtime.validate_capability_report(report), runtime.FIRMAE_AUTHORITATIVE)
        self.assertEqual(runtime.RUNTIME_ARCHITECTURE_BINDINGS[name], (MIPS32BE, MIPS32LE, ARM32LE))
        self.assertEqual(runtime.RUNTIME_PROTOCOL_BINDINGS[name], ())
        self.assertTrue(runtime.supports(name, "boot"))
        self.assertTrue(runtime.supports(name, "offline_image_transaction"))
        self.assertFalse(runtime.is_authoritative(name))
        for feature in ("target_identity", "replay", "side_effect_marker", "transactional_mutation"):
            self.assertFalse(runtime.supports(name, feature))
