"""Local contracts for the isolated live FirmAE regression session."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from repair_tool.arch.names import ARM32LE, MIPS32BE, MIPS32LE
from repair_tool.errors import RepairError
from repair_tool.firmware import runtime
from repair_tool.firmware.runtime_observations import HttpObservation, MarkerObservation, NvramSnapshot
from repair_tool.firmware.runtimes import firmae_authoritative as disk
from repair_tool.firmware.runtimes import firmae_live as live
from repair_tool.firmware.runtimes import firmae_telemetry as telemetry
from repair_tool.storage import sha

NS = "v3_0123abcd"
SHA = "a" * 64
MD5 = "b" * 32


@pytest.fixture
def config(tmp_path):
    source = tmp_path / "image.raw"
    source.write_bytes(b"original")
    return disk.FirmAECaseConfig(MIPS32BE, "raw_base", source, tmp_path,
                                 "192.0.2.1", network_type="normal", net_bridge="br0",
                                 net_interface="eth0")


def test_mount_selection(monkeypatch, config, tmp_path):
    monkeypatch.delenv("LIBGUESTFS_BACKEND", raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(shutil, "which", lambda name: name)
    monkeypatch.setattr(Path, "glob", lambda self, pattern: [Path("/boot/vmlinuz-test")])
    monkeypatch.setattr(os, "access", lambda *args: False)
    assert disk.select_mount_backend() == "losetup"
    assert disk.select_mount_backend("libguestfs") == "libguestfs"
    manager = disk.SandboxImageManager(config, tmp_path / "box", prefer_qcow2=True)
    assert manager.format == "raw"
    monkeypatch.setenv("LIBGUESTFS_BACKEND", "direct")
    assert disk.select_mount_backend() == "libguestfs"
    monkeypatch.delenv("LIBGUESTFS_BACKEND")
    monkeypatch.setattr(os, "access", lambda *args: True)
    assert disk.select_mount_backend() == "libguestfs"
    monkeypatch.setattr(os, "access", lambda *args: False)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert disk.select_mount_backend() == "libguestfs"
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert disk.select_mount_backend() == "libguestfs"
    assert disk.select_mount_backend("losetup") == "losetup"
    with pytest.raises(ValueError):
        disk.select_mount_backend("bad")


@pytest.fixture
def loop_commands(monkeypatch):
    recorded = []
    exists = Path.exists
    monkeypatch.setattr(Path, "exists", lambda p: str(p) == "/dev/loop42p1" or exists(p))

    def run(cmd, **kwargs):
        assert kwargs["check"] and kwargs["timeout"]
        if cmd[0] == "sfdisk":
            assert kwargs["input"] == "label: dos\n,,L\n"
        else:
            assert cmd[:2] == ["sudo", "-n"]
        recorded.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "/dev/loop42\n")

    monkeypatch.setattr(subprocess, "run", run)
    return recorded


def test_loop_tar_and_mount(tmp_path, config, loop_commands):
    manager = disk.SandboxImageManager(replace(config, image_source="tarball"),
                                       tmp_path / "box", mount_backend="losetup", disk_mib=64)
    with manager._stage() as staged:
        manager.build_base_from_tarball(staged)
        assert staged.stat().st_size == 64 << 20
        assert loop_commands[0] == ["sfdisk", str(staged)]
        calls = [cmd[2:] for cmd in loop_commands[1:]]
        assert [cmd[0] for cmd in calls] == [
            "losetup", "mkfs.ext2", "mount", "tar", "sync", "umount", "losetup"]
        assert calls[0] == ["losetup", "-Pf", "--show", str(staged)]
        assert calls[1] == ["mkfs.ext2", "-q", "/dev/loop42p1"]
        assert calls[3] == ["tar", "--no-same-owner", "--no-overwrite-dir",
                            "-xzf", str(config.image_path), "-C", calls[2][-1]]
        assert calls[-1] == ["losetup", "-d", "/dev/loop42"]
    manager.work.touch()
    loop_commands.clear()
    with pytest.raises(RuntimeError), manager.mount_work_image() as root:
        assert root.parent == manager.sandbox_dir
        raise RuntimeError("reader failed")
    assert "--read-only" in loop_commands[0]
    assert "ro" in loop_commands[1][4].split(",")
    assert [cmd[2] for cmd in loop_commands] == ["losetup", "mount", "umount", "losetup"]
    assert not root.exists()


@pytest.mark.parametrize("failure", ["mount", "sync", "umount", "partition"])
def test_loop_cleanup_on_errors(tmp_path, config, loop_commands, monkeypatch, failure):
    manager = disk.SandboxImageManager(config, tmp_path / "box", mount_backend="losetup")
    manager.work.touch()
    run = subprocess.run

    def fail(cmd, **kwargs):
        result = run(cmd, **kwargs)
        if cmd[2] == failure:
            raise OSError(failure)
        return result

    monkeypatch.setattr(subprocess, "run", fail)
    if failure == "partition":
        exists = Path.exists
        monkeypatch.setattr(Path, "exists", lambda p: not str(p).startswith("/dev/loop") and exists(p))
        monkeypatch.setattr(disk.time, "monotonic", iter([0, 11]).__next__)
    with pytest.raises(OSError), manager.mount_work_image(read_only=False):
        pass
    assert loop_commands[-1][2:] == ["losetup", "-d", "/dev/loop42"]
    if failure == "sync":
        assert loop_commands[-2][2] == "umount"


def test_privileged_install_preserves_mode_and_metadata(tmp_path, config, loop_commands, monkeypatch):
    manager = disk.SandboxImageManager(config, tmp_path / "box", mount_backend="losetup")
    target = tmp_path / "program"
    target.write_bytes(b"original")
    target.chmod(0o751)
    (tmp_path / "firmadyne").mkdir()
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(os, "access", lambda *args: False)
    disk._replace_file(target, config.image_path, use_sudo=True)
    assert not manager.prepare_guest_image(tmp_path)
    calls = [cmd[2:] for cmd in loop_commands]
    assert [cmd[0] for cmd in calls] == ["install", "mv"] * 4
    assert calls[0][1:7] == ["-m", "0751", "-o", str(target.stat().st_uid),
                            "-g", str(target.stat().st_gid)]
    assert calls[1] == ["mv", "-f", calls[0][-1], str(target)]
    assert [Path(cmd[-1]).name for cmd in calls[3::2]] == ["network_type", "net_bridge", "net_interface"]


@pytest.mark.parametrize("arch,binary,kernel", [
    (MIPS32BE, "qemu-system-mips", "vmlinux.mipseb.4"),
    (MIPS32LE, "qemu-system-mipsel", "vmlinux.mipsel.4"),
    (ARM32LE, "qemu-system-arm", "zImage.armel")])
@pytest.mark.parametrize("wrapper,flag", [(False, None), (True, False), (False, True)])
def test_live_command(tmp_path, config, arch, binary, kernel, wrapper, flag):
    paths = [tmp_path / name for name in ("work", "log", "s1", "mon")]
    args = live.build_live_qemu_command(replace(config, arch=arch), *paths,
                                       tap_name="tap_12345678", has_wrapper_init=wrapper,
                                       use_init_flag=flag)
    arm = arch == ARM32LE
    assert args[:7] == [binary, "-m", "1024", "-M", "virt" if arm else "malta",
                        "-kernel", str(tmp_path / kernel)]
    append = args[args.index("-append") + 1].split()
    init = "init" if arm or wrapper or flag else "rdinit"
    assert f"{init}=/firmadyne/preInit.sh" in append
    assert append[:2] == ["root=/dev/vda1" if arm else "root=/dev/sda1", "console=ttyS0"]
    assert {f"FIRMAE_{name}=true" for name in ("NET", "NVRAM", "KERNEL", "ETC")} <= set(append)
    assert {"rw", "debug", "ignore_loglevel", "print-fatal-signals=1", "user_debug=0",
            "firmadyne.syscall=1", "nandsim.parts=" + ",".join(["64"] * 10)} <= set(append)
    serial = args.index("-serial")
    assert args[serial + 1] == f"file:{paths[1]}"
    telemetry = args[serial + 2:args.index("-monitor")]
    assert args[args.index("-monitor") + 1] == f"unix:{paths[3]},server,nowait"
    assert "tap,id=net0,ifname=tap_12345678,script=no" in args
    if arm:
        assert args.count("-serial") == 1
        assert telemetry == [
            "-device", "virtio-serial-device",
            "-chardev", f"socket,id=s1,path={paths[2]},server=on,wait=off",
            "-device", "virtconsole,chardev=s1",
        ]
        assert "virtio-net-device,netdev=net0" in args and args.count("-netdev") == 1
        assert f"if=none,file={paths[0]},format=raw,id=rootfs" in args
        assert "virtio-blk-device,drive=rootfs" in args
    else:
        assert args.count("-serial") == 2
        assert telemetry == ["-serial", f"unix:{paths[2]},server,nowait"]
        assert f"if=ide,format=raw,file={paths[0]}" in args
        for i in range(4):
            assert f"e1000,netdev=net{i}" in args
            if i:
                assert f"socket,id=net{i},listen=:{2000+i}" in args


@pytest.mark.parametrize("existing", ["", "/bin/sh /firmadyne/agent_fixes.sh\n"])
def test_wrapper_cold_boot(tmp_path, existing):
    """Rerun the guest's server setup only after successful link repair."""
    directory = tmp_path / "firmadyne"
    directory.mkdir()
    post = directory / "postFixInit.sh"
    post.write_text("#!/bin/sh\n" + existing + "# --- RESTART_WEB_SERVICE ---\n")
    (directory / "wrapperInit.sh").touch()
    assert not live.prepare_wrapper_cold_boot(tmp_path)
    (directory / "agent_fixes.sh").touch()
    assert live.prepare_wrapper_cold_boot(tmp_path)
    text = post.read_text()
    assert text.count("V3_COLD_BOOT_FIX") == 1
    assert text.count("agent_fixes.sh") == 4
    assert ("if [ -x /firmadyne/sh ]; then\n"
            "    /firmadyne/sh /firmadyne/agent_fixes.sh\n"
            "else\n    /bin/sh /firmadyne/agent_fixes.sh\nfi\n") in text
    assert "[ -d /tmp/www ] && [ -L /tmp/www/www.eng ]" in text
    link = text.index("rm -rf /tmp/www && ln -s /www.eng /tmp/www")
    stop = text.index("/firmadyne/busybox killall mini_httpd 2>/dev/null || true")
    restart = text.index("# --- RESTART_WEB")
    assert text.index("agent_fixes.sh") < link < stop < restart
    assert text[stop:restart].endswith(
        "        if [ -x /firmadyne/sh ]; then\n"
        "            /firmadyne/sh /firmadyne/agent_fixes.sh\n"
        "        else\n            /bin/sh /firmadyne/agent_fixes.sh\n"
        "        fi\n    fi\nfi\n"
    )
    subprocess.run(["/bin/sh", "-n", str(post)], check=True)
    assert not live.prepare_wrapper_cold_boot(tmp_path)
    assert post.read_text() == text
    post.unlink()
    post.symlink_to(tmp_path / "outside")
    with pytest.raises(RepairError):
        live.prepare_wrapper_cold_boot(tmp_path)


@pytest.mark.parametrize("original", ["", "echo boot", "echo boot\n"])
def test_postfix_done_sentinel(tmp_path, original):
    """Only append a separate final command on images with both init scripts."""
    directory = tmp_path / "firmadyne"
    directory.mkdir()
    post = directory / "postFixInit.sh"
    post.write_text(original)
    assert not live.prepare_postfix_done_sentinel(tmp_path)
    assert post.read_text() == original
    (directory / "wrapperInit.sh").touch()
    assert live.prepare_postfix_done_sentinel(tmp_path)
    assert not live.prepare_postfix_done_sentinel(tmp_path)
    expected = "echo boot\n" if original else ""
    assert post.read_text() == (expected + "# --- V3_POSTFIX_DONE ---\n"
                                ": > /tmp/.v3_postfix_done 2>/dev/null || true\n")


def test_live_images_detect_existing_postfix_sentinel(tmp_path, config):
    """Track sentinel-only edits, pre-staged scripts and subsequent missing scripts."""
    directory = tmp_path / "firmadyne"
    directory.mkdir()
    (directory / "wrapperInit.sh").touch()
    post = directory / "postFixInit.sh"
    post.touch()
    manager = live._LiveImages(config, tmp_path / "box", mount_backend="libguestfs")
    assert manager.prepare_guest_image(tmp_path) and manager.has_postfix_done
    assert manager._prepared_digests["firmadyne/postFixInit.sh"] == sha(post)
    fresh = live._LiveImages(config, tmp_path / "fresh", mount_backend="libguestfs")
    assert fresh.prepare_guest_image(tmp_path) and fresh.has_postfix_done
    post.unlink()
    assert fresh.prepare_guest_image(tmp_path) and not fresh.has_postfix_done
    assert not post.exists()


@pytest.mark.parametrize("script,before,after", [
    ("postFixInit.sh", "#!/bin/sh\n", "echo boot\nsleep 30\n# --- RESTART_WEB_SERVICE ---\n"),
    ("postFixInit.sh", "#!/bin/sh\n", "echo boot"),
    ("postFixInit.sh", "", "echo boot\n"),
    ("preInit.sh", "#!/bin/sh\n/firmadyne/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null\n",
     "echo boot\nexec /sbin/init\n"),
    ("preInit.sh", "#!/bin/sh\nmount -t devpts devpts /dev/pts\n", "exec /sbin/init\n"),
    ("preInit.sh", "#!/bin/sh\n", "exec /sbin/init\nmount -t devtmpfs none /dev\n"),
])
def test_arm_console_placement_and_idempotency(tmp_path, script, before, after):
    """Insert a single console hook at a reachable point in the selected script."""
    directory = tmp_path / "firmadyne"
    directory.mkdir()
    assert not live.prepare_arm_hvc0_console(tmp_path)
    pre = directory / "preInit.sh"
    pre.write_text("exec /sbin/init\n")
    target = directory / script
    target.write_text(before + after)
    assert live.prepare_arm_hvc0_console(tmp_path)
    text = target.read_text()
    marker = "# --- V3_ARM_HVC0_CONSOLE ---"
    assert text.count(marker) == 1
    assert text.startswith(before + marker)
    assert text.endswith("fi\n" + after)
    create = "[ -c /dev/hvc0 ] || /firmadyne/busybox mknod /dev/hvc0 c 229 0 2>/dev/null || true"
    assert text.index(create) < text.index("if [ -c /dev/hvc0 ]") < text.index("mkdir /dev/.v3-hvc0")
    assert text.count("/firmadyne/sh </dev/hvc0 >/dev/hvc0 2>&1") == 1
    assert "/firmadyne/busybox sleep 1" in text
    assert not live.prepare_arm_hvc0_console(tmp_path)
    assert target.read_text() == text
    if target != pre:
        assert pre.read_text() == "exec /sbin/init\n"
    subprocess.run(["/bin/sh", "-n", str(target)], check=True)


def test_arm_console_starts_once_per_boot_after_unclean_shutdown(tmp_path):
    """Race two init hooks per boot and leave the winning lock on persistent /dev."""
    (tmp_path / ".v3-hvc0").mkdir()  # Legacy lock left by a killed guest.
    block = (live._HVC0_BLOCK.replace("/dev/hvc0", "/dev/null")
             .replace("/dev/.v3-hvc0", "./.v3-hvc0")
             .replace("/proc/sys/kernel/random/boot_id", "boot_id")
             .replace("/firmadyne/busybox ", "")
             .replace("/firmadyne/sh </dev/null >/dev/null 2>&1",
                      "echo started; trap - 0; exit 0"))
    for boot_id in (None, "first", "second"):
        if boot_id is not None:
            (tmp_path / "boot_id").write_text(boot_id + "\n")
        result = subprocess.run(["/bin/sh", "-c", block * 2 + "wait\n"], cwd=tmp_path,
                                capture_output=True, text=True, check=True, timeout=5)
        assert result.stdout.splitlines() == ["started"]


def test_arm_redeploy_discards_rollback_guest_writes(tmp_path, config, monkeypatch):
    """Persist every guest file between mounts, including unrelated boot writes."""
    config = replace(config, arch=ARM32LE)
    config.image_path.write_text(json.dumps({
        "bin/program": "original", "firmadyne/preInit.sh": "exec /sbin/init\n",
        "etc/settings": "factory",
    }))
    manager = live._LiveImages(config, tmp_path / "box", mount_backend="libguestfs")

    @contextmanager
    def mount(image, *, read_only):
        with tempfile.TemporaryDirectory(dir=tmp_path) as directory:
            root = Path(directory)
            for name, content in json.loads(image.read_text()).items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            yield root
            if not read_only:
                image.write_text(json.dumps({
                    str(path.relative_to(root)): path.read_text()
                    for path in root.rglob("*") if path.is_file()
                }))

    monkeypatch.setattr(manager, "_mount", mount)
    monkeypatch.setattr(disk, "_copy_disk", shutil.copyfile)
    manager.initialize()
    candidate = tmp_path / "candidate"
    candidate.write_text("patched")
    manager.replace_target_in_image("bin/program", candidate)
    manager.rollback("bin/program")
    with manager.mount_work_image(read_only=False) as root:
        lock = root / "dev/.v3-hvc0"
        lock.mkdir(parents=True)
        (lock / "pid").write_text("42")
        (root / "etc/settings").write_text("dirty")
        (root / "firmadyne/preInit.sh").unlink()

    assert manager.replace_target_in_image("bin/program", candidate) == sha(candidate)
    with manager.mount_work_image() as root:
        assert not (root / "dev/.v3-hvc0").exists()
        assert (root / "etc/settings").read_text() == "factory"
        assert live._HVC0_BLOCK in (root / "firmadyne/preInit.sh").read_text()
        assert (root / "firmadyne/network_type").read_text() == "normal\n"
        assert sha(root / "bin/program") == sha(candidate)
    assert sha(manager.base) == manager.base_sha256 == sha(config.image_path)


@pytest.mark.parametrize("wrapper", [True, False])
@pytest.mark.parametrize("arch", [ARM32LE, MIPS32LE])
def test_live_init_script_digest(tmp_path, config, arch, wrapper):
    """Verify the final script digest after all architecture-specific edits."""
    directory = tmp_path / "firmadyne"
    directory.mkdir()
    script = directory / ("postFixInit.sh" if wrapper else "preInit.sh")
    if wrapper:
        (directory / "wrapperInit.sh").touch()
        (directory / "agent_fixes.sh").touch()
        script.write_text("# --- RESTART_WEB_SERVICE ---\n")
    else:
        script.write_text("exec /sbin/init\n")
    manager = live._LiveImages(replace(config, arch=arch), tmp_path / "box", mount_backend="libguestfs")
    assert manager.prepare_guest_image(tmp_path) is wrapper
    assert manager.has_postfix_done is wrapper
    text = script.read_text()
    assert ("V3_ARM_HVC0_CONSOLE" in text) is (arch == ARM32LE)
    assert ("killall mini_httpd" in text) is wrapper
    key = f"firmadyne/{script.name}"
    if wrapper or arch == ARM32LE:
        assert manager._prepared_digests[key] == sha(script)
    else:
        assert key not in manager._prepared_digests


@pytest.fixture
def fake_network(monkeypatch):
    ip = Mock()
    monkeypatch.setattr(live, "_ip", ip)
    monkeypatch.setattr(live.PrivateNetnsTap, "_identity_on_disk", lambda self: (3, 7))
    return ip


def test_private_network_lifecycle(config, fake_network):
    with live.PrivateNetnsTap(config) as network:
        assert re.fullmatch(r"v3_[0-9a-f]{8}", network.ns)
        assert re.fullmatch(r"tap_[0-9a-f]{8}", network.tap_name)
        calls = [call.args for call in fake_network.call_args_list]
        assert calls[0] == ("netns", "add", network.ns)
        assert all(cmd[:2] == ("-n", network.ns) for cmd in calls[1:])
        assert "192.0.2.2/24" in calls[3]
    network.close()
    assert fake_network.call_count == 6
    fake_network.assert_called_with("netns", "del", network.ns)


def test_network_ownership(config, fake_network, monkeypatch):
    network = live.PrivateNetnsTap(config)
    fake_network.side_effect = OSError("collision")
    with pytest.raises(OSError):
        network.create()
    network.close()
    assert fake_network.call_count == 1
    fake_network.side_effect = [None, None, OSError("no tap"), None]
    with pytest.raises(OSError):
        network.create()
    fake_network.assert_called_with("netns", "del", network.ns)
    fake_network.side_effect = None
    network.create()
    monkeypatch.setattr(network, "_identity_on_disk", lambda: (5, 6))
    with pytest.raises(RuntimeError):
        network.close()
    assert fake_network.call_args.args[-1] == "up"


@pytest.fixture
def local_worker(monkeypatch):
    run = subprocess.run
    monkeypatch.setattr(os, "geteuid", lambda: 1001)

    @contextmanager
    def worker(*, udp=False, error=None):
        client, server = socket.socketpair(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        with client, server:
            # Run the actual worker and http.client parser with an already connected
            # descriptor. This test needs neither bind privileges nor host routes.
            def execute(cmd, **kwargs):
                assert cmd[:6] == ["sudo", "-n", "ip", "netns", "exec", NS]
                assert cmd[6] == "setpriv" and "--no-new-privs" in cmd
                assert not kwargs.get("shell")
                assert json.loads(kwargs["input"])["host"] == "192.0.2.1"
                prefix = f"""import socket, http.client
class Connected(socket.socket):
    def connect(self, peer):
        pass
paired = Connected(fileno={client.fileno()})
def connect_http(self):
    self.sock = paired
    paired.settimeout(self.timeout)
http.client.HTTPConnection.connect = connect_http
socket.socket = lambda *args: paired
"""
                if error:
                    prefix += f"def fail(self): raise {error.__name__}()\n"
                    prefix += "http.client.HTTPConnection.connect = fail\n"
                args = cmd[cmd.index(sys.executable):]
                args[-1] = prefix + args[-1]
                return run(args, pass_fds=(client.fileno(),), **kwargs)

            monkeypatch.setattr(subprocess, "run", execute)
            server.settimeout(3)
            yield server

    return worker


@pytest.mark.parametrize("status,receive", [(200, "complete"), (499, "complete"),
                                           (503, "upstream_error"), (None, "eof_empty"),
                                           (None, "reset"), (None, "timeout"),
                                           (None, "connect_error")])
def test_http_worker(local_worker, status, receive):
    error = {"reset": ConnectionResetError, "connect_error": ConnectionRefusedError}.get(receive)
    with local_worker(error=error) as server:
        if status:
            server.sendall(f"HTTP/1.1 {status} Result\r\nContent-Length: 2\r\n\r\nok".encode())
        if receive == "eof_empty":
            server.shutdown(socket.SHUT_WR)
        result = live.deliver_http_in_netns(
            NS, "192.0.2.1", "POST", "/check", headers={"X-Test": "data"},
            body=b"a\x00b", timeout_seconds=0.15 if receive == "timeout" else 2)
        if not error:
            data = b""
            while not data.endswith(b"a\x00b"):
                data += server.recv(4096)
            assert b"POST /check" in data and b"X-Test: data" in data
    assert result.protocol == "http" and result.http_status == status
    assert result.receive == receive and result.timed_out == (receive == "timeout")
    assert result.transport_ok == bool(status)
    if status:
        assert result.body_text == "ok" and result.body_bytes == 2
    with pytest.raises(FrozenInstanceError):
        result.path = "/changed"


def test_udp_worker(local_worker):
    with local_worker(udp=True) as server:
        server.send(b"ack")
        result = live.deliver_udp_in_netns(NS, "192.0.2.1", 1900, bytes(range(256)))
        assert server.recv(4096) == bytes(range(256))
    assert result.protocol == "udp" and result.http_status is None
    assert result.transport_ok and result.body_text == "ack"
    with pytest.raises(ValueError):
        live.deliver_udp_in_netns("default", "192.0.2.1", 80, b"")


@contextmanager
def serial_server(replies):
    """Read one heredoc per Unix socket, without waiting for a client EOF."""
    requests = []
    pairs = [socket.socketpair() for _ in replies]

    def respond():
        for (_, conn), reply in zip(pairs, replies):
            with conn:
                conn.settimeout(2)
                with conn.makefile("rb") as stream:
                    if reply is None:
                        # Stay stuck until the client aborts, even mid-line.
                        interrupted = stream.read()
                        assert interrupted.endswith(b"\x03\n")
                        requests.append(interrupted)
                        continue
                    header = stream.readline()
                    delimiter = re.search(rb"<<'([^']+)'\n$", header)[1]
                    lines = [header]
                    while lines[-1] != delimiter + b"\n":
                        line = stream.readline()
                        assert line, "EOF before heredoc delimiter"
                        lines.append(line)
                request = b"".join(lines)
                requests.append(request)
                tag = re.search(rb'echo "__V3S1B""_([a-f0-9]{32})__"', request)[1]
                assert b'echo "__V3S1E""_' + tag + b'__"' in request
                begin, end = (b"__V3S1" + part + b"_" + tag + b"__" for part in (b"B", b"E"))
                assert begin not in request and end not in request
                conn.sendall(b"# " + b"> ".join(lines))
                if callable(reply):
                    conn.sendall(reply(request))
                    continue
                conn.sendall(b"\r\n" + begin[:6])
                conn.sendall(begin[6:] + b"\r\n" + reply.encode() + b"\r\n" + end + b"\r\n# ")

    clients = iter(pair[0] for pair in pairs)
    with tempfile.TemporaryDirectory() as folder, pytest.MonkeyPatch.context() as mp:
        path = Path(folder) / "serial1.sock"
        mp.setattr(socket.socket, "connect", lambda self, name: None)
        mp.setattr(socket, "socket", lambda family, kind: next(clients))
        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(respond)
            try:
                yield live.Serial1Telemetry(path), requests
                task.result()
            finally:
                for pair in pairs:
                    for sock in pair:
                        sock.close()


def test_serial_read_only_collectors():
    dump = ("__V3_NVRAM_BEGIN__\nMOUNT_TYPE:tmpfs\nSECTION:NVRAM\n"
            f"KEY:example:123:sha256:{SHA}\nSECTION:OVERRIDE\nKEY\tsecond\t5\tmd5\t{MD5}\n"
            "__V3_NVRAM_END__")
    with serial_server([dump, "PRESENT:0", "ABSENT", f"sha256:{SHA}", f"md5:{MD5}",
                        "ALIVE", "ABSENT", "sha256:bad"]) as (serial, requests):
        snap = serial.snapshot_nvram()
        assert isinstance(snap, NvramSnapshot) and snap.complete and snap.is_volatile_tmpfs
        assert snap.keys["example"].digest == SHA and snap.override_keys["second"].digest == MD5
        markers = serial.check_markers(["/tmp/example", "/var/run/flag"])
        assert markers.complete and markers.any_present
        assert markers.markers["/tmp/example"] == {"present": True, "size": 0}
        assert markers.markers["/var/run/flag"] == {"present": False, "size": None}
        assert serial.measure_file_digest("/usr/bin/service") == ("sha256", SHA)
        assert serial.measure_file_digest("/usr/bin/service") == ("md5", MD5)
        assert serial.check_process_alive("service") is True
        assert serial.check_process_alive("service") is False
        assert serial.measure_file_digest("/bin/program") is None
    assert b"/proc/mounts" in requests[0] and b"wc -c" in requests[0]
    assert b"sha256sum" in requests[0] and b"cat " not in requests[0]
    for request in requests:
        assert b'[ -x /firmadyne/busybox ] && BB=/firmadyne/busybox' in request
        assert not any(tool in request for tool in (b"command -v", b"awk", b"ps -o comm"))
        assert request.isascii() and max(map(len, request.splitlines())) <= 72
        subprocess.run(["/bin/sh", "-n"], input=request, check=True)
    assert {name for name in dir(serial) if not name.startswith("_")} == {
        "snapshot_nvram", "check_markers", "clear_markers", "check_process_alive", "measure_file_digest"}


def test_clear_markers_validates_entire_batch_before_unlink(tmp_path, monkeypatch):
    serial = live.Serial1Telemetry(tmp_path / "serial1.sock")
    frame = Mock()
    monkeypatch.setattr(telemetry, "_frame", frame)
    hit = "/tmp/.v3_h_12345678_00001000"
    for bad in ("/etc/passwd", "/var/run/flag", "/htdocs/flag", "/tmp/unrelated",
                "/tmp/../flag", "/tmp/sub/" + Path(hit).name, hit + ";id", hit + "*"):
        with pytest.raises(ValueError):
            serial.clear_markers([hit, bad])
    for invalid in (hit, [hit] * 65):
        with pytest.raises(ValueError):
            serial.clear_markers(invalid)
    frame.assert_not_called()


def test_live_clear_markers_unlinks_only_named_entries(tmp_path, limited_shell):
    hit = "/tmp/.v3_h_12345678_00001000"
    allow = "/tmp/.v3_a_12345678_00001000"
    other = tmp_path / "other"
    other.touch()
    marker = tmp_path / Path(hit).name
    marker.symlink_to(other)
    session = object.__new__(live.FirmAELiveSession)
    with serial_server([limited_shell] * 2) as (serial, requests):
        session.telemetry = serial
        session.clear_markers([hit, allow, hit])
    assert not marker.is_symlink() and other.exists()
    for request, path in zip(requests, (hit, allow), strict=True):
        assert f'f="{path}"'.encode() in request
        assert b'$BB rm -f "$f" && echo CLEARED' in request


@pytest.mark.parametrize("reply", [None, "", "CLEARED\nFAILED"])
def test_clear_markers_requires_acknowledgement(tmp_path, monkeypatch, reply):
    monkeypatch.setattr(telemetry, "_frame", Mock(return_value=reply))
    with pytest.raises(OSError, match="not confirmed"):
        live.Serial1Telemetry(tmp_path / "serial1.sock").clear_markers(["/tmp/.v3_h_12345678_00001000"])


@pytest.fixture
def serial_clock(monkeypatch):
    """Advance only the telemetry clock when a retry sleeps."""
    clock = Mock()
    clock.monotonic.return_value = 0.0

    def advance(seconds):
        clock.monotonic.return_value += seconds

    clock.sleep.side_effect = advance
    monkeypatch.setattr(telemetry, "time", clock)
    return clock


@pytest.mark.parametrize("first", [None, "__V3_NVRAM_BEGIN__\nSECTION:NVRAM"])
def test_nvram_retries_cold_console(monkeypatch, serial_clock, tmp_path, first):
    """Both missing and truncated frames can recover on the second request."""
    dump = "__V3_NVRAM_BEGIN__\nSECTION:NVRAM\nSECTION:OVERRIDE\n__V3_NVRAM_END__"
    frame = Mock(side_effect=[first, dump])
    monkeypatch.setattr(telemetry, "_frame", frame)
    snapshot = live.Serial1Telemetry(tmp_path / "serial1.sock").snapshot_nvram()
    assert snapshot.available and snapshot.complete
    assert frame.call_count == 2
    serial_clock.sleep.assert_called_once_with(0.5)


@pytest.mark.parametrize("algorithm", ["sha256", "md5"])
@pytest.mark.parametrize("section", ["NVRAM", "OVERRIDE"])
def test_nvram_retries_torn_reads(monkeypatch, serial_clock, tmp_path, algorithm, section):
    empty = hashlib.new(algorithm, b"").hexdigest()
    nonempty = hashlib.new(algorithm, b"x").hexdigest()

    def dump(size, digest):
        frame = "__V3_NVRAM_BEGIN__\nSECTION:NVRAM\nSECTION:OVERRIDE\n__V3_NVRAM_END__"
        header = f"SECTION:{section}"
        return frame.replace(header, f"{header}\nKEY:sample:{size}:{algorithm}:{digest}")

    frame = Mock(side_effect=[dump(0, nonempty), dump(1, empty), dump(0, empty)])
    monkeypatch.setattr(telemetry, "_frame", frame)
    snapshot = live.Serial1Telemetry(tmp_path / "serial1.sock").snapshot_nvram()
    assert frame.call_count == 3 and snapshot.complete
    assert (snapshot.keys or snapshot.override_keys)["sample"].digest == empty


def test_nvram_retries_share_deadline(monkeypatch, serial_clock, tmp_path):
    """A stalled console gets three bounded attempts within one timeout."""
    deadlines = []

    def stall(path, script, deadline):
        deadlines.append(deadline)
        serial_clock.monotonic.return_value = deadline
        return None

    monkeypatch.setattr(telemetry, "_frame", stall)
    snapshot = live.Serial1Telemetry(tmp_path / "serial1.sock").snapshot_nvram(timeout=30)
    assert not snapshot.available and not snapshot.complete
    assert deadlines == [10, 20.25, 30]
    assert serial_clock.sleep.call_args_list == [call(0.5), call(0.5)]


def test_marker_retries_per_path(monkeypatch, serial_clock, tmp_path):
    """Retry missing frames independently, keeping valid absence observations."""
    paths = ["/htdocs/site/flag", "/boaroot/flag", "/www/flag"]
    frame = Mock(side_effect=[None, "PRESENT:4", None, "ABSENT", "ABSENT"])
    monkeypatch.setattr(telemetry, "_frame", frame)
    result = live.Serial1Telemetry(tmp_path / "serial1.sock").check_markers(paths)
    assert result.available and result.complete and result.any_present
    assert result.markers[paths[0]] == {"present": True, "size": 4}
    assert not result.markers[paths[1]]["present"] and not result.markers[paths[2]]["present"]
    assert serial_clock.sleep.call_args_list == [call(0.3), call(0.3)]
    assert [c.args[2] for c in frame.call_args_list] == pytest.approx([5, 10, 5.15, 10, 5.3])


@pytest.mark.parametrize("path", [
    "/etc/passwd", "/bin/sh", "/usr/share/flag", "/htdocs/../etc/passwd",
    "/boaroot//flag", "/www/./flag", "/htdocs/flag;id", "/www2/flag",
])
def test_marker_rejects_unsafe_paths(tmp_path, path):
    """Only clean paths under the exact marker roots are eligible."""
    with pytest.raises(ValueError, match="Invalid guest path"):
        live.Serial1Telemetry(tmp_path / "serial1.sock").check_markers([path])


@pytest.mark.parametrize("algorithm,wc", [("sha256", False), ("md5", True)])
def test_nvram_batch_joins_by_path(algorithm, wc):
    names = ["total", ".hidden", "wl0:1_ssid"] + [f"key{i}" for i in range(80)]
    digests = [hashlib.new(algorithm, bytes(i)).hexdigest() for i in range(len(names))]
    hashes = [f"{digest}  /firmadyne/libnvram/{key}" for digest, key in zip(digests, names)]
    sizes = [f"{i:7d} /firmadyne/libnvram/{key}" for i, key in enumerate(names)]
    if wc:
        hashes.append(f"ALG:{algorithm}")
        sizes.insert(0, f"   {sum(range(len(names)))} total")
    else:
        hashes.insert(0, f"ALG:{algorithm}")
    dump = "\n".join([
        "__V3_NVRAM_BEGIN__", "MOUNT_TYPE:tmpfs", "SECTION:NVRAM", *hashes, *reversed(sizes),
        "SECTION:OVERRIDE", f"{MD5}  /firmadyne/libnvram.override/total", "ALG:md5",
        "17 /firmadyne/libnvram.override/total", "__V3_NVRAM_END__",
    ])
    with serial_server([dump]) as (serial, requests):
        snapshot = serial.snapshot_nvram()
    assert len(requests) == 1
    assert requests[0].count(b'sha256sum "$@"') == requests[0].count(b'md5sum "$@"') == 1
    assert snapshot.complete and snapshot.is_volatile_tmpfs and set(snapshot.keys) == set(names)
    for i, key in enumerate(names):
        assert snapshot.keys[key].to_dict() == {
            "size": i, "digest_alg": algorithm, "digest": digests[i],
        }
    assert snapshot.override_keys["total"].size == 17


@pytest.mark.parametrize("rows", [
    f"{SHA}  /firmadyne/libnvram/key\nALG:sha256",
    "ALG:sha256\n1 /firmadyne/libnvram/key",
    f"{SHA}  /firmadyne/libnvram/key\nALG:sha256\n1 /firmadyne/libnvram/other",
    f"{SHA}  /firmadyne/libnvram/key\nALG:sha256\n1 /firmadyne/libnvram.override/key",
    f"{SHA}  /firmadyne/libnvram/../x\nALG:sha256\n1 /firmadyne/libnvram/../x",
    f"{SHA}  /firmadyne/libnvram/key\nALG:sha256\n1 /firmadyne/libnvram/key\n1 /firmadyne/libnvram/key",
    f"COUNT:2\n{SHA}  /firmadyne/libnvram/key\nALG:sha256\n1 /firmadyne/libnvram/key",
    f"{SHA}  /firmadyne/libnvram/key\nALG:md5\n1 /firmadyne/libnvram/key",
    f"KEY:../x:1:sha256:{SHA}",
    "INVALID",
])
def test_nvram_rejects_partial_or_malformed_batches(rows, serial_clock):
    dump = f"__V3_NVRAM_BEGIN__\nSECTION:NVRAM\n{rows}\nSECTION:OVERRIDE\n__V3_NVRAM_END__"
    with serial_server([dump] * 3) as (serial, _):
        snapshot = serial.snapshot_nvram()
    assert not snapshot.available and not snapshot.complete
    assert not snapshot.keys and not snapshot.override_keys


@pytest.mark.parametrize("shell", ["/bin/sh", "/bin/dash"] if Path("/bin/dash").exists() else ["/bin/sh"])
def test_stripped_guest_collectors(tmp_path, monkeypatch, shell):
    """Execute the probes with an empty PATH and only the simulated guest applets."""
    busybox = tmp_path / "busybox"
    busybox.write_text(f"""#!/bin/sh
echo "$1" >> applets
case "$1" in
    sha256sum|wc) exit 1 ;;
    md5sum)
        shift
        [ ! -e fail-read ] || exit 1
        [ "$#" -gt 0 ] || echo '{MD5}  -'
        for f do echo "{MD5}  $f"; done ;;
    stat)
        [ "$2" = -c ] || exit 1
        format=$3
        shift 3
        for f do
            [ "$format" = %s ] && echo 5 || echo "5 $f"
        done ;;
    pidof) [ "$2" = bypid ] ;;
    tr) shift; exec /usr/bin/tr "$@" ;;
    *) exit 127 ;;
esac
""")
    busybox.chmod(0o700)
    nvram = tmp_path / "libnvram"
    nvram.mkdir()
    (tmp_path / "marker").write_bytes(b"value")
    proc = tmp_path / "proc" / "42"
    proc.mkdir(parents=True)
    (proc.parent / "mounts").write_text("tmpfs ./libnvram tmpfs rw 0 0\n")
    (proc / "comm").write_text("bycomm\n")
    (proc / "cmdline").write_bytes(b"/bin/bycmdline\0argument\0")

    def run(_path, script, _deadline):
        script = script.replace("/firmadyne/", "./").replace("/tmp/", "./").replace("/proc/", "./proc/")
        # As on serial1, a failed collector exits its subshell before the outer frame ends.
        result = subprocess.run([shell, "-c", f"( {script} ); :"], env={"PATH": "/nonexistent"},
                                cwd=tmp_path, capture_output=True, text=True, check=True)
        return result.stdout.rstrip("\n").replace("./libnvram", "/firmadyne/libnvram")

    monkeypatch.setattr(telemetry, "_frame", run)
    serial = live.Serial1Telemetry(tmp_path / "serial1.sock")
    overrides = tmp_path / "libnvram.override"
    overrides.mkdir()
    empty = serial.snapshot_nvram()
    assert empty.complete and not empty.keys and not empty.override_keys
    assert not (tmp_path / "applets").exists()
    overrides.rmdir()
    key = "wl0:1_ssid"
    names = [key, "a+b@c=d"] + [f"setting{i}" for i in range(498)]
    for name in names:
        (nvram / name).write_bytes(b"value")
    snapshot = serial.snapshot_nvram()
    assert snapshot.complete and snapshot.is_volatile_tmpfs
    assert set(snapshot.keys) == set(names)
    assert snapshot.keys[key].to_dict() == {"size": 5, "digest_alg": "md5", "digest": MD5}
    assert (tmp_path / "applets").read_text().splitlines() == ["stat", "sha256sum", "md5sum", "stat"]
    (tmp_path / "fail-read").touch()
    assert not serial.snapshot_nvram().available
    (tmp_path / "fail-read").unlink()
    (nvram / "invalid\tkey\n").touch()
    assert not serial.snapshot_nvram().available
    assert serial.measure_file_digest("/tmp/marker") == ("md5", MD5)
    assert serial.check_markers(["/tmp/marker"]).markers["/tmp/marker"]["size"] == 5
    assert serial.check_process_alive("bypid") is True
    assert serial.check_process_alive("bycomm") is True
    assert serial.check_process_alive("bycmdline") is True
    assert serial.check_process_alive("argument") is False
    assert {"sha256sum", "md5sum", "wc", "stat", "pidof"} <= set(
        (tmp_path / "applets").read_text().splitlines())
    busybox.unlink()
    assert serial.check_process_alive("bycomm") is True
    assert serial.check_process_alive("missing") is False
    (proc / "comm").unlink()
    (proc / "cmdline").unlink()
    assert serial.check_process_alive("missing") is None


@pytest.mark.parametrize("bad", ["..", "../etc/passwd", "name;id", "name s", "'a'", '"a"', "$a",
                                 "a|b", "a\n", "a&&b", "a*", "`id`", "a(b)"])
def test_serial_rejects_unsafe_fields(tmp_path, bad):
    serial = live.Serial1Telemetry(tmp_path / "missing")
    with pytest.raises(ValueError):
        serial.check_markers(["/tmp/" + bad])
    with pytest.raises(ValueError):
        serial.measure_file_digest("/usr/bin/" + bad)
    with pytest.raises(ValueError):
        serial.check_process_alive(bad)


def test_missing_telemetry(tmp_path):
    serial = live.Serial1Telemetry(tmp_path / "missing")
    with pytest.raises(ValueError):
        serial.check_markers(["/etc/file"])
    assert not serial.snapshot_nvram().available
    assert serial.measure_file_digest("/usr/bin/service") is None
    assert serial.check_process_alive("service") is None


def test_serial_pacing_fits_shared_marker_deadline(monkeypatch):
    pauses = []
    monkeypatch.setattr(telemetry.time, "sleep", pauses.append)
    with serial_server(["ABSENT"]) as (serial, requests):
        assert serial.check_markers(["/tmp/" + "m" * 235]).complete
    # One pause between FIFO-sized writes. All 64 paths share ten seconds.
    assert len(requests[0]) <= 16 * (len(pauses) + 1)
    assert all(pause > 0 for pause in pauses)
    assert 64 * sum(pauses) < 10


@pytest.mark.parametrize("timeout", [0.05, 0.5])
def test_serial_timeout_interrupts_guest_before_next_probe(timeout):
    with serial_server([None, "PRESENT:5"]) as (serial, requests):
        obs = serial.check_markers(["/var/run/ok"], timeout=timeout)
        retry = serial.check_markers(["/var/run/ok"])
    assert not obs.available and not obs.complete and not obs.markers
    assert requests[0].endswith(b"\x03\n")
    assert retry.complete and retry.any_present


def test_live_registration():
    report = runtime.capability_report("firmae-live")
    assert runtime.validate_capability_report(report) == runtime.FIRMAE_LIVE
    assert runtime.is_authoritative("firmae-live") and not runtime.is_authoritative("firmae-authoritative")
    assert runtime.RUNTIME_ARCHITECTURE_BINDINGS["firmae-live"] == (MIPS32BE, MIPS32LE, ARM32LE)
    assert runtime.RUNTIME_PROTOCOL_BINDINGS["firmae-live"] == (
        runtime.HTTP_ASCII_GET_HEAD_PORT80, runtime.HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        runtime.HTTP_ASCII_HNAP_SOAPACTION_PORT80, runtime.HTTP_ASCII_HNAP_SESSION_PORT80,
        runtime.HTTP_ASCII_SOAP_MULTI_PORT, runtime.UDP_ASCII_SSDP_MSEARCH_PORT1900)
    report["capabilities"]["deliver_raw_tcp"] = True
    with pytest.raises(RepairError):
        runtime.validate_capability_report(report)


@pytest.fixture
def guest(config, monkeypatch, tmp_path, fake_network):
    """Keep the real disk transaction and emulate only image mounts and QEMU."""
    root = tmp_path / "guest"
    (root / "firmadyne").mkdir(parents=True)
    (root / "bin").mkdir()
    target = root / "bin" / "program"
    written = []

    @contextmanager
    def mount(self, image, *, read_only):
        assert image != config.image_path and (read_only or image != self.base)
        target.write_bytes(image.read_bytes())
        target.chmod(0o755)
        yield root
        if not read_only:
            written.append(image.name)
            image.write_bytes(target.read_bytes())

    monkeypatch.setattr(disk.SandboxImageManager, "_mount", mount)
    monkeypatch.setattr(disk, "_copy_disk", shutil.copyfile)
    child = Mock()
    child.poll.return_value = None
    launch = Mock(return_value=child)
    monkeypatch.setattr(subprocess, "Popen", launch)
    probe = HttpObservation("GET", "/", 80, 200, 2, "ok", {}, "complete", True, False, 2, "http")
    monkeypatch.setattr(live, "deliver_http_in_netns", Mock(return_value=probe))
    with tempfile.TemporaryDirectory(dir="/tmp") as temp:
        session = live.FirmAELiveSession(config, Path(temp) / "box", mount_backend="libguestfs",
                                        cleanup=True)
        try:
            yield session, root, launch
        finally:
            session.close()
        assert all(name == "staged.img" for name in written)
        assert config.image_path.read_bytes() == b"original"


@pytest.fixture
def boot_session(guest, monkeypatch, serial_clock):
    session, _, _ = guest
    session._images().has_postfix_done = True
    monkeypatch.setattr(live, "time", serial_clock)
    monkeypatch.setattr(session, "_peer", Mock(return_value=(NS, "192.0.2.1")))
    monkeypatch.setattr(session.telemetry, "check_markers", Mock())
    return session


@pytest.mark.parametrize("staged", [False, True])
def test_http_ready_without_postfix_probes_immediately(guest, monkeypatch, staged):
    session, _, _ = guest
    if staged:
        session._images()
    monkeypatch.setattr(session, "_peer", Mock(return_value=(NS, "192.0.2.1")))
    monkeypatch.setattr(session.telemetry, "check_markers", Mock())
    assert session.wait_for_http_ready() is live.deliver_http_in_netns.return_value
    session.telemetry.check_markers.assert_not_called()


def test_legacy_http_requires_status(boot_session):
    http = live.deliver_http_in_netns
    http.return_value = replace(http.return_value, http_status=None)
    _, healthy = boot_session._probe_http(boot_session.ReadinessSpec(), 1)
    assert not healthy


def test_http_ready_waits_for_postfix_then_complete_response(boot_session, serial_clock):
    """An early HTTP listener and a partial response cannot satisfy readiness."""
    marker = "/tmp/.v3_postfix_done"
    check = boot_session.telemetry.check_markers
    check.side_effect = [
        MarkerObservation(True, True, False, {marker: {"present": False, "size": None}}),
        MarkerObservation(True, True, True, {marker: {"present": True, "size": 0}}),
    ]
    http = live.deliver_http_in_netns
    ready = http.return_value
    http.side_effect = [replace(ready, receive="partial"), ready]
    events = Mock()
    events.attach_mock(check, "marker")
    events.attach_mock(http, "http")
    assert boot_session.wait_for_http_ready(timeout_seconds=10) is ready
    assert [entry[0] for entry in events.mock_calls] == ["marker", "marker", "http", "http"]
    assert check.call_args_list == [call((marker,), timeout=5.0), call((marker,), timeout=4.5)]
    assert serial_clock.monotonic() == 4


@pytest.mark.parametrize("timeout, cap", [(10, 6.5), (300, 150.0)])
def test_http_ready_postfix_timeout_falls_back(boot_session, serial_clock, timeout, cap):
    """Reserve time for HTTP even if the serial console never becomes available."""
    boot_session.telemetry.check_markers.return_value = MarkerObservation(False, False, False, {})
    ready = boot_session.wait_for_http_ready(timeout_seconds=timeout, poll_interval=4)
    assert serial_clock.monotonic() == cap
    assert ready is live.deliver_http_in_netns.return_value
    assert live.deliver_http_in_netns.call_args.kwargs["timeout_seconds"] == min(5, timeout - cap)


def test_http_ready_stops_if_guest_exits_during_postfix(boot_session):
    boot_session._peer.side_effect = RuntimeError("Guest emulator is not running")
    with pytest.raises(RuntimeError, match="not running"):
        boot_session.wait_for_http_ready()
    boot_session.telemetry.check_markers.assert_not_called()
    live.deliver_http_in_netns.assert_not_called()


def test_extract_bounds_and_symlinks(guest, tmp_path):
    session, root, _ = guest
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "hidden.js").write_bytes(b"hidden")
    (root / "htdocs").symlink_to(outside)
    web = root / "www"
    web.mkdir()
    (web / "link.js").symlink_to(outside / "hidden.js")
    (web / "folder").symlink_to(outside)
    (web / "big.js").write_bytes(b"a" * 33)
    (web / "index.html").write_bytes(b"x" * 32)
    (web / "ui.css").touch()
    (web / "data.bin").touch()
    (web / "settings.conf").touch()
    output = tmp_path / "extract"
    result = session.extract_target_and_webroot("bin/program", output, max_file_bytes=32)
    assert Path(result["target"]).read_bytes() == b"original"
    assert result["web_files"] == ["www/index.html", "www/settings.conf", "www/ui.css"]
    assert not list(output.rglob("*.js"))
    assert not (output / "www" / "data.bin").exists()
    result = session.extract_target_and_webroot("bin/program", tmp_path / "few", max_web_files=1)
    assert result["web_file_count"] == 1
    with pytest.raises(RepairError):
        session.extract_target_and_webroot("www/link.js", tmp_path / "bad")
    with pytest.raises(ValueError):
        session.extract_target_and_webroot("../outside/hidden.js", tmp_path / "bad")
    trap = tmp_path / "trap"
    trap.mkdir()
    (trap / "bin").symlink_to(outside)
    with pytest.raises(RepairError):
        session.extract_target_and_webroot("bin/program", trap)
    assert not (outside / "program").exists()


@pytest.mark.parametrize("length", [103, 104])
def test_socket_path_byte_limit(config, length):
    prefix = Path("/tmp") / ("长" * 20)
    padding = length - len(os.fsencode(prefix / "serial1.sock")) - 1
    sandbox = prefix / ("x" * padding)
    session = live.FirmAELiveSession(config, sandbox)
    directory = session.serial1_sock.parent
    session.close()
    assert (directory == sandbox) == (length < 104)
    if directory != sandbox:
        assert not directory.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="QEMU requires an unprivileged account")
def test_deep_sandbox_socket_lifecycle(guest, tmp_path):
    short, _, launch = guest
    assert short.serial1_sock.parent == short.monitor_sock.parent == short.sandbox_dir
    sandbox = tmp_path / ("deep" * 30)
    session = live.FirmAELiveSession(short.config, sandbox, mount_backend="libguestfs")
    first = session.serial1_sock.parent
    try:
        assert first.parent == Path(tempfile.gettempdir())
        assert first.stat().st_mode & 0o777 == 0o700
        assert first.stat().st_uid == os.geteuid()
        session.start()
        assert session.serial_log.parent == sandbox
        for sock in (session.serial1_sock, session.monitor_sock):
            assert sock.parent == first and len(os.fsencode(sock)) < 104
            assert f"unix:{sock},server,nowait" in launch.call_args.args[0]
            sock.touch()
        session.stop()
        assert not first.exists() and sandbox.is_dir()
        session.start()
        second = session.serial1_sock.parent
        assert second.is_dir() and second != first
        assert session.telemetry._path == session.serial1_sock
    finally:
        session.close()
    assert not second.exists() and sandbox.is_dir()
    launch.side_effect = OSError("launch")
    with pytest.raises(OSError, match="launch"):
        session.start()
    assert not session.serial1_sock.parent.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="QEMU requires an unprivileged account")
def test_session_replacement_rollback_and_liveness(guest, tmp_path, fake_network, monkeypatch):
    session, root, launch = guest
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"patched")
    digest = Mock(side_effect=[("sha256", sha(candidate)),
                               ("md5", hashlib.md5(b"original", usedforsecurity=False).hexdigest())])
    monkeypatch.setattr(session.telemetry, "measure_file_digest", digest)
    monkeypatch.setattr(session.telemetry, "check_process_alive", Mock(return_value=True))
    with session:
        baseline = session.images.base_sha256
        network = session.network.ns
        cmd = launch.call_args.args[0]
        assert cmd[:6] == ["sudo", "-n", "ip", "netns", "exec", network]
        assert cmd.index("setpriv") < cmd.index("qemu-system-mips")
        assert session.sandbox_dir.stat().st_mode & 0o777 == 0o700
        with pytest.raises(RuntimeError), session.images.mount_work_image():
            pytest.fail("mounted a running disk")
        session.serial_log.write_text("boot SIGILL\n")
        offset = session.serial_offset()
        assert session.check_service_alive(process_name="service", serial_offset=offset).service_alive_after
        session.serial_log.write_text("boot SIGILL\nSIGBUS\n")
        evidence = session.check_service_alive(process_name="service", serial_offset=offset)
        assert evidence.serial_crash_signals == ("SIGBUS",) and not evidence.service_alive_after
        changed = session.replace_target_and_reboot("bin/program", candidate)
        assert changed["live_verified"] and changed["sha256"] == sha(candidate)
        assert session.network.ns != network
        restored = session.rollback_and_reboot("bin/program")
        assert restored["live_verified"] and restored["sha256"] == baseline
        assert sha(session.images.base) == baseline and sha(session.images.work) == baseline
        digest.assert_called_with("/bin/program")
    assert not session.sandbox_dir.exists()
    assert launch.return_value.terminate.call_count == launch.call_count == 3
    assert sum(c.args[1] == "del" for c in fake_network.call_args_list) == 3


@pytest.mark.skipif(os.geteuid() == 0, reason="QEMU requires an unprivileged account")
def test_failed_launch_and_digest_leave_no_running_guest(guest, fake_network, monkeypatch, tmp_path):
    session, _, launch = guest
    launch.side_effect = OSError("launch")
    with pytest.raises(OSError, match="launch"):
        session.start()
    assert fake_network.call_args.args[1] == "del"
    launch.side_effect = None
    with pytest.raises(TimeoutError):
        session.start(ready_timeout=0)
    assert session.network is None
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"new")
    monkeypatch.setattr(session.telemetry, "measure_file_digest", lambda path: ("sha256", SHA))
    with pytest.raises(OSError, match="Live guest digest"):
        session.replace_target_and_reboot("bin/program", candidate)
    assert session.network is None
    with session.images.reserve_disk():
        assert sha(session.images.work) == sha(candidate)
    assert not session.verify_live_target_digest("bin/program", MD5)


@pytest.fixture
def arm_guest(guest, monkeypatch):
    session, _, launch = guest
    session.config = replace(session.config, arch=ARM32LE)

    def start(*, wait_ready):
        assert not wait_ready
        session._process = launch.return_value

    monkeypatch.setattr(session, "start", start)
    monkeypatch.setattr(session, "wait_for_http_ready", Mock())
    measure = Mock()
    sleep = Mock()
    monkeypatch.setattr(session.telemetry, "measure_file_digest", measure)
    monkeypatch.setattr(live.time, "sleep", sleep)
    return session, launch.return_value, measure, sleep


def test_reboot_waits_for_arm_console(arm_guest):
    session, _, measure, sleep = arm_guest
    expected = sha(session.config.image_path)
    measure.side_effect = [None, ("sha256", expected)]

    result = session._reboot_verified("bin/program", expected, "/", 80, 120)

    assert result["live_verified"]
    assert measure.call_count == 2
    measure.assert_called_with("/bin/program", timeout=8.0)
    sleep.assert_called_once_with(2.0)


@pytest.mark.parametrize("mismatch", [("sha256", SHA), ("md5", MD5)])
def test_reboot_rejects_mismatch_immediately(arm_guest, mismatch):
    session, child, measure, sleep = arm_guest
    measure.return_value = mismatch
    with pytest.raises(OSError, match="Live guest digest"):
        session._reboot_verified("bin/program", sha(session.config.image_path), "/", 80, 120)
    measure.assert_called_once()
    sleep.assert_not_called()
    child.terminate.assert_called_once()


def test_reboot_stops_retrying_if_guest_exits(arm_guest):
    session, child, measure, sleep = arm_guest
    measure.return_value = None
    sleep.side_effect = lambda _: setattr(child.poll, "return_value", 1)
    with pytest.raises(OSError, match="Live guest digest"):
        session._reboot_verified("bin/program", sha(session.config.image_path), "/", 80, 120)
    sleep.assert_called_once_with(2.0)
    measure.assert_called_once()


def test_reboot_limits_final_digest_timeout(arm_guest, monkeypatch):
    session, _, measure, sleep = arm_guest
    now = 0.0

    def advance(seconds):
        nonlocal now
        now += seconds

    monkeypatch.setattr(live.time, "monotonic", lambda: now)
    sleep.side_effect = advance
    measure.side_effect = lambda path, timeout=5.0: advance(timeout)
    with pytest.raises(OSError, match="Live guest digest"):
        session._reboot_verified("bin/program", sha(session.config.image_path), "/", 80, 120)
    assert now == 30.0
    assert [call.kwargs["timeout"] for call in measure.call_args_list[1:]] == [8.0, 8.0, 3.0]


def test_preparation_readback_before_publish(guest, monkeypatch):
    session, _, _ = guest
    monkeypatch.setattr(disk.SandboxImageManager, "guest_digest", lambda *args: "corrupt")
    with pytest.raises(OSError, match="metadata digest"):
        session.extract_target_and_webroot("bin/program", Path("unused"))
    assert not session.images.work.exists()


def test_reading_root_owned_executable(monkeypatch, tmp_path, config):
    manager = disk.SandboxImageManager(config, tmp_path / "box", mount_backend="losetup")
    root = tmp_path / "guest"
    root.mkdir()
    program = root / "program"
    program.write_bytes(b"binary")
    program.chmod(0o751)
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(os, "access", lambda name, mode: False)
    commands = []

    def sudo(cmd, **kwargs):
        commands.append(cmd)
        assert cmd[:2] == ["sudo", "-n"] and cmd[-1] == str(program) and kwargs["check"]
        if cmd[2] == "head":
            assert cmd[3:-1] == ["-c", "6", "--"]
            kwargs["stdout"].write(program.read_bytes())
            return subprocess.CompletedProcess(cmd, 0)
        return subprocess.CompletedProcess(cmd, 0, sha(program) + "  " + str(program))

    monkeypatch.setattr(subprocess, "run", sudo)
    assert manager.guest_digest(root, "program") == sha(program)
    report = live._extract(root, "program", tmp_path / "output", 2, 12, manager.needs_sudo)
    assert report["target_sha256"] == sha(program)
    assert [cmd[2] for cmd in commands] == ["sha256sum", "head"]


@pytest.mark.parametrize("mount_types,expected", [
    (("tmpfs", "tmpfs"), "tmpfs"),
    (("tmpfs", "ext4"), "ext4"),
    ((), "unknown"),
])
def test_nvram_script_uses_last_matching_mount(tmp_path, mount_types, expected):
    (tmp_path / "libnvram").mkdir()
    mounts = "".join(f"none ./libnvram {kind} rw 0 0\n" for kind in mount_types)
    (tmp_path / "mounts").write_text(mounts + "none ./other tmpfs rw 0 0\n")
    script = telemetry._NVRAM.replace("/firmadyne/", "./").replace("/proc/mounts", "mounts")
    output = subprocess.run(["/bin/sh", "-c", script], cwd=tmp_path, check=True,
                            capture_output=True, text=True).stdout
    assert output.count("MOUNT_TYPE:") == int(bool(mount_types))
    snapshot = telemetry._parse_nvram(output)
    assert snapshot.complete and snapshot.mount_type == expected


@pytest.fixture(params=[("/bin/sh",)] + ([("busybox", "ash")] if shutil.which("busybox") else []))
def limited_shell(tmp_path, request):
    """Run complete wire requests with a 120-byte input limit and a local guest tree."""
    console = request.param
    busybox = tmp_path / "busybox"
    busybox.write_text("""#!/bin/sh
case "$1" in
    stat|pidof) exit 1 ;;
    sha256sum)
        if ! command -v sha256sum >/dev/null; then
            shift
            exec shasum -a 256 "$@"
        fi ;;
esac
exec "$@"
""")
    busybox.chmod(0o700)
    (tmp_path / "libnvram").mkdir()
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/mounts").write_text("tmpfs ./libnvram tmpfs rw 0 0\n")

    def respond(request):
        assert all(len(line) <= 120 for line in request.split(b"\n")), "console line truncated"
        script = (request.replace(b"/firmadyne/", b"./").replace(b"/tmp/", b"./")
                  .replace(b"/proc/", b"./proc/"))
        result = subprocess.run(console, input=script, cwd=tmp_path, check=True,
                                capture_output=True, timeout=2)
        assert not result.stderr
        return result.stdout.replace(b"./libnvram", b"/firmadyne/libnvram")

    return respond


@pytest.mark.parametrize("path_len,name_len,preferred", [(200, 120, False), (240, 128, True)])
def test_serial_short_lines_run_all_collectors(tmp_path, limited_shell, path_len, name_len, preferred):
    if preferred:
        shell = tmp_path / "sh"
        shell.write_text('#!/bin/sh\necho used >> shell.log\nexec /bin/sh\n')
        shell.chmod(0o700)
    path = "/tmp/" + "m" * (path_len - 5)
    name = "service" + "x" * (name_len - 7)
    (tmp_path / Path(path).name).write_bytes(b"value")
    (tmp_path / "libnvram/key").write_bytes(b"value")
    proc = tmp_path / "proc/42"
    proc.mkdir()
    (proc / "comm").write_text(name[:15] + "\n")
    (proc / "cmdline").write_bytes(b"/bin/" + name.encode() + b"\0arg\0")
    digest = hashlib.sha256(b"value").hexdigest()
    with serial_server([limited_shell] * 4) as (serial, requests):
        snapshot = serial.snapshot_nvram()
        measured = serial.measure_file_digest(path)
        alive = serial.check_process_alive(name)
        markers = serial.check_markers([path])
    for request in requests:
        assert request.isascii()
        assert all(len(line) <= 72 for line in request.split(b"\n"))
    assert snapshot.complete and snapshot.keys["key"].digest == digest
    assert measured == ("sha256", digest)
    assert alive is True
    assert markers.complete and markers.markers[path] == {"present": True, "size": 5}
    if preferred:
        assert (tmp_path / "shell.log").read_text().splitlines() == ["used"] * 4


def test_nvram_size_change_aborts_frame(tmp_path, limited_shell, serial_clock):
    (tmp_path / "libnvram/key").write_bytes(b"x")
    applets = tmp_path / "busybox"
    applets.write_text(applets.read_text().replace("sha256sum)", 'sha256sum) printf x >> "$2"'))
    with serial_server([limited_shell] * 3) as (serial, requests):
        snapshot = serial.snapshot_nvram()
    assert not snapshot.available and len(requests) == 3
    assert (tmp_path / "libnvram/key").read_bytes() == b"xxxx"


def test_fixed_nvram_script_does_not_emit_values(tmp_path, limited_shell):
    primary = tmp_path / "libnvram"
    overrides = tmp_path / "libnvram.override"
    overrides.mkdir()
    value = b"private fixture value"
    (primary / "setting").write_bytes(value)
    (primary / "total").write_bytes(b"abc")
    (overrides / "setting").write_bytes(b"")
    (overrides / "link").symlink_to(primary / "setting")

    def respond(request):
        output = limited_shell(request)
        assert value not in output
        assert re.search(rb"(?m)^\s*\d+\s+total$", output)
        return output

    with serial_server([respond]) as (serial, _):
        snapshot = serial.snapshot_nvram()
    assert snapshot.complete and snapshot.is_volatile_tmpfs
    assert snapshot.keys["setting"].size == len(value)
    assert snapshot.keys["setting"].digest == hashlib.sha256(value).hexdigest()
    assert snapshot.keys["total"].size == 3
    assert list(snapshot.override_keys) == ["setting"]
