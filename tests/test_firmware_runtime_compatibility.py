"""Targeted tests for the qemu-user runtime compatibility layer."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from repair_tool.firmware.profiles.generic_daemon import (
    UNALIGNED_PROBE_SOURCE, compile_unaligned_probe, probe_unaligned_emulation,
    qemu_user_candidates)


def _write_executable(path: Path, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_configured_dir_wins_over_system(tmp_path, monkeypatch):
    patched = _write_executable(tmp_path / "qemu-mipsel")
    system = _write_executable(tmp_path / "sys" / "qemu-mipsel")
    monkeypatch.setattr(shutil, "which", lambda name: str(system))
    candidates = qemu_user_candidates("mips32le", str(tmp_path))
    assert candidates[0] == (str(patched.resolve()), "configured_dir")
    assert candidates[1] == (str(system.resolve()), "system")


def test_falls_back_to_system_when_dir_has_no_binary(tmp_path, monkeypatch):
    system = _write_executable(tmp_path / "sys" / "qemu-mipsel")
    monkeypatch.setattr(shutil, "which", lambda name: str(system))
    assert qemu_user_candidates("mips32le", str(tmp_path / "empty")) == [
        (str(system.resolve()), "system")]


def test_big_endian_uses_qemu_mips(tmp_path, monkeypatch):
    big = _write_executable(tmp_path / "qemu-mips")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert qemu_user_candidates("mips32be", str(tmp_path)) == [
        (str(big.resolve()), "configured_dir")]


def test_unresolved_when_nothing_exists(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert qemu_user_candidates("mips32le", None) == [("qemu-mipsel", "unresolved")]


@pytest.mark.skipif(shutil.which("clang") is None, reason="clang not installed")
def test_probe_distinguishes_emulating_from_stock_qemu(tmp_path):
    """The probe must report SIGBUS under stock qemu-user and pass under the
    patched build when the operator has provided one."""
    import os
    probe = tmp_path / "probe"
    assert compile_unaligned_probe("mips32le", probe) is True
    assert probe.stat().st_size > 0
    stock = shutil.which("qemu-mipsel")
    if stock is None:
        pytest.skip("system qemu-mipsel not installed")
    result = probe_unaligned_emulation(stock, "mips32le", tmp_path)
    assert result["status"] == "sigbus", result
    patched_dir = os.environ.get("REPAIR_QEMU_USER_DIR")
    if patched_dir and (Path(patched_dir) / "qemu-mipsel").is_file():
        patched = probe_unaligned_emulation(
            str(Path(patched_dir) / "qemu-mipsel"), "mips32le", tmp_path)
        assert patched["status"] == "emulated", patched


def test_probe_source_performs_a_misaligned_word_store():
    assert "sw    $t1, 0($t0)" in UNALIGNED_PROBE_SOURCE
    assert "lw    $t2, 0($t0)" in UNALIGNED_PROBE_SOURCE
    # ends with an exit syscall: no stack, gp or libc needed
    assert "li    $v0, 4001" in UNALIGNED_PROBE_SOURCE
    assert "syscall" in UNALIGNED_PROBE_SOURCE
