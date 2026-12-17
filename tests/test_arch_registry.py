"""Architecture backend registry contracts."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from repair_tool.arch.aarch64 import AARCH64LE_BACKEND
from repair_tool.arch.arm32 import ARM32LE_BACKEND
from repair_tool.arch.mips32 import MIPS32BE_BACKEND, MIPS32LE_BACKEND
from repair_tool.arch.platforms import (
    DEFAULT_ARCHITECTURE,
    architecture_for_elf_bytes,
    classify_elf_identity,
    platform,
    registered_machine_codes,
    runtime_architectures,
)
from repair_tool.arch.registry import (architecture_backend,
                                      architecture_names,
                                      backend_for_target_bytes,
                                      capability_report,
                                      get_architecture_backend,
                                      supports_architecture,
                                      validate_capability_report)
from repair_tool.config import RepairError


def test_mips32_backends_are_registered() -> None:
    assert architecture_names() == ("mips32be", "mips32le", "mips64n32be", "arm32le", "aarch64le")
    assert architecture_backend("mips32be") is MIPS32BE_BACKEND
    assert get_architecture_backend("mips32be") is MIPS32BE_BACKEND
    assert architecture_backend("mips32le") is MIPS32LE_BACKEND
    assert architecture_backend("mips64n32be").name == "mips64n32be"
    assert architecture_backend("arm32le") is ARM32LE_BACKEND
    assert architecture_backend("aarch64le") is AARCH64LE_BACKEND


def test_mips32be_capability_report_is_explicit() -> None:
    report = capability_report("mips32be")
    assert report["elf"]["endianness"] == "big"
    assert report["compiler"]["target"] == "mips-linux-gnu"
    assert "-EB" in report["compiler"]["flags"]
    assert report["repair"]["redirect_encoder"] is True


def test_mips32le_capability_report_is_explicit() -> None:
    report = capability_report("mips32le")
    assert report["elf"]["endianness"] == "little"
    assert report["compiler"]["target"] == "mipsel-linux-gnu"
    assert "-EL" in report["compiler"]["flags"]
    assert report["repair"]["redirect_encoder"] is True


@pytest.mark.parametrize(
    "architecture", ["arm32", "aarch64", "mips", "MIPS32BE", ""])
def test_unregistered_architectures_fail_explicitly(architecture: str) -> None:
    with pytest.raises(RepairError) as caught:
        architecture_backend(architecture)
    assert caught.value.status == "unsupported_architecture"


def test_supports_architecture_does_not_register_or_dispatch() -> None:
    assert supports_architecture("mips32be")
    assert supports_architecture("mips32le")
    assert supports_architecture("arm32le")
    assert supports_architecture("aarch64le")
    assert not any(supports_architecture(name)
                   for name in ("arm32", "aarch64"))
    assert not supports_architecture(None)


def test_registry_is_closed_for_mutation() -> None:
    from repair_tool.arch.registry import ARCHITECTURE_BACKENDS

    with pytest.raises(TypeError):
        ARCHITECTURE_BACKENDS["arm32"] = object()
    assert architecture_names() == ("mips32be", "mips32le", "mips64n32be", "arm32le", "aarch64le")


def test_capability_reports_are_detached_and_validated() -> None:
    report = capability_report("mips32le")
    report["repair"]["redirect_encoder"] = False
    with pytest.raises(RepairError, match="Architecture capability mismatch"):
        validate_capability_report(report)
    assert capability_report("mips32le")["repair"]["redirect_encoder"] is True


def _synthetic_elf32_header(*, endian_code: int, machine_code: int, e_flags: int = 0) -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 1  # ELF32
    header[5] = endian_code  # 1 = little, 2 = big
    header[6] = 1
    order = "big" if endian_code == 2 else "little"
    header[18:20] = machine_code.to_bytes(2, order)
    header[36:40] = e_flags.to_bytes(4, order)
    return bytes(header)


def test_platforms_facts_and_elf_classification() -> None:
    mips_be = platform("mips32be")
    mips_le = platform("mips32le")
    assert mips_be.qemu_user == "qemu-mips"
    assert mips_le.qemu_user == "qemu-mipsel"
    assert mips_be.helper_compile_flags() == ["--target=mips-linux-musl", "-march=mips1"]
    assert mips_le.helper_compile_flags(wrapper=True) == [
        "--target=mipsel-linux-musl", "-march=mips32r2"
    ]
    assert platform(None) is platform(DEFAULT_ARCHITECTURE)
    assert registered_machine_codes() == frozenset({8, 40, 183})
    assert runtime_architectures() == {
        "mips32be": "native-proot-mips32be",
        "mips32le": "native-proot-mips32le",
        "mips64n32be": "native-proot-mips64n32be",
        "arm32le": "native-proot-arm32le",
        "aarch64le": "native-proot-aarch64le",
    }

    o32_flags = 0x50001007
    assert classify_elf_identity(
        elf_class="ELF32", endianness="big", machine_code=8, e_flags=o32_flags
    )["candidate"] == "mips32be"
    assert classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=8, e_flags=o32_flags
    )["candidate"] == "mips32le"
    assert classify_elf_identity(
        elf_class="ELF32", endianness="big", machine_code=8, e_flags=0x02001007
    )["candidate"] is None

    be_elf = _synthetic_elf32_header(endian_code=2, machine_code=8, e_flags=o32_flags)
    le_elf = _synthetic_elf32_header(endian_code=1, machine_code=8, e_flags=o32_flags)
    assert architecture_for_elf_bytes(be_elf) == "mips32be"
    assert architecture_for_elf_bytes(le_elf) == "mips32le"
    assert architecture_for_elf_bytes(b"short") is None


def test_backend_for_target_bytes_routes_and_rejects() -> None:
    be_elf = _synthetic_elf32_header(endian_code=2, machine_code=8)
    le_elf = _synthetic_elf32_header(endian_code=1, machine_code=8)
    assert backend_for_target_bytes(be_elf) is MIPS32BE_BACKEND
    assert backend_for_target_bytes(le_elf) is MIPS32LE_BACKEND

    arm_elf = _synthetic_elf32_header(endian_code=1, machine_code=40)
    assert backend_for_target_bytes(arm_elf) is ARM32LE_BACKEND

    x86_elf = _synthetic_elf32_header(endian_code=1, machine_code=3)
    arm_be_elf = _synthetic_elf32_header(endian_code=2, machine_code=40)
    for bad in (x86_elf, arm_be_elf, b"not-an-elf", b"\x7fELF"):
        with pytest.raises(RepairError) as caught:
            backend_for_target_bytes(bad)
        assert caught.value.status == "unsupported_architecture"


def test_firmware_has_no_direct_mips32_backend_imports() -> None:
    root = Path(__file__).resolve().parent.parent / "repair_tool"
    firmware_dir = root / "firmware"
    violations: list[tuple[str, str]] = []
    for path in sorted(firmware_dir.rglob("*.py")):
        rel_pkg = path.relative_to(root).with_suffix("").parts[:-1]
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("repair_tool.arch.mips32"):
                        violations.append((path.as_posix(), alias.name))
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0:
                    target = node.module or ""
                else:
                    base = ("repair_tool", *rel_pkg)
                    up = len(base) - node.level + 1
                    prefix = ".".join(base[:max(up, 0)])
                    target = f"{prefix}.{node.module}" if node.module else prefix
                if target.startswith("repair_tool.arch.mips32"):
                    violations.append((path.as_posix(), target))
    assert violations == [], f"Direct firmware -> arch.mips32 imports found: {violations}"
