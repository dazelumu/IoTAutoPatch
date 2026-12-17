"""Per-architecture platform facts shared by doctor, runtimes and helpers.

This module is pure data plus ELF-identity classification.  It deliberately
has no ELF-parsing dependency so that lightweight callers (doctor, boot-plan
inference, PID-1 supervisors, helper toolchains) can ask "which emulator,
which helper triple, which runtime" without importing instruction encoders.

Adding an architecture means adding one ``ArchitecturePlatform`` entry and the
matching backend in ``registry.py``; callers outside ``repair_tool.arch`` must
not hard-code emulator names, compiler triples or ELF machine numbers.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from .names import (AARCH64LE, ARM32LE, ARM_E_FLAGS_ABI_MASK, ARM_E_FLAGS_BE8,
                    ARM_E_FLAGS_EABI4, ARM_E_FLAGS_EABI5, MIPS32BE,
                    MIPS32BE_E_FLAGS_ABI_MASK, MIPS32BE_E_FLAGS_ABI_O32,
                    MIPS32BE_E_FLAGS_MICROMIPS, MIPS32LE, MIPS64N32BE,
                    MIPS_E_FLAGS_ABI2)

ELF_MACHINE_NAMES = MappingProxyType({8: "MIPS", 40: "ARM", 183: "AArch64"})
EM_MIPS = 8
EM_ARM = 40
EM_AARCH64 = 183


@dataclass(frozen=True)
class ArchitecturePlatform:
    """Toolchain, emulator and ELF identity facts for one registered architecture."""

    name: str
    label: str
    elf_class: str
    elf_machine_code: int
    endianness: str
    byte_order: str
    abi: str
    runtime: str
    qemu_user: str
    clang_backend: str
    repair_compiler_target: str
    repair_compiler_flags: tuple[str, ...]
    helper_triple: str
    helper_march: str
    wrapper_march: str

    @property
    def elf_machine(self) -> str:
        """Human-readable ELF machine name."""
        return ELF_MACHINE_NAMES.get(self.elf_machine_code, str(self.elf_machine_code))

    def helper_compile_flags(self, *, wrapper: bool = False) -> list[str]:
        """Static musl helper compile flags (shims, wrappers) for this platform."""
        return [f"--target={self.helper_triple}",
                f"-march={self.wrapper_march if wrapper else self.helper_march}"]


ARCHITECTURE_PLATFORMS: MappingProxyType[str, ArchitecturePlatform] = MappingProxyType({
    MIPS32BE: ArchitecturePlatform(
        name=MIPS32BE, label="MIPS32", elf_class="ELF32",
        elf_machine_code=EM_MIPS, endianness="big", byte_order=">", abi="o32",
        runtime="native-proot-mips32be", qemu_user="qemu-mips",
        clang_backend="mips",
        repair_compiler_target="mips-linux-gnu",
        repair_compiler_flags=("-march=mips32", "-mabi=32", "-EB", "-G0"),
        helper_triple="mips-linux-musl", helper_march="mips1",
        wrapper_march="mips32r2"),
    MIPS32LE: ArchitecturePlatform(
        name=MIPS32LE, label="MIPS32", elf_class="ELF32",
        elf_machine_code=EM_MIPS, endianness="little", byte_order="<", abi="o32",
        runtime="native-proot-mips32le", qemu_user="qemu-mipsel",
        clang_backend="mips",
        repair_compiler_target="mipsel-linux-gnu",
        repair_compiler_flags=("-march=mips32", "-mabi=32", "-EL", "-G0"),
        helper_triple="mipsel-linux-musl", helper_march="mips1",
        wrapper_march="mips32r2"),
    MIPS64N32BE: ArchitecturePlatform(
        name=MIPS64N32BE, label="MIPS64n32", elf_class="ELF32",
        elf_machine_code=EM_MIPS, endianness="big", byte_order=">", abi="n32",
        runtime="native-proot-mips64n32be", qemu_user="qemu-mipsn32",
        clang_backend="mips",
        repair_compiler_target="mips64-linux-gnuabin32",
        repair_compiler_flags=("-march=mips64r2", "-mabi=n32", "-EB", "-G0"),
        helper_triple="mips64-linux-gnuabin32", helper_march="mips64r2",
        wrapper_march="mips64r2"),
    ARM32LE: ArchitecturePlatform(
        name=ARM32LE, label="ARM32", elf_class="ELF32",
        elf_machine_code=EM_ARM, endianness="little", byte_order="<", abi="eabi5",
        runtime="native-proot-arm32le", qemu_user="qemu-arm",
        clang_backend="arm",
        repair_compiler_target="armv5te-linux-gnueabi",
        repair_compiler_flags=("-march=armv4t", "-marm", "-mfloat-abi=soft"),
        helper_triple="arm-linux-musleabi", helper_march="armv5te",
        wrapper_march="armv5te"),
    AARCH64LE: ArchitecturePlatform(
        name=AARCH64LE, label="AArch64", elf_class="ELF64",
        elf_machine_code=EM_AARCH64, endianness="little", byte_order="<", abi="aapcs64",
        runtime="native-proot-aarch64le", qemu_user="qemu-aarch64",
        clang_backend="aarch64",
        repair_compiler_target="aarch64-linux-gnu",
        repair_compiler_flags=(),
        helper_triple="aarch64-linux-musl", helper_march="armv8-a",
        wrapper_march="armv8-a"),
})

DEFAULT_ARCHITECTURE = MIPS32BE


def platform(architecture: str | None) -> ArchitecturePlatform:
    """Return the platform facts; unknown or missing names use the default platform."""
    return ARCHITECTURE_PLATFORMS.get(architecture or DEFAULT_ARCHITECTURE,
                                      ARCHITECTURE_PLATFORMS[DEFAULT_ARCHITECTURE])


def registered_machine_codes() -> frozenset[int]:
    """ELF e_machine values accepted by at least one registered platform."""
    return frozenset(p.elf_machine_code for p in ARCHITECTURE_PLATFORMS.values())


def runtime_architectures() -> dict[str, str]:
    """Map each registered architecture to its authoritative native runtime."""
    return {name: item.runtime for name, item in ARCHITECTURE_PLATFORMS.items()}


def classify_elf_identity(*, elf_class: str, endianness: str,
                          machine_code: int, e_flags: int) -> dict:
    """Classify ELF identity fields against the registered platforms.

    Returns ``candidate`` (registered architecture or None), ``abi`` (the ABI
    name when the machine family recognises it), ``micromips`` and a
    ``family_reason`` explaining why a recognised machine family was refused.
    """
    micromips = bool(e_flags & MIPS32BE_E_FLAGS_MICROMIPS)
    abi = None
    family_reason = None
    candidate = None
    if machine_code == EM_MIPS and elf_class == "ELF32":
        abi_masked = e_flags & MIPS32BE_E_FLAGS_ABI_MASK
        o32 = abi_masked == MIPS32BE_E_FLAGS_ABI_O32
        n32 = abi_masked == 0 and bool(e_flags & MIPS_E_FLAGS_ABI2)
        abi = (
            "o32" if o32
            else (("n32-micromips" if micromips else "n32") if n32 else None)
        )
        if o32 and not micromips:
            for item in ARCHITECTURE_PLATFORMS.values():
                if (item.elf_machine_code, item.elf_class, item.endianness, item.abi) == (
                        machine_code, elf_class, endianness, "o32"):
                    candidate = item.name
                    break
        elif n32 and not micromips and endianness == "big":
            candidate = MIPS64N32BE
        if candidate is None:
            family_reason = ("unsupported MIPS ABI or instruction encoding; "
                             f"e_flags={e_flags:#x}; only MIPS32 o32 and MIPS64 n32 BE are registered")
    elif machine_code == EM_ARM and elf_class == "ELF32":
        abi_ver = e_flags & ARM_E_FLAGS_ABI_MASK
        be8 = bool(e_flags & ARM_E_FLAGS_BE8)
        hard_float = bool(e_flags & 0x00000400)
        abi = (
            "eabi5" if abi_ver == ARM_E_FLAGS_EABI5
            else ("eabi4" if abi_ver == ARM_E_FLAGS_EABI4
                  else ("oabi" if abi_ver == 0 else None))
        )
        supported_abi = abi_ver in (0, ARM_E_FLAGS_EABI4, ARM_E_FLAGS_EABI5)
        if supported_abi and not be8 and not hard_float and endianness == "little":
            candidate = ARM32LE
        else:
            family_reason = ("unsupported ARM ABI or endianness; "
                             f"e_flags={e_flags:#x}; only ARM32 little-endian OABI/EABI4/EABI5 soft-float is registered")
    elif machine_code == EM_AARCH64 and elf_class == "ELF64":
        abi = "aapcs64"
        if endianness == "little":
            candidate = AARCH64LE
        else:
            family_reason = "unsupported AArch64 endianness; only little-endian AArch64 is registered"
    return {"candidate": candidate, "abi": abi, "micromips": micromips,
            "family_reason": family_reason}


def architecture_for_elf_bytes(data: bytes, *, strict_abi: bool = True) -> str | None:
    """Return the registered architecture for raw ELF bytes, or None.

    ``strict_abi=False`` matches only class, byte order and machine.  The
    implant stage uses it for controller-built candidates whose ABI flags are
    already proven by the original target's doctor classification.
    """
    if len(data) < 40 or data[:4] != b"\x7fELF":
        return None
    elf_class = {1: "ELF32", 2: "ELF64"}.get(data[4])
    endianness = {1: "little", 2: "big"}.get(data[5])
    if elf_class is None or endianness is None:
        return None
    order = "big" if endianness == "big" else "little"
    machine_code = int.from_bytes(data[18:20], order)
    if not strict_abi:
        for item in ARCHITECTURE_PLATFORMS.values():
            if (item.elf_machine_code, item.elf_class, item.endianness) == (
                    machine_code, elf_class, endianness):
                return item.name
        return None
    flags_offset = 36 if elf_class == "ELF32" else 48
    if len(data) < flags_offset + 4:
        return None
    e_flags = int.from_bytes(data[flags_offset:flags_offset + 4], order)
    return classify_elf_identity(
        elf_class=elf_class, endianness=endianness,
        machine_code=machine_code, e_flags=e_flags)["candidate"]
