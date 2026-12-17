"""Architecture backend registry and capability contracts.

The registry is intentionally closed: only verified repair backends are
registered.  Unknown names fail before they can reach architecture-specific
analysis, compilation, or implant code.  Callers outside ``repair_tool.arch``
resolve every instruction-level operation (analysis, object validation,
trampoline generation, relocation, redirect encoding) through a backend.
"""
from __future__ import annotations

from pathlib import Path
from types import MappingProxyType
from typing import Protocol

from ..errors import RepairError
from ..firmware.capabilities import validate_capability_declaration
from .aarch64 import AARCH64LE_BACKEND, AArch64ElfAnalysis, AArch64LittleEndianBackend
from .arm32 import ARM32LE_BACKEND, Arm32ElfAnalysis, Arm32LittleEndianBackend
from .mips32 import (MIPS32BE_BACKEND, MIPS32LE_BACKEND,
                     REQUEST_SOURCE_LITERAL_CONSUMERS, ElfAnalysis,
                     Mips32Backend)
from .mips64n32 import (MIPS64N32BE_BACKEND, Mips64N32BigEndianBackend,
                        Mips64N32ElfAnalysis)
from .names import (AARCH64LE, ARCHITECTURE_CAPABILITY_SCHEMA, ARM32LE, MIPS32BE,
                    MIPS32LE, MIPS64N32BE, architecture_names)
from .platforms import ArchitecturePlatform, architecture_for_elf_bytes

# Read-only analysis view returned by ``backend.analyze_elf``.  Firmware
# modules annotate with this name instead of importing a concrete backend.
AnalysisView = ElfAnalysis | Mips64N32ElfAnalysis | Arm32ElfAnalysis | AArch64ElfAnalysis


class ArchitectureBackend(Protocol):
    """Interface every registered architecture backend implements."""

    name: str
    elf_machine: str
    elf_class: str
    endianness: str
    abi: str
    byte_order: str
    compiler_target: str
    compiler_flags: tuple[str, ...]
    platform: ArchitecturePlatform
    qemu_user: str

    def capability_report(self) -> dict:
        """Describe the architecture and supported build operations."""
        ...

    def analyze_elf(self, path) -> object:
        """Open the supplied ELF file using this backend’s byte order."""
        ...

    def register_patch_site(self, analysis, address: int) -> dict:
        """Return the backend’s assessment of the proposed edit location."""
        ...

    def encode_redirect(self, site: dict, implant_address: int) -> bytes:
        """Return the backend-specific instruction bytes for an approved redirect."""
        ...

    def compile_repair(self, source: str, workdir, deadline: float | None = None):
        """Build the supplied repair source in the specified working directory."""
        ...

    def find_implant_region(self, analysis, size: int) -> dict:
        """Request a candidate region of the given size from the file analysis."""
        ...

    def validate_repair_object(self, object_path, *, mode: str = "leaf",
                               original_target: int | None = None,
                               max_code_bytes: int | None = None) -> dict:
        """Validate a compiled repair object against the relocation contract."""
        ...

    def wrapper_source(self, source: str, **geometry) -> str:
        """Append the controller-generated trampoline to model wrapper C."""
        ...

    def relocate_implant(self, implant: bytearray, implant_vaddr: int, *,
                         external_targets: dict, branches: list,
                         jumps: list) -> None:
        """Rebase implant-relative control transfers at the final address."""
        ...

    def patch_original_callee_load(self, data: bytearray, wrapper_off: int,
                                   trampoline_size: int,
                                   expected_hex: str) -> tuple[int, int]:
        """Bind a wrapper's original-callee reference after placement."""
        ...

    def build_patch_trampoline(self, site: dict, operation: str,
                               implant_address: int, **kwargs) -> dict:
        """Emit a controller-proven structured patch gate."""
        ...

    def validate_trampoline_code(self, code: bytes, implant_vaddr: int) -> None:
        """Prove injected machine code satisfies the trampoline contract."""
        ...


ARCHITECTURE_BACKENDS: MappingProxyType[
    str, Mips32Backend | Mips64N32BigEndianBackend | Arm32LittleEndianBackend | AArch64LittleEndianBackend
] = MappingProxyType({
    MIPS32BE: MIPS32BE_BACKEND,
    MIPS32LE: MIPS32LE_BACKEND,
    MIPS64N32BE: MIPS64N32BE_BACKEND,
    ARM32LE: ARM32LE_BACKEND,
    AARCH64LE: AARCH64LE_BACKEND,
})


def architecture_backend(
    architecture: str,
) -> Mips32Backend | Mips64N32BigEndianBackend | Arm32LittleEndianBackend | AArch64LittleEndianBackend:
    """Return the registered backend or raise RepairError for an unknown architecture."""
    try:
        return ARCHITECTURE_BACKENDS[architecture]
    except (KeyError, TypeError) as exc:
        raise RepairError(
            "unsupported_architecture",
            f"Unsupported firmware architecture: {architecture!r}; "
            f"registered architectures: {list(ARCHITECTURE_BACKENDS)}",
        ) from exc


# Alias kept for callers that prefer an explicit lookup verb.
get_architecture_backend = architecture_backend


def backend_for_target_bytes(
    data: bytes,
) -> Mips32Backend | Mips64N32BigEndianBackend | Arm32LittleEndianBackend | AArch64LittleEndianBackend:
    """Return the backend matching raw target ELF bytes.

    Raises:
        RepairError: The bytes are not an ELF image of a registered architecture.
    """
    architecture = architecture_for_elf_bytes(data, strict_abi=False)
    if architecture is None:
        raise RepairError("unsupported_architecture",
                          "Target is not an ELF32/ELF64 image of a registered architecture")
    return architecture_backend(architecture)


def backend_for_target(
    path: str | Path,
) -> Mips32Backend | Mips64N32BigEndianBackend | Arm32LittleEndianBackend | AArch64LittleEndianBackend:
    """Return the backend matching the ELF file at ``path``."""
    with open(path, "rb") as stream:
        return backend_for_target_bytes(stream.read(64))


def capability_report(architecture: str) -> dict:
    """Return the public declaration for the named architecture."""
    return architecture_backend(architecture).capability_report()


def supports_architecture(architecture: str) -> bool:
    """Return whether the supplied identifier is present in the architecture registry."""
    try:
        return architecture in ARCHITECTURE_BACKENDS
    except TypeError:
        return False


def validate_capability_report(report: dict) -> dict:
    """Check the schema and reject changes to the registered architecture declaration."""
    if not isinstance(report, dict) or report.get("schema") != ARCHITECTURE_CAPABILITY_SCHEMA:
        raise RepairError("preparation_failed", f"Expected {ARCHITECTURE_CAPABILITY_SCHEMA}")
    name = report.get("architecture")
    expected = capability_report(name)
    return validate_capability_declaration(
        report, expected,
        schema=ARCHITECTURE_CAPABILITY_SCHEMA, kind="Architecture", name=name)
