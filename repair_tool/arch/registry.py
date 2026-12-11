"""Architecture backend registry and capability contracts.

The registry is intentionally closed: only the verified MIPS32 big-endian and
little-endian repair backends are registered.  Unknown names fail before they
can reach architecture-specific analysis, compilation, or implant code.
"""
from __future__ import annotations

from types import MappingProxyType
from typing import Protocol

from ..errors import RepairError
from ..firmware.capabilities import validate_capability_declaration
from .mips32 import (MIPS32BE_BACKEND, MIPS32LE_BACKEND, Mips32Backend)
from .names import ARCHITECTURE_CAPABILITY_SCHEMA, MIPS32BE, MIPS32LE, architecture_names


class ArchitectureBackend(Protocol):
    """Minimal phase-one interface wrapped around the existing MIPS code."""

    name: str
    elf_machine: str
    elf_class: str
    endianness: str
    abi: str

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


ARCHITECTURE_BACKENDS: MappingProxyType[str, Mips32Backend] = MappingProxyType({
    MIPS32BE: MIPS32BE_BACKEND,
    MIPS32LE: MIPS32LE_BACKEND,
})


def architecture_backend(architecture: str) -> Mips32Backend:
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
