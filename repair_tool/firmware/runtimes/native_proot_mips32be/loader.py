"""ELF loader facts for the native PRoot/QEMU MIPS32 runtimes."""
from __future__ import annotations

import struct
import shutil
from pathlib import Path

from ....arch.platforms import registered_machine_codes

ELF32_HEADER_BE = struct.Struct(">HHIIIIIHHHHHH")
ELF32_HEADER_LE = struct.Struct("<HHIIIIIHHHHHH")
ELF64_HEADER_BE = struct.Struct(">HHIQQQIHHHHHH")
ELF64_HEADER_LE = struct.Struct("<HHIQQQIHHHHHH")
ELF32_HEADER_NAMES = (
    "type", "machine", "version", "entry", "phoff", "shoff", "flags",
    "ehsize", "phentsize", "phnum", "shentsize", "shnum", "shstrndx",
)
ELF32_PROGRAM_HEADER_BE = struct.Struct(">IIIIIIII")
ELF32_PROGRAM_HEADER_LE = struct.Struct("<IIIIIIII")
ELF64_PROGRAM_HEADER_BE = struct.Struct(">IIQQQQQQ")
ELF64_PROGRAM_HEADER_LE = struct.Struct("<IIQQQQQQ")
ELF32_HEADER_SIZE = 52
ELF64_HEADER_SIZE = 64


def executable_mappings_from_bytes(
    data: bytes,
    *,
    allowed_machines: set[int] | frozenset[int] | None = None,
) -> tuple[list[dict], dict]:
    """Strictly parse file-backed LOAD mappings of a registered ELF32 or ELF64 image."""
    allowed = registered_machine_codes() if allowed_machines is None else allowed_machines
    if len(data) < ELF32_HEADER_SIZE:
        raise RuntimeError("target has a truncated ELF32 header")
    ident = data[:16]
    if ident[:4] != b"\x7fELF":
        raise RuntimeError("target is not an ELF image")
    if ident[4] not in (1, 2) or ident[5] not in (1, 2):
        raise RuntimeError("target is not ELF32 or ELF64")
    is_elf64 = ident[4] == 2
    elf_header_size = ELF64_HEADER_SIZE if is_elf64 else ELF32_HEADER_SIZE
    if len(data) < elf_header_size:
        raise RuntimeError("target has a truncated ELF header")
    endian = ">" if ident[5] == 2 else "<"
    if is_elf64:
        elf_header = ELF64_HEADER_BE if endian == ">" else ELF64_HEADER_LE
        program_header = ELF64_PROGRAM_HEADER_BE if endian == ">" else ELF64_PROGRAM_HEADER_LE
    else:
        elf_header = ELF32_HEADER_BE if endian == ">" else ELF32_HEADER_LE
        program_header = ELF32_PROGRAM_HEADER_BE if endian == ">" else ELF32_PROGRAM_HEADER_LE
    if ident[6] != 1:
        raise RuntimeError("target has an unsupported ELF identification version")

    values = elf_header.unpack_from(data, 16)
    header = dict(zip(ELF32_HEADER_NAMES, values, strict=True))
    if header["machine"] not in allowed:
        if allowed == frozenset({8}):
            raise RuntimeError("target is not MIPS")
        raise RuntimeError(f"unsupported ELF machine: {header['machine']}")
    if header["version"] != 1:
        raise RuntimeError("target has an unsupported ELF version")
    if header["ehsize"] != elf_header_size:
        raise RuntimeError("target has an invalid ELF header size")

    phnum = header["phnum"]
    phoff = header["phoff"]
    phentsize = header["phentsize"]
    if phnum:
        if phentsize < program_header.size:
            raise RuntimeError("target has an invalid ELF program-header size")
        if phoff < header["ehsize"]:
            raise RuntimeError("target has an invalid ELF program-header offset")
        table_end = phoff + phnum * phentsize
        if table_end > len(data):
            raise RuntimeError("target has a truncated ELF program-header table")

    max_vaddr = (1 << 64) if is_elf64 else (1 << 32)
    mappings = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        if is_elf64:
            (p_type, flags, file_offset, vaddr, paddr, filesz, memsz,
             alignment) = program_header.unpack_from(data, offset)
        else:
            (p_type, file_offset, vaddr, paddr, filesz, memsz,
             flags, alignment) = program_header.unpack_from(data, offset)
        if filesz > memsz:
            raise RuntimeError(f"program header {index} has filesz larger than memsz")
        if file_offset + filesz > len(data):
            raise RuntimeError(f"program header {index} exceeds the target file")
        if vaddr + memsz > max_vaddr:
            raise RuntimeError(f"program header {index} exceeds the ELF address space")
        if p_type == 1:
            mappings.append({
                "guest_vaddr": vaddr,
                "file_offset": file_offset,
                "filesz": filesz,
                "memsz": memsz,
                "flags": flags,
                "alignment": alignment,
                "physical_address": paddr,
            })
    if not any(mapping["filesz"] and mapping["flags"] & 1 for mapping in mappings):
        raise RuntimeError("target has no file-backed executable LOAD segment")
    return mappings, header


def executable_mappings(
    target: Path,
    *,
    allowed_machines: set[int] | frozenset[int] | None = None,
) -> tuple[list[dict], dict]:
    """Extract validated LOAD mappings and header fields from a target ELF."""
    return executable_mappings_from_bytes(
        Path(target).read_bytes(), allowed_machines=allowed_machines)


def remove_guest_qemu_logs(runtime: Path) -> None:
    """Bound session disk by discarding completed QEMU CPU traces."""
    log_dir = runtime / "log"
    shutil.rmtree(log_dir, ignore_errors=True)
    log_dir.mkdir(parents=True, exist_ok=True)
