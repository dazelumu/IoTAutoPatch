"""ELF inspection and flat C helpers independent of the registered implant backends."""
from __future__ import annotations

import hashlib
import io
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import time
import warnings
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from ..errors import RepairError
from ..firmware.source_preservation import source_violations
from .compiler import compile_c_object

GENERAL_ELF_ARCHITECTURES = (
    "mips32be", "mips32le", "arm32le", "arm32le_thumb", "aarch64", "x86_64",
)
_NAMES = {
    (8, 32, ">"): "mips32be", (8, 32, "<"): "mips32le",
    (40, 32, "<"): "arm32le", (183, 64, "<"): "aarch64", (62, 64, "<"): "x86_64",
}


def detect_general_elf_arch(data: bytes) -> dict:
    """Identify a supported ELF header, keeping the ARM entry state separate."""
    if (len(data) < 16 or data[:4] != b"\x7fELF" or data[4] not in (1, 2)
            or data[5] not in (1, 2) or data[6] != 1):
        raise ValueError("Invalid ELF identification")
    bits = data[4] * 32
    order = "<" if data[5] == 1 else ">"
    header = struct.Struct(order + ("16sHHIIIII6H" if bits == 32 else "16sHHIQQQI6H"))
    if len(data) < header.size:
        raise ValueError("Truncated ELF header")
    _, kind, machine, version, entry, _, _, _, size, *_ = header.unpack_from(data)
    if kind not in (1, 2, 3, 4) or version != 1 or size != header.size:
        raise ValueError("Invalid ELF header")
    name = _NAMES.get((machine, bits, order))
    if name is None:
        raise ValueError("Unsupported ELF machine, class or byte order")
    return dict(name=name, bits=bits, endianness="little" if order == "<" else "big",
                byte_order=order, e_machine=machine, thumb_entry=machine == 40 and bool(entry & 1))


def _read(path):
    data = path.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    loads = []
    for i, segment in enumerate(elf.iter_segments()):
        if segment["p_type"] != "PT_LOAD":
            continue
        row = {key: segment["p_" + key] for key in
               ("vaddr", "paddr", "offset", "filesz", "memsz", "flags", "align")}
        if (row["offset"] + row["filesz"] > len(data) or row["filesz"] > row["memsz"]
                or row["vaddr"] + row["memsz"] > 1 << elf.elfclass):
            raise ValueError("Invalid PT_LOAD extent")
        loads.append(dict(row, index=i))
    return data, elf, loads


def _padding(data, elf, loads, executable):
    occupied = [(0, elf["e_ehsize"]),
                (elf["e_phoff"], elf["e_phentsize"] * elf.num_segments()),
                (elf["e_shoff"], elf["e_shentsize"] * elf.num_sections())]
    occupied.extend((s["sh_offset"], s["sh_size"]) for s in elf.iter_sections()
                    if s["sh_type"] != "SHT_NOBITS")
    occupied.extend((p["p_offset"], p["p_filesz"]) for p in elf.iter_segments()
                    if p["p_type"] != "PT_NULL")
    for index, seg in enumerate(sorted(executable, key=lambda s: s["vaddr"])[:128]):
        if seg["memsz"] != seg["filesz"] or seg["flags"] != 5:
            continue
        end = seg["offset"] + seg["filesz"]
        va = seg["vaddr"] + seg["memsz"]
        stop = min(len(data), (end + 4095) & -4096, end + (1 << elf.elfclass) - va)
        for start, size in occupied:
            if size and start + size > end:
                stop = min(stop, start)
        for other in loads:
            if other["vaddr"] + other["memsz"] > va:
                stop = min(stop, end + other["vaddr"] - va)
        gap = (-va) & 7
        if stop > end + gap:
            nonzero = re.search(rb"[^\x00]", data[end:stop])
            capacity = (nonzero.start() if nonzero else stop - end) - gap
            if capacity > 0:
                yield dict(vaddr=va + gap, offset=end + gap, capacity=capacity,
                           limit_vaddr=va + gap + capacity, segment_index=index)


def inspect_general_elf_overview(path: Path) -> dict:
    """Report executable mappings, padding and dynamic imports for either ELF class."""
    data, elf, loads = _read(path)
    try:
        architecture = detect_general_elf_arch(data)["name"]
    except ValueError:
        # Inspection also works on machines without a helper compiler.
        architecture = str(elf["e_machine"]).removeprefix("EM_").lower()
    executable = [s for s in loads if s["flags"] & 1]
    names = sorted({sym.name[:256] for section in elf.iter_sections()
                    if section["sh_type"] == "SHT_DYNSYM" for sym in section.iter_symbols()
                    if sym.name and sym["st_shndx"] == "SHN_UNDEF"})
    return dict(architecture=architecture, endianness="little" if elf.little_endian else "big",
                elf_type=elf["e_type"], file_size=len(data), sha256=hashlib.sha256(data).hexdigest(),
                executable_segments=executable[:128],
                padding_regions=list(_padding(data, elf, loads, executable)),
                dynamic_imports=names[:256], dynamic_import_count=len(names))


def search_general_elf_strings(path: Path, query: str, min_len: int = 4, limit: int = 50) -> dict:
    """Return bounded previews of case-insensitive matches in file-backed ASCII runs."""
    data, _, loads = _read(path)
    needle = query.encode("ascii").lower()
    rows = []
    runs = re.compile(rb"[ -~]+")
    for seg in loads:
        base = seg["offset"]
        for match in runs.finditer(data, base, base + seg["filesz"]):
            if match.end() - match.start() < min_len:
                continue
            index = match[0].lower().find(needle)
            if index < 0:
                continue
            address = seg["vaddr"] + match.start() - base
            begin = match.start() + max(0, index - 128)
            rows.append(dict(vaddr=address, vaddr_hex=hex(address),
                             text=data[begin:min(match.end(), begin + 512)].decode("ascii")))
            if len(rows) == limit:
                return {"matches": rows}
    return {"matches": rows}


def _capstone(name, start, code, thumb):
    try:
        import capstone as cs
    except (ImportError, OSError):
        return None
    try:
        if name == "aarch64":
            arch = cs.CS_ARCH_ARM64 if hasattr(cs, "CS_ARCH_ARM64") else cs.CS_ARCH_AARCH64
            decoder = cs.Cs(arch, cs.CS_MODE_LITTLE_ENDIAN)
        elif name == "x86_64":
            decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        elif name == "arm32le":
            decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB if thumb else cs.CS_MODE_ARM)
        else:
            endian = cs.CS_MODE_BIG_ENDIAN if name == "mips32be" else cs.CS_MODE_LITTLE_ENDIAN
            decoder = cs.Cs(cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | endian)
        decoder.skipdata = True
        return "\n".join(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}".rstrip()
                         for ins in decoder.disasm(code, start))
    except (cs.CsError, AttributeError):
        return None


def _decode(name, start, code, thumb):
    if text := _capstone(name, start, code, thumb):
        return "capstone", text
    tool, machine, *flags = {
        "aarch64": ("aarch64-linux-gnu-objdump", "aarch64", "-EL"),
        "x86_64": ("objdump", "i386:x86-64"),
        "arm32le": ("arm-linux-gnueabi-objdump", "arm", "-EL"),
        "mips32le": ("mips-linux-gnu-objdump", "mips:isa32", "-EL"),
        "mips32be": ("mips-linux-gnu-objdump", "mips:isa32", "-EB"),
    }[name]
    if thumb:
        flags.extend(["-M", "force-thumb"])
    if executable := shutil.which(tool):
        try:
            with tempfile.TemporaryDirectory() as directory:
                raw = Path(directory) / "window.bin"
                raw.write_bytes(code)
                result = subprocess.run(
                    [executable, "-D", "-b", "binary", "-m", machine, "-z", *flags,
                     f"--adjust-vma={start}", str(raw)], capture_output=True, timeout=5,
                    env={**os.environ, "DEBUGINFOD_URLS": ""})
            lines = [line[:256] for line in result.stdout.decode(errors="replace").splitlines()
                     if re.match(r"^\s*[0-9a-fA-F]+:\s*\S", line)]
            if not result.returncode and lines:
                return tool, "\n".join(lines)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return "hex", "\n".join(f"{start+i:#x}: {code[i:i+16].hex()}" for i in range(0, len(code), 16))


def disassemble_general_elf_window(path: Path, start_vaddr: int, byte_length: int = 1024,
                                   *, thumb: bool = False) -> dict:
    """Decode one executable file window, with a deterministic hex fallback."""
    if not 1 <= byte_length <= 4096:
        raise ValueError("Invalid disassembly length")
    data, _, loads = _read(path)
    name = detect_general_elf_arch(data)["name"]
    if thumb and name != "arm32le":
        raise ValueError("Thumb requires ARM32 little-endian")
    for seg in loads:
        delta = start_vaddr - seg["vaddr"]
        if seg["flags"] & 1 and 0 <= delta < seg["filesz"]:
            off = seg["offset"] + delta
            code = data[off:off + min(byte_length, seg["filesz"] - delta)]
            tool, text = _decode(name, start_vaddr, code, thumb)
            return dict(start_vaddr=start_vaddr, byte_length=len(code), tool=tool, disassembly=text)
    raise ValueError("Expected a file-backed executable address")


def read_general_elf_memory(path: Path, start_vaddr: int, byte_length: int = 256) -> dict:
    """Read raw bytes and endian-decoded words from any file-backed PT_LOAD segment."""
    if not 1 <= byte_length <= 4096:
        raise ValueError("Invalid memory read length")
    data, elf, loads = _read(path)
    endian = "little" if elf.little_endian else "big"
    word_size = 8 if elf.elfclass == 64 else 4
    for seg in loads:
        delta = start_vaddr - seg["vaddr"]
        if 0 <= delta < seg["filesz"]:
            off = seg["offset"] + delta
            raw = data[off:off + min(byte_length, seg["filesz"] - delta)]
            lines = []
            for i in range(0, len(raw), 16):
                chunk = raw[i:i + 16]
                full = len(chunk) - (len(chunk) % word_size)
                words = " ".join(
                    f"{int.from_bytes(chunk[j:j + word_size], endian):0{word_size * 2}x}"
                    for j in range(0, full, word_size)
                )
                if full < len(chunk):
                    words = (words + " " if words else "") + chunk[full:].hex()
                ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                lines.append(f"{start_vaddr + i:#010x}: {words}  |{ascii_s}|")
            flags = (("r" if seg["flags"] & 4 else "-")
                     + ("w" if seg["flags"] & 2 else "-")
                     + ("x" if seg["flags"] & 1 else "-"))
            return dict(start_vaddr=start_vaddr, byte_length=len(raw), endianness=endian,
                        word_size=word_size, segment_flags=flags, hex=raw.hex(),
                        dump="\n".join(lines))
    raise ValueError("Expected a file-backed PT_LOAD address")


def _flat_text(data, arch, thumb):
    elf = ELFFile(io.BytesIO(data))
    if elf["e_type"] != "ET_REL" or detect_general_elf_arch(data)["name"] != arch:
        raise ValueError("Compiler produced an incompatible object")
    index = elf.get_section_index(".text")
    symbols = elf.get_section_by_name(".symtab")
    if index is None or symbols is None:
        raise ValueError("Missing .text or repair_entry")
    text = elf.get_section(index)
    if (text["sh_type"] != "SHT_PROGBITS" or text["sh_flags"] & 7 != 6
            or not 1 <= text["sh_size"] <= 4096):
        raise ValueError("Expected 1..4096 bytes of executable .text")
    entries = []
    for sym in symbols.iter_symbols():
        if sym.name and sym["st_shndx"] in ("SHN_UNDEF", "SHN_COMMON"):
            raise ValueError(f"Undefined external or common symbol: {sym.name}")
        if sym.name == "repair_entry":
            entries.append(sym)
    # The branch lands at offset zero. Thumb function symbols carry the ISA bit.
    if (len(entries) != 1 or entries[0]["st_info"]["type"] != "STT_FUNC"
            or entries[0]["st_shndx"] != index or entries[0]["st_value"] != int(thumb)):
        raise ValueError("Expected repair_entry at the start of .text in the selected mode")
    unwind = (".ARM.exidx", ".eh_frame")
    for i, section in enumerate(elf.iter_sections()):
        if not section["sh_size"] or i == index:
            continue
        if section["sh_type"] in ("SHT_REL", "SHT_RELA"):
            # Unwind metadata is discarded. No relocations can remain in flat code.
            if elf.get_section(section["sh_info"]).name not in unwind:
                raise ValueError("Unresolved code or data relocation")
        # Some Linux GCC builds emit a read-only GNU property note by default.
        property_note = section["sh_type"] == "SHT_NOTE" and section.name == ".note.gnu.property"
        if section["sh_flags"] & 1 or (section["sh_flags"] & 2 and
                                      section.name not in unwind and not property_note):
            raise ValueError(f"Unexpected writable or allocated section: {section.name}")
    code = text.data()
    if len(code) != text["sh_size"]:
        raise ValueError("Truncated helper .text")
    return code


def compile_general_helper(arch: str, source: str, workdir: Path, *, thumb: bool = False,
                           deadline: float | None = None,
                           safety_warnings: list[str] | None = None) -> bytes:
    """Compile one self-contained entry point into validated, relocation-free machine code."""
    try:
        for finding in source_violations(source):
            if safety_warnings is None:
                warnings.warn(finding, stacklevel=2)
            else:
                safety_warnings.append(finding)
        if arch == "arm32le_thumb":
            arch, thumb = "arm32le", True
        if thumb and arch != "arm32le":
            raise ValueError("Thumb requires ARM32 little-endian")
        if arch == "arm32le":
            target = "armv7a-linux-gnueabi"
            compilers = ["arm-linux-gnueabi-gcc"]
            options = ["-mthumb" if thumb else "-marm", "-mfloat-abi=soft"]
        elif arch in ("aarch64", "x86_64"):
            target = arch + "-linux-gnu"
            compilers = [target + "-gcc"]
            if arch == "x86_64" and platform.machine().lower() in ("x86_64", "amd64"):
                compilers.append("gcc")
            options = ["-fPIC", "-fno-plt"]
        else:
            raise ValueError(f"Unsupported flat helper architecture: {arch}")
        flags = ["-Os", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                 "-fno-jump-tables", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                 *options, "-c"]
        failure = f"No compiler available for {arch}"
        for name in [*compilers, "clang"]:
            if not (compiler := shutil.which(name)):
                continue
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError("Helper compilation deadline exceeded")
            target_flags = [f"--target={target}"] if name == "clang" else []
            try:
                obj = compile_c_object(source, workdir, compiler_target=target, compiler_flags=(),
                                       flags=target_flags + flags, clang=compiler, deadline=deadline)
            except (RepairError, OSError) as exc:
                failure = str(exc)
                continue
            data = obj.read_bytes()
            if name == "gcc" and not data.startswith(b"\x7fELF"):
                # On Intel macOS, /usr/bin/gcc may emit Mach-O. Try targeted Clang.
                failure = "Native gcc did not produce an ELF object"
                continue
            return _flat_text(data, arch, thumb)
        raise ValueError(failure)
    except (ELFError, OSError, ValueError) as exc:
        raise RepairError("repair_invalid", str(exc)) from exc
