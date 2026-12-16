"""Capacity proposal generation, runtime capacity probes, and decision logic."""
from __future__ import annotations

import hashlib
import re
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .. import __version__
from ..arch.platforms import architecture_for_elf_bytes
from ..arch.registry import architecture_backend
from ..errors import RepairError
from ..storage import save_json, sha
from .capacity import capacity_marker_audit, mapping_for_pointer
from .deployment import append_deployment_audit, verify_replacement
from .implant import build_candidate
from .localization_helpers import (
    INPLACE_NORMALIZATION_MAX_BOUND,
    O32_WRAPPER_ARGUMENT_NAMES,
)
from .protocol import HNAP_PATH
from .rehost import restore


class CapacityPlannerMixin:
    """Mixin providing runtime and static capacity analysis for FirmwareWorkflow."""

    @staticmethod
    def _patch_site_hit_marker(site: int) -> bytes:
        return f"PATCH_SITE_HIT:{site & 0xffffffff:08x}\n".encode("ascii")

    @staticmethod
    def _runtime_capacity_guest_path(site: int) -> str:
        return "/tmp/PSC" + f"{site & 0xffffffff:08x}"

    _DIRECT_SYSCALL3 = (
        "#define REPAIR_SYS_READ 4003\n"
        "#define REPAIR_SYS_WRITE 4004\n"
        "#define REPAIR_SYS_CLOSE 4006\n"
        "#define REPAIR_SYS_LSEEK 4019\n"
        "#define REPAIR_SYS_OPENAT 4288\n"
        "#define REPAIR_O_CREAT_WRONLY 0x101\n"
        "#define REPAIR_O_CREAT_APPEND_WRONLY 0x109\n"
        "#define REPAIR_SYSCALL3(number, argument0, argument1, argument2) "
        "({ \\\n"
        "    register long syscall_number asm(\"$2\") = (long)(number); \\\n"
        "    register long syscall_argument0 asm(\"$4\") = "
        "(long)(argument0); \\\n"
        "    register long syscall_argument1 asm(\"$5\") = "
        "(long)(argument1); \\\n"
        "    register long syscall_argument2 asm(\"$6\") = "
        "(long)(argument2); \\\n"
        "    __asm__ volatile(\"syscall\\n\\t\" \\\n"
        "                     : \"+r\"(syscall_number) \\\n"
        "                     : \"r\"(syscall_argument0), "
        "\"r\"(syscall_argument1), \\\n"
        "                       \"r\"(syscall_argument2) \\\n"
        "                     : \"$1\", \"$3\", \"$7\", \"$8\", \"$9\", "
        "\"$10\", \\\n"
        "                       \"$11\", \"$12\", \"$13\", \"$14\", "
        "\"$15\", \"$24\", \\\n"
        "                       \"$25\", \"memory\"); \\\n"
        "    syscall_number; })\n"
        "#define REPAIR_SYSCALL4(number, argument0, argument1, argument2, "
        "argument3) "
        "({ \\\n"
        "    register long syscall_number asm(\"$2\") = (long)(number); \\\n"
        "    register long syscall_argument0 asm(\"$4\") = "
        "(long)(argument0); \\\n"
        "    register long syscall_argument1 asm(\"$5\") = "
        "(long)(argument1); \\\n"
        "    register long syscall_argument2 asm(\"$6\") = "
        "(long)(argument2); \\\n"
        "    register long syscall_argument3 asm(\"$7\") = "
        "(long)(argument3); \\\n"
        "    __asm__ volatile(\"syscall\\n\\t\" \\\n"
        "                     : \"+r\"(syscall_number) \\\n"
        "                     : \"r\"(syscall_argument0), "
        "\"r\"(syscall_argument1), \\\n"
        "                       \"r\"(syscall_argument2), "
        "\"r\"(syscall_argument3) \\\n"
        "                     : \"$1\", \"$3\", \"$8\", \"$9\", \"$10\", "
        "\"$11\", \\\n"
        "                       \"$12\", \"$13\", \"$14\", \"$15\", "
        "\"$24\", \\\n"
        "                       \"$25\", \"memory\"); \\\n"
        "    syscall_number; })\n"
    )
    _ARM32_DIRECT_SYSCALL3 = (
        "#define REPAIR_SYS_READ 3\n"
        "#define REPAIR_SYS_WRITE 4\n"
        "#define REPAIR_SYS_CLOSE 6\n"
        "#define REPAIR_SYS_LSEEK 19\n"
        "#define REPAIR_SYS_OPENAT 322\n"
        "#define REPAIR_O_CREAT_WRONLY 0x41\n"
        "#define REPAIR_O_CREAT_APPEND_WRONLY 0x441\n"
        "#define REPAIR_SYSCALL3(number, argument0, argument1, argument2) "
        "({ \\\n"
        "    register long syscall_number asm(\"r7\") = (long)(number); \\\n"
        "    register long syscall_argument0 asm(\"r0\") = "
        "(long)(argument0); \\\n"
        "    register long syscall_argument1 asm(\"r1\") = "
        "(long)(argument1); \\\n"
        "    register long syscall_argument2 asm(\"r2\") = "
        "(long)(argument2); \\\n"
        "    __asm__ volatile(\"svc #0\\n\\t\" \\\n"
        "                     : \"+r\"(syscall_argument0) \\\n"
        "                     : \"r\"(syscall_number), "
        "\"r\"(syscall_argument1), \\\n"
        "                       \"r\"(syscall_argument2) \\\n"
        "                     : \"memory\"); \\\n"
        "    syscall_argument0; })\n"
        "#define REPAIR_SYSCALL4(number, argument0, argument1, argument2, "
        "argument3) "
        "({ \\\n"
        "    register long syscall_number asm(\"r7\") = (long)(number); \\\n"
        "    register long syscall_argument0 asm(\"r0\") = "
        "(long)(argument0); \\\n"
        "    register long syscall_argument1 asm(\"r1\") = "
        "(long)(argument1); \\\n"
        "    register long syscall_argument2 asm(\"r2\") = "
        "(long)(argument2); \\\n"
        "    register long syscall_argument3 asm(\"r3\") = "
        "(long)(argument3); \\\n"
        "    __asm__ volatile(\"svc #0\\n\\t\" \\\n"
        "                     : \"+r\"(syscall_argument0) \\\n"
        "                     : \"r\"(syscall_number), "
        "\"r\"(syscall_argument1), \\\n"
        "                       \"r\"(syscall_argument2), "
        "\"r\"(syscall_argument3) \\\n"
        "                     : \"memory\"); \\\n"
        "    syscall_argument0; })\n"
    )

    @classmethod
    def _syscall_preamble(cls, architecture: str | None = None) -> str:
        """Return direct-syscall macros for the target architecture."""
        return (cls._ARM32_DIRECT_SYSCALL3 if architecture == "arm32le"
                else cls._DIRECT_SYSCALL3)

    @classmethod
    def _runtime_capacity_entry_guest_path(cls, site: int) -> str:
        return "/tmp/PSE" + f"{site & 0xffffffff:08x}"

    @classmethod
    def _runtime_capacity_complete_guest_path(cls, site: int) -> str:
        return "/tmp/PSF" + f"{site & 0xffffffff:08x}"

    @classmethod
    def _patch_site_hit_guest_path(cls, site: int) -> str:
        return "/tmp/PSH" + f"{site & 0xffffffff:08x}"

    @classmethod
    def _patch_site_hit_proposal(cls, edit: dict,
                                 architecture: str | None = None) -> dict:
        """Build a controller-only wrapper that observes a call-site hit.

        The marker is emitted with direct Linux syscalls and the wrapper
        always returns 0, so the original callee still executes.  This is
        diagnostic evidence only and is never treated as a repair.
        """
        baseline = edit.get("_baseline_path")
        if baseline is None:
            raise RepairError(
                "preparation_failed",
                "Patch-site probe needs baseline target bytes")
        baseline_bytes = Path(baseline).read_bytes()
        baseline_architecture = (
            architecture_for_elf_bytes(baseline_bytes[:64], strict_abi=False)
            or architecture or "mips32be")
        probe_arch = architecture or baseline_architecture
        site = edit["site"]
        marker = cls._patch_site_hit_marker(site)
        guest_path = cls._patch_site_hit_guest_path(site)
        assignments = "\n".join(
            f"    message[{index}] = {byte};" for index, byte in enumerate(marker))
        path_bytes = guest_path.encode("ascii") + b"\x00"
        path_assignments = "\n".join(
            f"    path[{index}] = {byte};"
            for index, byte in enumerate(path_bytes))
        source = cls._syscall_preamble(probe_arch) + (
            "int repair_entry(unsigned int a0, unsigned int a1,\n"
            "                unsigned int a2, unsigned int a3) {\n"
            "    volatile char message[24];\n"
            "    volatile char path[17];\n"
            "    volatile unsigned int observed[4];\n"
            "    int fd;\n"
            f"{assignments}\n"
            f"{path_assignments}\n"
            "    observed[0] = a0;\n"
            "    observed[1] = a1;\n"
            "    observed[2] = a2;\n"
            "    observed[3] = a3;\n"
            "    fd = (int) REPAIR_SYSCALL4(\n"
            "        REPAIR_SYS_OPENAT, -100, (long) path, "
            "REPAIR_O_CREAT_APPEND_WRONLY, 0600);\n"
            "    if (fd >= 0) {\n"
            "        (void) REPAIR_SYSCALL3(\n"
            "            REPAIR_SYS_WRITE, fd, (long) message, 24);\n"
            "        (void) REPAIR_SYSCALL3(\n"
            "            REPAIR_SYS_WRITE, fd, (long) observed, 16);\n"
            "        (void) REPAIR_SYSCALL3(REPAIR_SYS_CLOSE, fd, 0, 0);\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
        )
        sequence = None
        with architecture_backend(baseline_architecture).analyze_elf(
                baseline) as analysis:
            try:
                sequence = analysis.indirect_call_at(
                    int(edit["site"])).get("sequence")
            except ValueError:
                sequence = None
        diagnostic = {
            "site": site,
            "expected_hex": edit["expected_hex"],
            "evidence": edit.get("evidence", []),
            "mode": "wrapper",
            "contract": {
                "abi": (
                    "direct-JAL diagnostic marker receives the original "
                    "helper arguments"
                    if sequence == "direct_jal" else
                    "wrapper receives the original callee arguments"),
                "bounds": (
                    "appends one bounded 40-byte diagnostic record; does "
                    "not dereference arguments or mutate request memory"),
                "preserve": (
                    "always returns 0 and invokes the original direct helper"
                    if sequence == "direct_jal" else
                    "always returns 0 and invokes the original callee"),
                "invalid": (
                    "direct-JAL diagnostic return values follow the wrapper "
                    "contract; this probe always returns 0"
                    if sequence == "direct_jal" else
                    "diagnostic-only; does not repair any input"),
            },
            "source": source,
        }
        return {"edits": [diagnostic], "diagnostic": True}

    @classmethod
    def _direct_capacity_proposal(cls, edit: dict, argument_index: int,
                                  bound: int,
                                  architecture: str = "mips32be") -> dict:
        """Emit bounded bytes by direct write, avoiding /proc address bias."""
        site = int(edit["site"])
        marker = cls._patch_site_hit_marker(site)
        output_path = cls._runtime_capacity_guest_path(site).encode(
            "ascii") + b"\x00"
        maps_path = b"/proc/self/maps\x00"
        entry_path = cls._runtime_capacity_entry_guest_path(site).encode(
            "ascii") + b"\x00"
        complete_path = cls._runtime_capacity_complete_guest_path(site).encode(
            "ascii") + b"\x00"
        is_return = argument_index == -1

        def char_literal(byte: int) -> str:
            if byte == 0x27:
                return r"'\''"
            if byte == 0x5c:
                return r"'\\'"
            if 0x20 <= byte < 0x7f:
                return f"'{chr(byte)}'"
            return str(byte)

        def assignments(name: str, value: bytes) -> str:
            if isinstance(value, str):
                value = value.encode("ascii")
            return "\n".join(
                f"    {name}[{index}] = {char_literal(byte)};"
                for index, byte in enumerate(value))

        signature = (
            "unsigned int pointer" if is_return else
            "unsigned int a0, unsigned int a1, unsigned int a2, "
            "unsigned int a3"
        )
        pointer_decl = "" if is_return else "    unsigned int pointer;\n"
        pointer_select = "" if is_return else f"    pointer = a{argument_index};"
        stage_arrays = (
            f"    volatile char entry_path[{len(entry_path)}];\n"
            f"    volatile char complete_path[{len(complete_path)}];\n"
            if is_return else ""
        )
        stage_setup = (
            f"{assignments('entry_path', entry_path)}\n"
            f"{assignments('complete_path', complete_path)}\n"
            if is_return else ""
        )
        stage_entry = "" if not is_return else f"""
    result = REPAIR_SYSCALL4(
        REPAIR_SYS_OPENAT, -100, (long) entry_path, REPAIR_O_CREAT_APPEND_WRONLY, 0600);
    fd = (int) result;
    if (fd >= 0) {{
        (void) REPAIR_SYSCALL3(REPAIR_SYS_WRITE, fd, (long) record, {len(marker)});
        (void) REPAIR_SYSCALL3(REPAIR_SYS_CLOSE, fd, 0, 0);
    }}
"""
        stage_complete = "" if not is_return else f"""
    result = REPAIR_SYSCALL4(
        REPAIR_SYS_OPENAT, -100, (long) complete_path, REPAIR_O_CREAT_APPEND_WRONLY, 0600);
    fd = (int) result;
    if (fd >= 0) {{
        (void) REPAIR_SYSCALL3(REPAIR_SYS_WRITE, fd, (long) record, {len(marker)});
        (void) REPAIR_SYSCALL3(REPAIR_SYS_CLOSE, fd, 0, 0);
    }}
"""
        source = cls._syscall_preamble(architecture) + (
            f"int repair_entry({signature}) {{\n"
            "    volatile char record[32];\n"
            f"    volatile char output_path[{len(output_path)}];\n"
            f"    volatile char maps_path[{len(maps_path)}];\n"
            "    volatile char map_block[128];\n"
            f"{stage_arrays}"
            "    long result = -14;\n"
            "    long record_start = -1;\n"
            "    int fd = -1;\n"
            "    int output_fd = -1;\n"
            "    int maps_fd = -1;\n"
            f"{assignments('record', marker)}\n"
            f"{assignments('output_path', output_path)}\n"
            f"{assignments('maps_path', maps_path)}\n"
            f"{stage_setup}"
            f"{pointer_decl}"
            f"{pointer_select}\n"
            "    record[24] = (unsigned char) ((pointer >> 24) & 255u);\n"
            "    record[25] = (unsigned char) ((pointer >> 16) & 255u);\n"
            "    record[26] = (unsigned char) ((pointer >> 8) & 255u);\n"
            "    record[27] = (unsigned char) (pointer & 255u);\n"
            "    record[28] = 255; record[29] = 255; record[30] = 255; "
            "record[31] = 255;\n"
            f"{stage_entry}"
            "    output_fd = (int) REPAIR_SYSCALL4("
            "REPAIR_SYS_OPENAT, -100, (long) output_path, "
            "REPAIR_O_CREAT_WRONLY, 0600);\n"
            "    if (output_fd >= 0) {\n"
            "        record_start = REPAIR_SYSCALL3("
            "REPAIR_SYS_LSEEK, output_fd, 0, 2);\n"
            "    }\n"
            "    if (output_fd >= 0) {\n"
            "        (void) REPAIR_SYSCALL3(REPAIR_SYS_WRITE, output_fd, "
            "(long) record, 32);\n"
            "        if (pointer != 0) {\n"
            f"            result = REPAIR_SYSCALL3(REPAIR_SYS_WRITE, output_fd, "
            f"(long) pointer, {bound});\n"
            "        }\n"
            "        record[28] = (unsigned char) "
            "((result >> 24) & 255u);\n"
            "        record[29] = (unsigned char) "
            "((result >> 16) & 255u);\n"
            "        record[30] = (unsigned char) "
            "((result >> 8) & 255u);\n"
            "        record[31] = (unsigned char) (result & 255u);\n"
            "        maps_fd = (int) REPAIR_SYSCALL4("
            "REPAIR_SYS_OPENAT, -100, (long) maps_path, 0, 0);\n"
            "        while (maps_fd >= 0) {\n"
            "            result = REPAIR_SYSCALL3("
            "REPAIR_SYS_READ, maps_fd, (long) map_block, 128);\n"
            "            if (result <= 0) { break; }\n"
            "            (void) REPAIR_SYSCALL3("
            "REPAIR_SYS_WRITE, output_fd, (long) map_block, result);\n"
            "        }\n"
            "        if (maps_fd >= 0) {\n"
            "            (void) REPAIR_SYSCALL3(REPAIR_SYS_CLOSE, maps_fd, 0, 0);\n"
            "        }\n"
            "        (void) REPAIR_SYSCALL3("
            "REPAIR_SYS_LSEEK, output_fd, record_start + 28, 0);\n"
            "        (void) REPAIR_SYSCALL3("
            "REPAIR_SYS_WRITE, output_fd, (long) (record + 28), 4);\n"
            "        (void) REPAIR_SYSCALL3(REPAIR_SYS_CLOSE, output_fd, 0, 0);\n"
            "    }\n"
            f"{stage_complete}"
            "    return 0;\n"
            "}\n"
        )
        diagnostic = {
            "site": site,
            "expected_hex": edit["expected_hex"],
            "evidence": list(edit.get("evidence", [])),
            "mode": "wrapper",
            "contract": {
                "abi": (
                    "controller diagnostic observes the original lookup "
                    "return value" if is_return else
                    f"controller diagnostic observes original argument "
                    f"${argument_index}"),
                "bounds": (
                    f"directly writes at most {bound} bytes from the "
                    "observed pointer to the controller marker; captures "
                    "maps; never writes request memory"),
                "preserve": (
                    "always restores and returns the original lookup result"
                    if is_return else
                    "always returns 0 and calls the original target"),
                "invalid": "read-only diagnostic; does not repair any input",
            },
            "source": source,
        }
        if is_return:
            diagnostic["effect"] = {
                "kind": "diagnostic_return_capacity",
                "bound": int(bound),
                "evidence": list(edit.get("evidence", [])),
                "observation_method": "direct_bounded_write",
            }
        return {"edits": [diagnostic], "diagnostic": True}

    @classmethod
    def _runtime_capacity_proposal(cls, edit: dict, argument_index: int,
                                   bound: int,
                                   architecture: str = "mips32be") -> dict:
        """Build a read-only bounded argument-prefix observation probe.

        The wrapper reads only through ``/proc/self/mem`` and streams
        ``/proc/self/maps`` beside each pointer.  It never dereferences an
        arbitrary pointer directly and never writes request memory.
        """
        if argument_index in {-1, 0, 1, 2, 3}:
            return cls._direct_capacity_proposal(
                edit, argument_index, bound, architecture=architecture)
        if argument_index == -1:
            return cls._return_capacity_proposal(edit, bound)
        site = edit["site"]
        marker = cls._patch_site_hit_marker(site)
        guest_path = cls._runtime_capacity_guest_path(site)
        record_size = len(marker) + 8 + bound
        marker_assignments = "\n".join(
            f"    record[{index}] = {byte};"
            for index, byte in enumerate(marker))
        output_path = guest_path.encode("ascii") + b"\x00"
        output_assignments = "\n".join(
            f"    output_path[{index}] = {byte};"
            for index, byte in enumerate(output_path))
        mem_path = b"/proc/self/mem\x00"
        mem_assignments = "\n".join(
            f"    mem_path[{index}] = {byte};"
            for index, byte in enumerate(mem_path))
        maps_path = b"/proc/self/maps\x00"
        maps_assignments = "\n".join(
            f"    maps_path[{index}] = {byte};"
            for index, byte in enumerate(maps_path))
        if argument_index == -1:
            return cls._return_capacity_proposal(edit, bound)
        pointer_select = {
            0: "pointer = a0;",
            1: "pointer = a1;",
            2: "pointer = a2;",
            3: "pointer = a3;",
        }[argument_index]
        source = (
            "int repair_entry(unsigned int a0, unsigned int a1,\n"
            "                unsigned int a2, unsigned int a3) {\n"
            f"    volatile char record[{record_size}];\n"
            f"    volatile char output_path[{len(output_path)}];\n"
            f"    volatile char mem_path[{len(mem_path)}];\n"
            f"    volatile char maps_path[{len(maps_path)}];\n"
            "    volatile char map_block[128];\n"
            "    unsigned int pointer = 0;\n"
            "    long result;\n"
            "    int output_fd = -1;\n"
            "    int mem_fd = -1;\n"
            "    int maps_fd = -1;\n"
            "    int index;\n"
            f"{marker_assignments}\n"
            f"{output_assignments}\n"
            f"{mem_assignments}\n"
            f"{maps_assignments}\n"
            f"    {pointer_select}\n"
            f"    record[{len(marker)}] = "
            "((pointer >> 24) & 255u);\n"
            f"    record[{len(marker) + 1}] = "
            "((pointer >> 16) & 255u);\n"
            f"    record[{len(marker) + 2}] = "
            "((pointer >> 8) & 255u);\n"
            f"    record[{len(marker) + 3}] = (pointer & 255u);\n"
            f"    record[{len(marker) + 4}] = 255;\n"
            f"    record[{len(marker) + 5}] = 255;\n"
            f"    record[{len(marker) + 6}] = 255;\n"
            f"    record[{len(marker) + 7}] = 255;\n"
            "    register long syscall_number asm(\"$2\") = 4288;\n"
            "    register long open_dirfd asm(\"$4\") = -100;\n"
            "    register long open_path asm(\"$5\") = (long) mem_path;\n"
            "    register long open_flags asm(\"$6\") = 0;\n"
            "    register long open_mode asm(\"$7\") = 0;\n"
            "    __asm__ volatile(\"syscall\\n\\t\"\n"
            "                     : \"+r\"(syscall_number)\n"
            "                     : \"r\"(open_dirfd), \"r\"(open_path),\n"
            "                       \"r\"(open_flags), \"r\"(open_mode)\n"
            "                     : \"$1\", \"$3\", \"$8\", \"$9\", \"$10\", "
            "\"$11\",\n"
            "                       \"$12\", \"$13\", \"$14\", \"$15\", "
            "\"$24\", \"$25\",\n"
            "                       \"memory\");\n"
            "    result = syscall_number;\n"
            "    mem_fd = (int) result;\n"
            "    if (mem_fd >= 0 && pointer != 0) {\n"
            "        register long seek_number asm(\"$2\") = 4019;\n"
            "        register long seek_fd asm(\"$4\") = mem_fd;\n"
            "        register long seek_offset asm(\"$5\") = (long) pointer;\n"
            "        register long seek_whence asm(\"$6\") = 0;\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(seek_number)\n"
            "                         : \"r\"(seek_fd), \"r\"(seek_offset),\n"
            "                           \"r\"(seek_whence)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", \"$14\", "
            "\"$15\", \"$24\",\n"
            "                           \"$25\", \"memory\");\n"
            "        result = seek_number;\n"
            "        if (result >= 0) {\n"
            "            register long read_number asm(\"$2\") = 4003;\n"
            "            register long read_fd asm(\"$4\") = mem_fd;\n"
            "            register long read_buffer asm(\"$5\") =\n"
            f"                (long) (record + {len(marker) + 8});\n"
            f"            register long read_size asm(\"$6\") = {bound};\n"
            "            __asm__ volatile(\"syscall\\n\\t\"\n"
            "                             : \"+r\"(read_number)\n"
            "                             : \"r\"(read_fd), \"r\"(read_buffer),\n"
            "                               \"r\"(read_size)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            result = read_number;\n"
            "        }\n"
            f"        record[{len(marker) + 4}] = "
            "((result >> 24) & 255u);\n"
            f"        record[{len(marker) + 5}] = "
            "((result >> 16) & 255u);\n"
            f"        record[{len(marker) + 6}] = "
            "((result >> 8) & 255u);\n"
            f"        record[{len(marker) + 7}] = (result & 255u);\n"
            "    }\n"
            "    if (mem_fd >= 0) {\n"
            "        register long close_number asm(\"$2\") = 4006;\n"
            "        register long close_fd asm(\"$4\") = mem_fd;\n"
            "        __asm__ volatile(\"syscall\"\n"
            "                         : \"+r\"(close_number)\n"
            "                         : \"r\"(close_fd)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", \"$14\", "
            "\"$15\", \"$24\", \"$25\",\n"
            "                           \"memory\");\n"
            "        (void) close_number;\n"
            "    }\n"
            "    register long output_number asm(\"$2\") = 4288;\n"
            "    register long output_dirfd asm(\"$4\") = -100;\n"
            "    register long output_path_reg asm(\"$5\") = (long) output_path;\n"
            "    register long output_flags asm(\"$6\") = 0x109;\n"
            "    register long output_mode asm(\"$7\") = 0600;\n"
            "    __asm__ volatile(\"syscall\\n\\t\"\n"
            "                     : \"+r\"(output_number)\n"
            "                     : \"r\"(output_dirfd), "
            "\"r\"(output_path_reg),\n"
            "                       \"r\"(output_flags), \"r\"(output_mode)\n"
            "                     : \"$1\", \"$3\", \"$8\", \"$9\", \"$10\", "
            "\"$11\",\n"
            "                       \"$12\", \"$13\", \"$14\", \"$15\", "
            "\"$24\", \"$25\",\n"
            "                       \"memory\");\n"
            "    result = output_number;\n"
            "    output_fd = (int) result;\n"
            "    if (output_fd >= 0) {\n"
            "        register long write_number asm(\"$2\") = 4004;\n"
            "        register long write_fd asm(\"$4\") = output_fd;\n"
            "        register long write_buffer asm(\"$5\") = (long) record;\n"
            f"        register long write_size asm(\"$6\") = {record_size};\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(write_number)\n"
            "                         : \"r\"(write_fd), \"r\"(write_buffer),\n"
            "                           \"r\"(write_size)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", \"$14\", "
            "\"$15\",\n"
            "                           \"$24\", \"$25\", \"memory\");\n"
            "        (void) write_number;\n"
            "        register long maps_number asm(\"$2\") = 4288;\n"
            "        register long maps_dirfd asm(\"$4\") = -100;\n"
            "        register long maps_path_reg asm(\"$5\") = (long) maps_path;\n"
            "        register long maps_flags asm(\"$6\") = 0;\n"
            "        register long maps_mode asm(\"$7\") = 0;\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(maps_number)\n"
            "                         : \"r\"(maps_dirfd), "
            "\"r\"(maps_path_reg),\n"
            "                           \"r\"(maps_flags), \"r\"(maps_mode)\n"
            "                         : \"$1\", \"$3\", \"$8\", \"$9\", "
            "\"$10\", \"$11\",\n"
            "                           \"$12\", \"$13\", \"$14\", \"$15\", "
            "\"$24\", \"$25\",\n"
            "                           \"memory\");\n"
            "        result = maps_number;\n"
            "        maps_fd = (int) result;\n"
            "        while (maps_fd >= 0) {\n"
            "            register long map_read_number asm(\"$2\") = 4003;\n"
            "            register long map_read_fd asm(\"$4\") = maps_fd;\n"
            "            register long map_read_buffer asm(\"$5\") = (long) map_block;\n"
            "            register long map_read_size asm(\"$6\") = 128;\n"
            "            __asm__ volatile(\"syscall\\n\\t\"\n"
            "                             : \"+r\"(map_read_number)\n"
            "                             : \"r\"(map_read_fd), "
            "\"r\"(map_read_buffer),\n"
            "                               \"r\"(map_read_size)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            result = map_read_number;\n"
            "            if (result <= 0) { break; }\n"
            "            register long map_write_number asm(\"$2\") = 4004;\n"
            "            register long map_write_fd asm(\"$4\") = output_fd;\n"
            "            register long map_write_buffer asm(\"$5\") = "
            "(long) map_block;\n"
            "            register long map_write_size asm(\"$6\") = result;\n"
            "            __asm__ volatile(\"syscall\\n\\t\"\n"
            "                             : \"+r\"(map_write_number)\n"
            "                             : \"r\"(map_write_fd), "
            "\"r\"(map_write_buffer),\n"
            "                               \"r\"(map_write_size)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            (void) map_write_number;\n"
            "        }\n"
            "        if (maps_fd >= 0) {\n"
            "            register long maps_close_number asm(\"$2\") = 4006;\n"
            "            register long maps_close_fd asm(\"$4\") = maps_fd;\n"
            "            __asm__ volatile(\"syscall\"\n"
            "                             : \"+r\"(maps_close_number)\n"
            "                             : \"r\"(maps_close_fd)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            (void) maps_close_number;\n"
            "        }\n"
            "        register long output_close_number asm(\"$2\") = 4006;\n"
            "        register long output_close_fd asm(\"$4\") = output_fd;\n"
            "        __asm__ volatile(\"syscall\"\n"
            "                         : \"+r\"(output_close_number)\n"
            "                         : \"r\"(output_close_fd)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", \"$14\", "
            "\"$15\", \"$24\",\n"
            "                           \"$25\", \"memory\");\n"
            "        (void) output_close_number;\n"
            "    }\n"
            "    (void) index;\n"
            "    return 0;\n"
            "}\n"
        )
        diagnostic = {
            "site": site,
            "expected_hex": edit["expected_hex"],
            "evidence": edit.get("evidence", []),
            "mode": "wrapper",
            "contract": {
                "abi": (
                    "controller diagnostic observes an original callee return "
                    "value" if argument_index == -1 else
                    "controller diagnostic receives original arguments"),
                "bounds": (
                    f"reads at most {bound} bytes through /proc/self/mem; "
                    "captures maps; never writes request memory"),
                "preserve": (
                    "observes the original callee result and returns 0"
                    if argument_index == -1 else
                    "always returns 0 and calls the original target"),
                "invalid": "read-only diagnostic; does not repair any input",
            },
            "source": source,
        }
        return {"edits": [diagnostic], "diagnostic": True}

    @classmethod
    def _return_capacity_proposal(cls, edit: dict, bound: int) -> dict:
        """Observe the result *after* the controller calls the original lookup."""
        site = edit["site"]
        marker = cls._patch_site_hit_marker(site)
        guest_path = cls._runtime_capacity_guest_path(site)
        record_size = len(marker) + 8 + bound
        marker_assignments = "\n".join(
            f"    record[{index}] = {byte};"
            for index, byte in enumerate(marker))
        output_path = guest_path.encode("ascii") + b"\x00"
        output_assignments = "\n".join(
            f"    output_path[{index}] = {byte};"
            for index, byte in enumerate(output_path))
        mem_path = b"/proc/self/mem\x00"
        mem_assignments = "\n".join(
            f"    mem_path[{index}] = {byte};"
            for index, byte in enumerate(mem_path))
        maps_path = b"/proc/self/maps\x00"
        maps_assignments = "\n".join(
            f"    maps_path[{index}] = {byte};"
            for index, byte in enumerate(maps_path))
        entry_path = cls._runtime_capacity_entry_guest_path(
            int(edit["site"])).encode("ascii") + b"\x00"
        entry_assignments = "\n".join(
            f"    entry_path[{index}] = {byte};"
            for index, byte in enumerate(entry_path))
        complete_path = cls._runtime_capacity_complete_guest_path(
            int(edit["site"])).encode("ascii") + b"\x00"
        complete_assignments = "\n".join(
            f"    complete_path[{index}] = {byte};"
            for index, byte in enumerate(complete_path))
        source = (
            "int repair_entry(unsigned int pointer) {\n"
            f"    volatile char record[{record_size}];\n"
            f"    volatile char output_path[{len(output_path)}];\n"
            f"    volatile char mem_path[{len(mem_path)}];\n"
            f"    volatile char maps_path[{len(maps_path)}];\n"
            f"    volatile char entry_path[{len(entry_path)}];\n"
            f"    volatile char complete_path[{len(complete_path)}];\n"
            "    volatile char map_block[128];\n"
            "    long result;\n"
            "    int output_fd = -1;\n"
            "    int mem_fd = -1;\n"
            "    int maps_fd = -1;\n"
            f"{marker_assignments}\n"
            f"{output_assignments}\n"
            f"{mem_assignments}\n"
            f"{maps_assignments}\n"
            f"{entry_assignments}\n"
            f"{complete_assignments}\n"
            "    register long entry_number asm(\"$2\") = 4288;\n"
            "    register long entry_dirfd asm(\"$4\") = -100;\n"
            "    register long entry_path_reg asm(\"$5\") = (long) entry_path;\n"
            "    register long entry_flags asm(\"$6\") = 0x109;\n"
            "    register long entry_mode asm(\"$7\") = 0600;\n"
            "    __asm__ volatile(\"syscall\\n\\t\"\n"
            "                     : \"+r\"(entry_number)\n"
            "                     : \"r\"(entry_dirfd), "
            "\"r\"(entry_path_reg),\n"
            "                       \"r\"(entry_flags), "
            "\"r\"(entry_mode)\n"
            "                     : \"$1\", \"$3\", \"$8\", \"$9\", "
            "\"$10\",\n"
            "                       \"$11\", \"$12\", \"$13\", \"$14\", "
            "\"$15\", \"$24\",\n"
            "                       \"$25\", \"memory\");\n"
            "    result = entry_number;\n"
            "    if (result >= 0) {\n"
            "        register long entry_fd asm(\"$4\") = result;\n"
            "        register long entry_write_number asm(\"$2\") = 4004;\n"
            "        register long entry_write_buffer asm(\"$5\") = (long) record;\n"
            f"        register long entry_write_size asm(\"$6\") = {len(marker)};\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(entry_write_number)\n"
            "                         : \"r\"(entry_fd), "
            "\"r\"(entry_write_buffer),\n"
            "                           \"r\"(entry_write_size)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                           \"$24\", \"$25\", \"memory\");\n"
            "        register long entry_close_number asm(\"$2\") = 4006;\n"
            "        register long entry_close_fd asm(\"$4\") = entry_fd;\n"
            "        __asm__ volatile(\"syscall\"\n"
            "                         : \"+r\"(entry_close_number)\n"
            "                         : \"r\"(entry_close_fd)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                           \"$24\", \"$25\", \"memory\");\n"
            "        (void) entry_close_number;\n"
            "    }\n"
            "    record["
            f"{len(marker)}] = ((pointer >> 24) & 255u);\n"
            "    record["
            f"{len(marker) + 1}] = ((pointer >> 16) & 255u);\n"
            "    record["
            f"{len(marker) + 2}] = ((pointer >> 8) & 255u);\n"
            f"    record[{len(marker) + 3}] = (pointer & 255u);\n"
            f"    record[{len(marker) + 4}] = 255;\n"
            f"    record[{len(marker) + 5}] = 255;\n"
            f"    record[{len(marker) + 6}] = 255;\n"
            f"    record[{len(marker) + 7}] = 255;\n"
            "    register long open_number asm(\"$2\") = 4288;\n"
            "    register long open_dirfd asm(\"$4\") = -100;\n"
            "    register long open_path asm(\"$5\") = (long) mem_path;\n"
            "    register long open_flags asm(\"$6\") = 0;\n"
            "    register long open_mode asm(\"$7\") = 0;\n"
            "    __asm__ volatile(\"syscall\\n\\t\"\n"
            "                     : \"+r\"(open_number)\n"
            "                     : \"r\"(open_dirfd), \"r\"(open_path),\n"
            "                       \"r\"(open_flags), \"r\"(open_mode)\n"
            "                     : \"$1\", \"$3\", \"$8\", \"$9\", \"$10\", "
            "\"$11\",\n"
            "                       \"$12\", \"$13\", \"$14\", \"$15\", "
            "\"$24\", \"$25\",\n"
            "                       \"memory\");\n"
            "    result = open_number;\n"
            "    mem_fd = (int) result;\n"
            "    if (mem_fd >= 0 && pointer != 0) {\n"
            "        register long seek_number asm(\"$2\") = 4019;\n"
            "        register long seek_fd asm(\"$4\") = mem_fd;\n"
            "        register long seek_offset asm(\"$5\") = (long) pointer;\n"
            "        register long seek_whence asm(\"$6\") = 0;\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(seek_number)\n"
            "                         : \"r\"(seek_fd), \"r\"(seek_offset),\n"
            "                           \"r\"(seek_whence)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\", \"$24\",\n"
            "                           \"$25\", \"memory\");\n"
            "        result = seek_number;\n"
            "        if (result >= 0) {\n"
            "            register long read_number asm(\"$2\") = 4003;\n"
            "            register long read_fd asm(\"$4\") = mem_fd;\n"
            "            register long read_buffer asm(\"$5\") =\n"
            f"                (long) (record + {len(marker) + 8});\n"
            f"            register long read_size asm(\"$6\") = {bound};\n"
            "            __asm__ volatile(\"syscall\\n\\t\"\n"
            "                             : \"+r\"(read_number)\n"
            "                             : \"r\"(read_fd), \"r\"(read_buffer),\n"
            "                               \"r\"(read_size)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            result = read_number;\n"
            "        }\n"
            f"        record[{len(marker) + 4}] = "
            "((result >> 24) & 255u);\n"
            f"        record[{len(marker) + 5}] = "
            "((result >> 16) & 255u);\n"
            f"        record[{len(marker) + 6}] = "
            "((result >> 8) & 255u);\n"
            f"        record[{len(marker) + 7}] = (result & 255u);\n"
            "    }\n"
            "    if (mem_fd >= 0) {\n"
            "        register long mem_close_number asm(\"$2\") = 4006;\n"
            "        register long mem_close_fd asm(\"$4\") = mem_fd;\n"
            "        __asm__ volatile(\"syscall\"\n"
            "                         : \"+r\"(mem_close_number)\n"
            "                         : \"r\"(mem_close_fd)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\", \"$24\",\n"
            "                           \"$25\", \"memory\");\n"
            "        (void) mem_close_number;\n"
            "    }\n"
            "    register long output_number asm(\"$2\") = 4288;\n"
            "    register long output_dirfd asm(\"$4\") = -100;\n"
            "    register long output_path_reg asm(\"$5\") = (long) output_path;\n"
            "    register long output_flags asm(\"$6\") = 0x109;\n"
            "    register long output_mode asm(\"$7\") = 0600;\n"
            "    __asm__ volatile(\"syscall\\n\\t\"\n"
            "                     : \"+r\"(output_number)\n"
            "                     : \"r\"(output_dirfd), "
            "\"r\"(output_path_reg),\n"
            "                       \"r\"(output_flags), "
            "\"r\"(output_mode)\n"
            "                     : \"$1\", \"$3\", \"$8\", \"$9\", "
            "\"$10\", \"$11\",\n"
            "                       \"$12\", \"$13\", \"$14\", \"$15\", "
            "\"$24\", \"$25\",\n"
            "                       \"memory\");\n"
            "    result = output_number;\n"
            "    output_fd = (int) result;\n"
            "    if (output_fd >= 0) {\n"
            "        register long write_number asm(\"$2\") = 4004;\n"
            "        register long write_fd asm(\"$4\") = output_fd;\n"
            "        register long write_buffer asm(\"$5\") = (long) record;\n"
            f"        register long write_size asm(\"$6\") = {record_size};\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(write_number)\n"
            "                         : \"r\"(write_fd), "
            "\"r\"(write_buffer),\n"
            "                           \"r\"(write_size)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                           \"$24\", \"$25\", \"memory\");\n"
            "        (void) write_number;\n"
            "        register long maps_number asm(\"$2\") = 4288;\n"
            "        register long maps_dirfd asm(\"$4\") = -100;\n"
            "        register long maps_path_reg asm(\"$5\") = (long) maps_path;\n"
            "        register long maps_flags asm(\"$6\") = 0;\n"
            "        register long maps_mode asm(\"$7\") = 0;\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(maps_number)\n"
            "                         : \"r\"(maps_dirfd), "
            "\"r\"(maps_path_reg),\n"
            "                           \"r\"(maps_flags), "
            "\"r\"(maps_mode)\n"
            "                         : \"$1\", \"$3\", \"$8\", \"$9\", "
            "\"$10\", \"$11\",\n"
            "                       \"$12\", \"$13\", \"$14\", \"$15\", "
            "\"$24\", \"$25\",\n"
            "                       \"memory\");\n"
            "        result = maps_number;\n"
            "        maps_fd = (int) result;\n"
            "        while (maps_fd >= 0) {\n"
            "            register long map_read_number asm(\"$2\") = 4003;\n"
            "            register long map_read_fd asm(\"$4\") = maps_fd;\n"
            "            register long map_read_buffer asm(\"$5\") = (long) map_block;\n"
            "            register long map_read_size asm(\"$6\") = 128;\n"
            "            __asm__ volatile(\"syscall\\n\\t\"\n"
            "                             : \"+r\"(map_read_number)\n"
            "                             : \"r\"(map_read_fd), "
            "\"r\"(map_read_buffer),\n"
            "                               \"r\"(map_read_size)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            result = map_read_number;\n"
            "            if (result <= 0) { break; }\n"
            "            register long map_write_number asm(\"$2\") = 4004;\n"
            "            register long map_write_fd asm(\"$4\") = output_fd;\n"
            "            register long map_write_buffer asm(\"$5\") = "
            "(long) map_block;\n"
            "            register long map_write_size asm(\"$6\") = result;\n"
            "            __asm__ volatile(\"syscall\\n\\t\"\n"
            "                             : \"+r\"(map_write_number)\n"
            "                             : \"r\"(map_write_fd), "
            "\"r\"(map_write_buffer),\n"
            "                               \"r\"(map_write_size)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            (void) map_write_number;\n"
            "        }\n"
            "        if (maps_fd >= 0) {\n"
            "            register long maps_close_number asm(\"$2\") = 4006;\n"
            "            register long maps_close_fd asm(\"$4\") = maps_fd;\n"
            "            __asm__ volatile(\"syscall\"\n"
            "                             : \"+r\"(maps_close_number)\n"
            "                             : \"r\"(maps_close_fd)\n"
            "                             : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                               \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                               \"$24\", \"$25\", \"memory\");\n"
            "            (void) maps_close_number;\n"
            "        }\n"
            "        register long output_close_number asm(\"$2\") = 4006;\n"
            "        register long output_close_fd asm(\"$4\") = output_fd;\n"
            "        __asm__ volatile(\"syscall\"\n"
            "                         : \"+r\"(output_close_number)\n"
            "                         : \"r\"(output_close_fd)\n"
            "                         : \"$1\", \"$3\", \"$7\", \"$8\", "
            "\"$9\", \"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\", \"$24\",\n"
            "                           \"$25\", \"memory\");\n"
            "        (void) output_close_number;\n"
            "        register long complete_number asm(\"$2\") = 4288;\n"
            "        register long complete_dirfd asm(\"$4\") = -100;\n"
            "        register long complete_path_reg asm(\"$5\") = "
            "(long) complete_path;\n"
            "        register long complete_flags asm(\"$6\") = 0x109;\n"
            "        register long complete_mode asm(\"$7\") = 0600;\n"
            "        __asm__ volatile(\"syscall\\n\\t\"\n"
            "                         : \"+r\"(complete_number)\n"
            "                         : \"r\"(complete_dirfd), "
            "\"r\"(complete_path_reg),\n"
            "                           \"r\"(complete_flags), "
            "\"r\"(complete_mode)\n"
            "                         : \"$1\", \"$3\", \"$8\", \"$9\", "
            "\"$10\",\n"
            "                           \"$11\", \"$12\", \"$13\", "
            "\"$14\", \"$15\",\n"
            "                           \"$24\", \"$25\", \"memory\");\n"
            "        result = complete_number;\n"
            "        if (result >= 0) {\n"
            "            register long complete_fd asm(\"$4\") = result;\n"
            "            register long complete_write_number asm(\"$2\") = 4004;\n"
            "            register long complete_write_buffer asm(\"$5\") = "
            "(long) record;\n"
            f"            register long complete_write_size asm(\"$6\") = "
            f"{len(marker)};\n"
            "            __asm__ volatile(\"syscall\\n\\t\"\n"
            "                             : \"+r\"(complete_write_number)\n"
            "                             : \"r\"(complete_fd), "
            "\"r\"(complete_write_buffer),\n"
            "                               \"r\"(complete_write_size)\n"
            "                             : \"$1\", \"$3\", \"$7\", "
            "\"$8\", \"$9\",\n"
            "                               \"$10\", \"$11\", \"$12\", "
            "\"$13\", \"$14\",\n"
            "                               \"$15\", \"$24\", \"$25\", "
            "\"memory\");\n"
            "            register long complete_close_number asm(\"$2\") = 4006;\n"
            "            register long complete_close_fd asm(\"$4\") = complete_fd;\n"
            "            __asm__ volatile(\"syscall\"\n"
            "                             : \"+r\"(complete_close_number)\n"
            "                             : \"r\"(complete_close_fd)\n"
            "                             : \"$1\", \"$3\", \"$7\", "
            "\"$8\", \"$9\",\n"
            "                               \"$10\", \"$11\", \"$12\", "
            "\"$13\", \"$14\",\n"
            "                               \"$15\", \"$24\", \"$25\", "
            "\"memory\");\n"
            "            (void) complete_close_number;\n"
            "        }\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
        )
        diagnostic = {
            "site": site,
            "expected_hex": edit["expected_hex"],
            "evidence": edit.get("evidence", []),
            "mode": "wrapper",
            "contract": {
                "abi": (
                    "controller return-capacity gate calls the original "
                    "lookup, then passes its result to a read-only observer"
                ),
                "bounds": (
                    f"reads at most {bound} bytes through /proc/self/mem; "
                    "captures maps; never writes request memory"),
                "preserve": (
                    "always restores and returns the original lookup result"
                ),
                "invalid": "read-only diagnostic; does not repair any input",
            },
            "effect": {
                "kind": "diagnostic_return_capacity",
                "bound": int(bound),
                "evidence": list(edit.get("evidence", [])),
            },
            "source": source,
        }
        return {"edits": [diagnostic], "diagnostic": True}

    def _redirect_passthrough_code(self, record: dict,
                                   implant_vaddr: int) -> bytes:
        """Return architecture-validated redirect pass-through machine code."""
        return bytes.fromhex(self._redirect_passthrough_trampoline(
                                 record, implant_vaddr)["code_hex"])

    def _probe_runtime_identity(self) -> dict:
        """Return a compact, stable identity for one probe runtime."""
        identity = {"session_dir": str(self.session_dir)}
        try:
            current = self.control.current_target()
        except (AttributeError, RepairError, OSError):
            current = None
        if isinstance(current, dict):
            identity["target"] = {
                key: current.get(key)
                for key in ("pid", "sha256", "program", "lifecycle",
                            "launch_id")
            }
        return identity

    def _redirect_passthrough_trampoline(self, record: dict,
                                         implant_vaddr: int) -> dict:
        """Build and prove the redirect-only Patch IR trampoline."""
        try:
            return self.architecture_backend.build_patch_trampoline(
                record, "redirect_passthrough", implant_vaddr)
        except ValueError as exc:
            raise RepairError(
                "preparation_failed",
                f"Patch-site redirect pass-through is not encodable: {exc}"
            ) from exc

    def _find_patch_site_hit(self, site: int) -> dict:
        marker = self._patch_site_hit_marker(site)
        guest_path = self._patch_site_hit_guest_path(site)
        contents = None
        marker_file = None
        if self.control is not None:
            candidate = (self.control.session / "runtime"
                         / guest_path.removeprefix("/tmp/"))
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    contents = candidate.read_bytes()
                    if contents == marker or contents.startswith(marker):
                        marker_file = candidate
            except OSError:
                marker_file = None
        if marker_file is not None:
            marker_file.unlink(missing_ok=True)
        argument_observation = None
        if marker_file is not None and len(contents) >= len(marker) + 16:
            raw = contents[len(marker):len(marker) + 16]
            endianness = getattr(
                getattr(self, "architecture_backend", None),
                "endianness", "big")
            words = [int.from_bytes(raw[index:index + 4], endianness)
                     for index in range(0, 16, 4)]
            argument_observation = {
                "mode": "raw_pointer_pass_through",
                "arguments_hex": [f"0x{word:08x}" for word in words],
                "safe_to_write": False,
                "capacity": "not_established",
            }
        return {"marker": marker.decode("ascii").rstrip("\n"),
                "guest_path": guest_path,
                "found": marker_file is not None,
                **({"runtime_argument_observation": argument_observation}
                   if argument_observation is not None else {})}

    def _clear_patch_site_marker(self, site: int) -> None:
        if self.control is None:
            return
        guest_path = self._patch_site_hit_guest_path(site)
        marker_file = (self.control.session / "runtime"
                       / guest_path.removeprefix("/tmp/"))
        marker_file.unlink(missing_ok=True)

    @staticmethod
    def _xml_field_text(body: object, field: str) -> str | None:
        """Text content of the single ``<field>...</field>`` element."""
        if (not isinstance(body, str) or not isinstance(field, str)
                or not re.fullmatch(r"[A-Za-z_][\w.-]*(:[A-Za-z_][\w.-]*)?", field)):
            return None
        pattern = re.compile(
            r"<" + re.escape(field) + r">(.*?)</" + re.escape(field) + r">",
            re.DOTALL)
        matches = list(pattern.finditer(body))
        if len(matches) != 1:
            return None
        return matches[0].group(1)

    @staticmethod
    def _benign_lookup_variant(trigger: dict | None,
                               source_field: str | None) -> dict | None:
        """Same request as the trigger with the looked-up field shortened.

        Only the named target field (XML element, query parameter, or form
        entry) is replaced with a short benign value; method, path, headers,
        auth, and remaining fields are untouched so the request still reaches
        the exact lookup under test. Returns None when the field cannot be
        located unambiguously.
        """
        if not isinstance(trigger, dict) or not isinstance(source_field, str) \
                or not source_field:
            return None
        body = trigger.get("xml_body")
        if isinstance(body, str) and source_field.isalnum():
            pattern = re.compile(
                r"<" + re.escape(source_field) + r">(.*?)</" +
                re.escape(source_field) + r">", re.DOTALL)
            matches = list(pattern.finditer(body))
            if len(matches) == 1:
                match = matches[0]
                shortened = (body[:match.start(1)] + "ok" + body[match.end(1):])
                return {
                    "method": trigger.get("method", "POST"),
                    "path": trigger.get("path", HNAP_PATH),
                    "soap_action": trigger.get("soap_action"),
                    "xml_body": shortened,
                }
        form = trigger.get("form")
        if isinstance(form, dict) and source_field in form:
            variant = dict(trigger)
            variant["form"] = {**form, source_field: "1"}
            variant["id"] = "capacity_benign_lookup"
            variant["expect"] = "response"
            variant.pop("statuses", None)
            variant.pop("contains", None)
            return variant
        path = trigger.get("path")
        if isinstance(path, str) and "?" in path:
            parsed = urlparse(path)
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            replaced = False
            new_pairs: list[tuple[str, str]] = []
            for key, value in pairs:
                if key == source_field:
                    new_pairs.append((key, "1"))
                    replaced = True
                else:
                    new_pairs.append((key, value))
            if replaced:
                variant = dict(trigger)
                variant["path"] = urlunparse(parsed._replace(
                    query=urlencode(new_pairs, safe="/")))
                variant["id"] = "capacity_benign_lookup"
                variant["expect"] = "response"
                variant.pop("statuses", None)
                variant.pop("contains", None)
                return variant
        return None

    def _runtime_capacity_marker_size(self, site: int) -> int:
        """Current size of the guest capacity marker (0 when absent)."""
        if self.control is None:
            return 0
        guest_path = self._runtime_capacity_guest_path(site)
        marker_file = (self.control.session / "runtime"
                       / guest_path.removeprefix("/tmp/"))
        try:
            return max(0, marker_file.stat().st_size)
        except OSError:
            return 0

    def _deploy_verified_target(self, candidate: Path, expected_sha256: str,
                                *, phase: str, layer: str | None = None,
                                audit_path: Path | None = None) -> dict:
        if audit_path is not None:
            append_deployment_audit(audit_path, {
                "time": self._loop_attr("time", time).time(),
                "event": "replace_requested",
                "phase": phase,
                **({"layer": layer} if layer else {}),
                "expected_sha256": expected_sha256,
            })
        result = self.control.replace_target(
            candidate, transaction=self.lock.id if self.lock else None,
            target_rel=self.cfg["firmware"]["target"])
        verification = verify_replacement(
            source=candidate, expected_sha256=expected_sha256,
            rpc_result=result, control=self.control,
            target_rel=self.cfg["firmware"]["target"], phase=phase,
            layer=layer)
        if audit_path is not None:
            append_deployment_audit(audit_path, {
                "time": self._loop_attr("time", time).time(),
                "event": "replacement_verified",
                **verification,
            })
        return verification

    def _restore_baseline_preserving_primary(
            self, audit_path: Path | None = None,
            primary_error: Exception | None = None) -> dict:
        fw = self.cfg["firmware"]
        try:
            self._loop_attr("restore", restore)(self.control, self.baseline_bytes, fw["target"],
                    transaction=self.lock.id if self.lock else None)
            verification = {
                "status": "baseline_restored",
                "sha256": sha(self.baseline_bytes),
            }
            if audit_path is not None:
                append_deployment_audit(audit_path, {
                    "time": self._loop_attr("time", time).time(), "event": "baseline_restored",
                    **verification,
                })
            return verification
        except RepairError as exc:
            record = {
                "status": exc.status, "error": str(exc)[:1000],
            }
            if audit_path is not None:
                append_deployment_audit(audit_path, {
                    "time": self._loop_attr("time", time).time(), "event": "rollback_failed",
                    **record,
                })
            if primary_error is not None:
                self.report.setdefault("warnings", []).append({
                    "stage": "target-replacement-rollback",
                    "phase": audit_path.parent.name if audit_path else None,
                    "primary_error": str(primary_error)[:1000],
                    "rollback_status": exc.status,
                    "rollback_error": str(exc)[:1000],
                })
                save_json(self.root / "report.json", self.report)
                return {**record, "status": "rollback_failed"}
            raise

    @staticmethod
    def _mapping_for_pointer(maps_text: str, pointer: int) -> dict | None:
        return mapping_for_pointer(maps_text, pointer)

    @classmethod
    def _parse_runtime_capacity_records(cls, contents: bytes, site: int,
                                        bound: int) -> list[dict]:
        marker = cls._patch_site_hit_marker(site)
        starts: list[int] = []
        cursor = 0
        while True:
            index = contents.find(marker, cursor)
            if index < 0:
                break
            starts.append(index)
            cursor = index + len(marker)
        records: list[dict] = []
        for index, start in enumerate(starts):
            end = starts[index + 1] if index + 1 < len(starts) else len(contents)
            payload = contents[start + len(marker):end]
            if len(payload) < 8 + bound:
                records.append({
                    "site": site,
                    "marker_offset": start,
                    "argument_prefix_hex": "",
                    "read_length": 0,
                    "pointer": 0,
                    "pointer_hex": "0x00000000",
                    "mapping": None,
                    "writable_prefix": 0,
                    "nul_offsets": [],
                    "truncated": True,
                })
                continue
            pointer = int.from_bytes(payload[0:4], "big")
            signed_read = int.from_bytes(payload[4:8], "big", signed=True)
            read_length = min(max(signed_read, 0), bound)
            prefix = payload[8:8 + bound]
            maps_text = payload[8 + bound:].decode("ascii", errors="replace")
            mapping = cls._mapping_for_pointer(maps_text, pointer)
            records.append({
                "site": site,
                "marker_offset": start,
                "pointer": pointer,
                "pointer_hex": f"0x{pointer:08x}",
                "read_length": read_length,
                "argument_prefix_hex": prefix[:read_length].hex(),
                "mapping": mapping,
                "writable_prefix": (
                    min(mapping["prefix"], bound)
                    if mapping is not None else 0),
                "nul_offsets": [
                    offset for offset, value in enumerate(prefix[:read_length])
                    if value == 0],
                "maps_bytes": len(maps_text.encode("ascii", errors="replace")),
                "truncated": False,
            })
        return records

    @staticmethod
    def _form_or_query_field_text(request: dict, field: str) -> str | None:
        if not isinstance(request, dict) or not isinstance(field, str) or not field:
            return None
        form = request.get("form")
        if isinstance(form, dict) and field in form:
            return "" if form[field] is None else str(form[field])
        path = request.get("path")
        if isinstance(path, str) and "?" in path:
            for key, value in parse_qsl(urlparse(path).query, keep_blank_values=True):
                if key == field:
                    return value
        return None

    @classmethod
    def _annotate_runtime_capacity_request_provenance(
            cls, records: list[dict], execution: dict,
            source_field: str | None = None) -> list[dict]:
        """Bind marker observations to the exact request that produced them.

        The marker itself carries no request identity.  When the replay
        recorded the marker file size around every request, a record is bound
        to the request whose ``[marker_bytes_before, marker_bytes_after)``
        window contains the record offset.  This is exact even when an earlier
        request never reaches the lookup and produces no marker at all.
        Only executions without such windows fall back to sequential order;
        an unmatched trailing marker is retained as ``unknown`` and never
        used as a normal/trigger fact.
        """
        results = [
            item for item in (execution.get("requests", [])
                              if isinstance(execution, dict) else [])
            if isinstance(item, dict)]
        windowed = [
            item for item in results
            if type(item.get("marker_bytes_before")) is int
            and type(item.get("marker_bytes_after")) is int
        ]
        unwindowed_results = results
        if not windowed and len(records) < len(results) and source_field:
            field_results = [
                item for item in results
                if cls._xml_field_text(
                    (item.get("request") or {}).get("xml_body"), source_field)
                is not None
                or cls._form_or_query_field_text(
                    item.get("request", {}), source_field) is not None
            ]
            if len(field_results) >= len(records):
                unwindowed_results = field_results
        annotated = []
        matched_indices: list[int] = []
        for index, record in enumerate(records):
            offset = record.get("marker_offset")
            request = None
            if windowed and type(offset) is int:
                for item in windowed:
                    if (item["marker_bytes_before"] <= offset
                            < item["marker_bytes_after"]):
                        request = item
                        break
            elif not windowed:
                request = (
                    unwindowed_results[index]
                    if index < len(unwindowed_results) else None)
            source = request if isinstance(request, dict) else {}
            matched_indices.append(
                results.index(source) if source in results else -1)
            if source_field is not None and source_field != "HTTP_SOAPACTION":
                # A lookup-return probe observes the looked-up field's text,
                # not the SOAPAction; the expected prefix is that field's
                # value in the request that produced the marker.
                req_obj = source.get("request", {})
                field_text = cls._xml_field_text(
                    req_obj.get("xml_body") if isinstance(req_obj, dict) else None,
                    source_field)
                if field_text is None:
                    field_text = cls._form_or_query_field_text(req_obj, source_field)
                if field_text is not None:
                    expected = field_text.encode("utf-8", "surrogateescape")
                    soap_action = None
                else:
                    # The controller's field name may be a route seed such
                    # as "soap:Body" that is not a plain XML element; fall
                    # back to the header text so the record is still bound.
                    soap_action = cls._soap_action_text(
                        req_obj.get("soap_action")
                        if isinstance(req_obj, dict) else None)
                    expected = (
                        soap_action.encode("ascii", "strict")
                        if soap_action is not None else None)
            else:
                # HTTP_SOAPACTION is the controller's name for the header,
                # not an XML element; the header text is the expected value.
                soap_action = cls._soap_action_text(source.get(
                    "request", {}).get("soap_action"))
                expected = (
                    soap_action.encode("ascii", "strict")
                    if soap_action is not None else None)
            observed = bytes.fromhex(
                record.get("argument_prefix_hex", ""))
            expected_candidates: list[bytes] = []
            if expected is not None:
                expected_candidates.append(expected)
                if (source_field is not None
                        and source_field != "HTTP_SOAPACTION"
                        and field_text is not None):
                    for prefix in (
                            f"?{source_field}=",
                            f"&{source_field}=",
                            f"{source_field}="):
                        expected_candidates.append(
                            prefix.encode("utf-8", "surrogateescape")
                            + expected)
            matched_expected = expected
            prefix_match = False
            if record.get("read_length", 0) > 0 and observed:
                for candidate_bytes in expected_candidates:
                    candidate_prefix = candidate_bytes[:len(observed)]
                    if not observed.startswith(candidate_prefix):
                        continue
                    if (len(candidate_bytes) >= len(observed)
                            or observed[len(candidate_bytes)] == 0
                            or (candidate_bytes != expected
                                and observed[len(candidate_bytes)]
                                == ord("&"))):
                        matched_expected = candidate_bytes
                        prefix_match = True
                        break
            expected_prefix = (
                matched_expected[:len(observed)]
                if matched_expected is not None else b""
            )
            annotated.append({
                **record,
                "request_id": source.get("id", "unknown"),
                "request_expect": source.get("expect", "unknown"),
                "request_status": source.get("status", "unknown"),
                **({"soap_action_length": len(soap_action)}
                   if soap_action is not None else {}),
                **({"soap_action_sha256": hashlib.sha256(
                    soap_action.encode("ascii", "strict")).hexdigest()}
                   if soap_action is not None else {}),
                **({"expected_prefix_hex": expected_prefix.hex()}
                   if matched_expected is not None else {}),
                **({"expected_prefix_sha256": hashlib.sha256(
                    expected_prefix).hexdigest()}
                   if matched_expected is not None else {}),
                **({"observed_prefix_sha256": hashlib.sha256(
                    observed).hexdigest()}),
                **({"prefix_match": prefix_match}
                   if matched_expected is not None else {}),
                **({"expected_source_field": source_field,
                    "expected_source_length": len(matched_expected)}
                   if source_field is not None
                   and matched_expected is not None else {}),
            })
        if (annotated and not any(
                item.get("request_expect") in {"fatal_exit", "marker_created"}
                for item in annotated)):
            later_faults = [
                (r_idx, item) for r_idx, item in enumerate(results)
                if item.get("expect") in {"fatal_exit", "marker_created"}
            ]
            if later_faults:
                fault_idx, later_fault = later_faults[-1]
                for r_pos in range(len(annotated) - 1, -1, -1):
                    item = annotated[r_pos]
                    if (item.get("request_expect") == "response"
                            and not item.get("nul_offsets")
                            and item.get("read_length", 0) > 0
                            and matched_indices[r_pos] < fault_idx):
                        item["request_expect"] = later_fault.get("expect")
                        item["request_status"] = later_fault.get(
                            "status", "unknown")
                        item["stored_trigger_write"] = True
                        break
        return annotated

    @staticmethod
    def _capacity_marker_audit(marker_path: Path, contents: bytes) -> dict:
        return capacity_marker_audit(marker_path, contents)

    @classmethod
    def _runtime_capacity_stage_audit(cls, site: int) -> dict:
        return {
            "observer_entry": cls._runtime_capacity_entry_guest_path(site),
            "observer_complete": cls
                ._runtime_capacity_complete_guest_path(site),
            "capacity": cls._runtime_capacity_guest_path(site),
        }

    @classmethod
    def _runtime_capacity_decision(cls, records: list[dict],
                                   requested_bound: int,
                                   marker_audit: dict | None = None,
                                   require_request_prefix: bool = False) -> dict:
        if not records:
            audit = marker_audit if isinstance(marker_audit, dict) else {}
            stages = audit.get("stage_markers") if isinstance(
                audit.get("stage_markers"), dict) else {}
            entry_missing = (
                isinstance(stages.get("observer_entry"), dict)
                and stages["observer_entry"].get("exists") is not True)
            complete_missing = (
                isinstance(stages.get("observer_complete"), dict)
                and stages["observer_complete"].get("exists") is not True)
            reason = "probe_observation_missing"
            if entry_missing:
                reason = "probe_gate_not_reached"
            elif complete_missing:
                reason = "probe_observer_incomplete"
            elif audit.get("marker_exists") is False:
                reason = "probe_marker_missing"
            elif audit.get("marker_empty") is True:
                reason = "probe_marker_empty"
            return {
                "status": "not_established",
                "reason": reason,
                "observed_records": 0,
                "observed_terminated_records": 0,
                "observed_overlong_records": 0,
                "safe_max_offset": 0,
                "safe_to_write": False,
                "claim_kind": "controller_diagnostic_failure",
                "affects_site_fact": False,
            }
        labelled = [item for item in records if isinstance(
            item.get("request_expect"), str)]
        if labelled:
            normal = [item for item in labelled
                      if item.get("request_expect") == "response"]
            trigger = [item for item in labelled
                       if item.get("request_expect") in {
                           "fatal_exit", "marker_created"}]
            bad_trigger_reason = None
            for item in trigger:
                if item.get("request_expect") != "fatal_exit":
                    continue
                status = item.get("request_status")
                if status == "fault_confirmed":
                    continue
                if status == "trigger_delivery_failed":
                    bad_trigger_reason = "trigger_delivery_failed"
                elif status == "trigger_fault_observation_uncertain":
                    bad_trigger_reason = "trigger_fault_observation_uncertain"
                elif status == "fault_not_observed":
                    # Legacy broad no-fault observations do not prove that the
                    # read-only capacity oracle replayed the baseline fault.
                    bad_trigger_reason = "trigger_fault_not_observed"
                elif status == "trigger_delivered_no_fault":
                    bad_trigger_reason = "trigger_fault_not_observed"
                if bad_trigger_reason is not None:
                    break
            if bad_trigger_reason is not None:
                return {
                    "status": "not_established",
                    "reason": bad_trigger_reason,
                    "observed_records": len(records),
                    "safe_max_offset": 0,
                    "safe_to_write": False,
                    "claim_kind": "controller_diagnostic_failure",
                    "affects_site_fact": False,
                }
            if not normal:
                return cls._capacity_not_established(
                    "normal_observation_missing", records)
            if not trigger:
                return cls._capacity_not_established(
                    "trigger_observation_missing", records)
            if require_request_prefix:
                expected_available = [
                    item for item in labelled
                    if item.get("expected_prefix_hex") is not None]
                prefix_matches = [
                    item for item in expected_available
                    if item.get("prefix_match") is True]
                if len(prefix_matches) != len(expected_available) or (
                        not expected_available):
                    return {
                        "status": "not_established",
                        "reason": "source_content_mismatch",
                        "observed_records": len(records),
                        "matched_records": len(prefix_matches),
                        "expected_records": len(expected_available),
                        "safe_max_offset": 0,
                        "safe_to_write": False,
                        "claim_kind": "source_observation_conflict",
                        "affects_site_fact": False,
                    }
            terminated = [item for item in normal
                          if item.get("nul_offsets")]
            if not terminated:
                return cls._capacity_not_established(
                    "normal_terminated_prefix_missing", records)
            normal_offset = max(item["nul_offsets"][0] for item in terminated)
            safe_max_offset = normal_offset + 1
            early_trigger_nul = [
                item for item in trigger
                if item.get("nul_offsets")
                and item["nul_offsets"][0] < safe_max_offset]
            if early_trigger_nul:
                return cls._capacity_not_established(
                    "trigger_terminated_before_normal_bound", records,
                    normal_termination_offset=normal_offset)
            readable = normal + trigger
            writable = all(
                item.get("writable_prefix", 0) >= safe_max_offset
                for item in readable)
            if not writable:
                return {
                    "status": "not_established",
                    "reason": "writable_mapping_prefix_too_short",
                    "normal_termination_offset": normal_offset,
                    "safe_max_offset": 0,
                    "safe_to_write": False,
                }
            pointers = {item.get("pointer") for item in readable}
            mappings = {
                (item.get("mapping") or {}).get("start")
                for item in readable}
            return {
                "status": "established",
                "normal_termination_offset": normal_offset,
                "safe_max_offset": safe_max_offset,
                "requested_bound": requested_bound,
                "safe_to_write": True,
                "normal_samples": len(normal),
                "trigger_samples": len(trigger),
                "pointer_identity": (
                    "stable_single_storage" if len(pointers) == 1
                    else "multiple_pointers_observed"),
                "mapping_identity": (
                    "stable_single_private_mapping" if len(mappings) == 1
                    else "multiple_mappings_observed"),
                "shared_storage_observation": (
                    "not_shared_across_observed_calls"
                    if len(pointers) == 1 else "unknown_multiple_pointers"),
                "request_provenance": "request_scoped_records",
                "basis": (
                    "normal requests terminate by the derived bound, trigger "
                    "requests do not terminate earlier, and all observed "
                    "prefixes are in writable private mappings"),
            }
        complete = [item for item in records if not item.get("truncated")]
        if not complete:
            return cls._capacity_not_established(
                "probe_record_parse_failed", records)
        readable = [item for item in complete if item.get("read_length")
                    == requested_bound]
        if not readable:
            return cls._capacity_not_established(
                "probe_full_prefix_missing", records)
        terminated = [item for item in readable if item.get("nul_offsets")]
        overlong = [item for item in readable if not item.get("nul_offsets")]
        if not terminated or not overlong:
            mismatch = (
                bool(terminated)
                and all(item.get("nul_offsets")
                        and item["nul_offsets"][0] == 0
                        for item in readable))
            return {
                "status": "not_established",
                "reason": (
                    "runtime_argument_mismatch" if mismatch else
                    "normal_terminated_prefix_missing"
                    if not terminated else "overlong_prefix_missing"),
                "observed_terminated_records": len(terminated),
                "observed_overlong_records": len(overlong),
                "safe_max_offset": 0,
                "safe_to_write": False,
            }
        normal_offset = max(item["nul_offsets"][0] for item in terminated)
        safe_max_offset = normal_offset + 1
        writable = all(
            item.get("writable_prefix", 0) >= safe_max_offset
            for item in readable)
        if not writable:
            return {
                "status": "not_established",
                "reason": "writable_mapping_prefix_too_short",
                "normal_termination_offset": normal_offset,
                "safe_max_offset": 0,
                "safe_to_write": False,
            }
        return {
            "status": "established",
            "normal_termination_offset": normal_offset,
            "safe_max_offset": safe_max_offset,
            "requested_bound": requested_bound,
            "safe_to_write": True,
            "pointer_identity": (
                "stable_single_storage"
                if len({item.get("pointer") for item in readable}) == 1
                else "multiple_pointers_observed"),
            "mapping_identity": (
                "stable_single_private_mapping"
                if len({
                    (item.get("mapping") or {}).get("start")
                    for item in readable
                }) == 1 else "multiple_mappings_observed"),
            "shared_storage_observation": (
                "not_shared_across_observed_calls"
                if len({item.get("pointer") for item in readable}) == 1
                else "unknown_multiple_pointers"),
            "basis": (
                "all observed pointers are readable through the normal "
                "termination offset and lie in writable private mappings"),
        }

    @classmethod
    def _capacity_not_established(cls, reason: str, records: list[dict],
                                  **extra) -> dict:
        return {
            "status": "not_established",
            "reason": reason,
            "observed_records": len(records),
            "observed_terminated_records": sum(
                1 for item in records if item.get("nul_offsets")),
            "observed_overlong_records": sum(
                1 for item in records if not item.get("nul_offsets")),
            "safe_max_offset": 0,
            "safe_to_write": False,
            **extra,
        }

    def _runtime_capacity_probe(self, edit: dict, argument_index: int,
                                directory: Path,
                                source_field: str | None = None) -> dict | None:
        """Capture bounded request-prefix and mapping evidence at one site."""
        if self.control is None:
            return None
        if argument_index not in {-1, 0, 1, 2, 3}:
            return None
        bound = INPLACE_NORMALIZATION_MAX_BOUND
        directory.mkdir(parents=True, exist_ok=True)
        proposal = self._runtime_capacity_proposal(
            edit, argument_index, bound,
            architecture=self.architecture_backend.name)
        save_json(directory / "proposal.json", proposal)
        built = self._loop_attr("build_candidate", build_candidate)(
            self.baseline_bytes, proposal["edits"], directory / "build",
            deadline=self.deadline)
        save_json(directory / "patch-record.json", built["record"])
        audit_path = directory / "probe-audit.jsonl"
        mutation_attempted = False
        primary_error: Exception | None = None
        state = {}
        try:
            mutation_attempted = True
            site = self._query_address(edit.get("site"))
            capacity_marker = (
                self.control.session / "runtime"
                / self._runtime_capacity_guest_path(site).removeprefix("/tmp/"))
            capacity_marker.unlink(missing_ok=True)
            self._deploy_verified_target(
                built["candidate"], built["record"]["candidate_sha256"],
                phase="deploy_runtime_capacity_probe", layer="capacity",
                audit_path=audit_path)
            execution = self._execute_capacity_scenarios(
                directory / "replay", site=site, source_field=source_field)
            save_json(directory / "replay.json", execution)
            guest_paths = self._runtime_capacity_stage_audit(site)
            marker_paths = {
                stage: (self.control.session / "runtime"
                        / guest_path.removeprefix("/tmp/"))
                for stage, guest_path in guest_paths.items()
            }
            marker_path = marker_paths["capacity"]
            stage_contents = {}
            try:
                raw_marker_path = directory / "capacity-marker.raw"
                for stage, path in marker_paths.items():
                    contents = b""
                    if path.is_file() and not path.is_symlink():
                        contents = path.read_bytes()
                    stage_contents[stage] = contents
                    (directory / f"{stage}-marker.raw").write_bytes(contents)
                marker_audit = self._capacity_marker_audit(
                    marker_path, stage_contents["capacity"])
                marker_audit["stage_markers"] = {
                    stage: {
                        "expected_guest_path": guest_path,
                        "exists": bool(stage_contents[stage]),
                        "size": len(stage_contents[stage]),
                        "sha256": hashlib.sha256(
                            stage_contents[stage]).hexdigest(),
                    }
                    for stage, guest_path in guest_paths.items()
                }
            finally:
                for path in marker_paths.values():
                    path.unlink(missing_ok=True)
            records = self._parse_runtime_capacity_records(
                stage_contents["capacity"], site, bound)
            records = self._annotate_runtime_capacity_request_provenance(
                records, execution, source_field=source_field)
            decision = self._runtime_capacity_decision(
                records, bound, marker_audit,
                require_request_prefix=argument_index == -1)
            if execution.get("stable_identity") is not True:
                # Capacity describes one deployed candidate.  If its target
                # identity changed during replay, marker bytes cannot carry
                # forward into an authorization decision even when they parse.
                decision = {
                    **decision,
                    "status": "not_established",
                    "reason": "candidate_target_identity_changed",
                    "safe_max_offset": 0,
                    "safe_to_write": False,
                    "claim_kind": "controller_diagnostic_failure",
                    "affects_site_fact": False,
                }
            observation = {
                "kind": "runtime_capacity_observation",
                "site": self._query_address(edit.get("site")),
                "site_hex": f"0x{int(self._query_address(edit.get('site'))):08x}",
                "argument_index": argument_index,
                "observation": (
                    "callee_return_value" if argument_index == -1
                    else "call_argument"),
                "requested_bound": bound,
                "marker_audit": {
                    **marker_audit,
                    "raw_marker_file": str(raw_marker_path),
                },
                "records": records,
                "decision": decision,
                "candidate_sha256": built["record"]["candidate_sha256"],
                "probe_lineage": {
                    "baseline_sha256": sha(self.baseline_bytes),
                    "candidate_sha256": built["record"]["candidate_sha256"],
                    "software_version": __version__,
                    "runtime_identity": self._probe_runtime_identity(),
                },
                "marker_paths": self._runtime_capacity_stage_audit(site),
                "claim_kind": "controller_readonly_diagnostic",
                "affects_site_fact": False,
            }
            evidence_id = self.ledger_for_target().add(
                "runtime_capacity_observation", observation)
            return {**observation, "id": evidence_id}
        except Exception as exc:  # Re-raise the original error after recording it for rollback.
            primary_error = exc
            raise
        finally:
            self._restore_baseline_preserving_primary(
                audit_path, primary_error)
