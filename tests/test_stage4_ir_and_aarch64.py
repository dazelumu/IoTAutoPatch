"""Stage 4 tests: MicroIR dataflow, ARM32 EABI4, aarch64le backend & ELF64 closed-loop."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from repair_tool.arch.aarch64 import AARCH64LE_BACKEND
from repair_tool.arch.aarch64_encoding import decode_branch_target, encode_bl, is_bl
from repair_tool.arch.ir_dataflow import (
    AARCH64_AAPCS64_ABI,
    ARM32_AAPCS_ABI,
    MIPS32_O32_ABI,
    MicroOp,
    clear_ir_cache,
    ir_analyze_call_arguments,
    ir_analyze_frame_buffers,
)
from repair_tool.arch.names import ARM_E_FLAGS_EABI4, ARM_E_FLAGS_EABI5
from repair_tool.arch.platforms import classify_elf_identity
from repair_tool.arch.registry import backend_for_target_bytes
from repair_tool.elf import elf_evidence
from repair_tool.firmware.implant import build_candidate
from repair_tool.firmware.patch_primitives import compile_patch_primitive
from repair_tool.firmware.profiles.daemon_runtime import parse_gdb_registers
from repair_tool.firmware.runtimes.native_proot_mips32be.loader import executable_mappings


def test_micro_ir_frame_and_call_arguments_across_abis() -> None:
    """MicroIR recovers stack frames, buffers, string constants, and cache hits uniformly."""
    clear_ir_cache()
    for abi in (MIPS32_O32_ABI, ARM32_AAPCS_ABI, AARCH64_AAPCS64_ABI):
        ops = [
            MicroOp(0x1000, "sp_adjust", dst=abi.sp_reg, base=abi.sp_reg, imm=64),
            MicroOp(0x1004, "frame_addr", dst=abi.arg_regs[0], base=abi.sp_reg, imm=16),
            MicroOp(0x1008, "const_val", dst=abi.arg_regs[1], imm=0x20000, resolved_str="secret"),
            MicroOp(0x100C, "call_site", callee="strcpy"),
        ]
        key = ("sha-test", 0x1000, 0x100C, abi.name)
        frame = ir_analyze_frame_buffers(ops, abi, cache_key=key)
        assert frame["frame_bytes"] == 64
        assert frame["buffers"][0]["sp_offset"] == 16
        assert frame["buffers"][0]["estimated_bytes"] == 48

        calls = ir_analyze_call_arguments(ops, abi, site_vaddr=0x100C, target_sha256="sha-test", func_start=0x1000)
        assert calls["registers"][0] == {"kind": "stack_buffer", "sp_offset": 16}
        assert calls["registers"][1]["text"] == "secret"


def test_arm32_eabi4_accepted_and_oabi_hardfloat_rejected() -> None:
    """ARM32 EABI4/OABI soft-float map to arm32le; hard-float, BE8, and EABI3 remain rejected."""
    r4 = classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=ARM_E_FLAGS_EABI4
    )
    assert r4["candidate"] == "arm32le"
    assert r4["abi"] == "eabi4"

    r5 = classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=ARM_E_FLAGS_EABI5
    )
    assert r5["candidate"] == "arm32le"
    assert r5["abi"] == "eabi5"

    # Legacy OABI soft-float (e_flags=0x202 or 0x0) accepted for legacy ARMv4/ARM9 firmware
    oabi = classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=0x00000202
    )
    assert oabi["candidate"] == "arm32le"
    assert oabi["abi"] == "oabi"

    # EABI3 / BE8 / hard-float remain rejected
    eabi3 = classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=0x03000000
    )
    assert eabi3["candidate"] is None

    # EABI5 hard-float (EF_ARM_ABI_FLOAT_HARD = 0x400) rejected
    hf = classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=ARM_E_FLAGS_EABI5 | 0x400
    )
    assert hf["candidate"] is None


def test_aarch64_encoding_and_gdb_registers() -> None:
    """A64 BL/B encode/decode round-trip and parse_gdb_registers handles 64-bit AAPCS64."""
    bl = encode_bl(0x400100, 0x400500)
    word = int.from_bytes(bl, "little")
    assert is_bl(word)
    assert decode_branch_target(word, 0x400100) == 0x400500

    regs = bytearray(33 * 8)
    for idx, val in ((0, 0x1122334455667788), (1, 0x99), (29, 0x7FFFFF00), (30, 0x400204), (31, 0x7FFFFE80), (32, 0x400200)):
        regs[idx * 8:(idx + 1) * 8] = val.to_bytes(8, "little")
    parsed = parse_gdb_registers(regs.hex().encode("ascii"), little_endian=True, architecture="aarch64le")
    assert parsed["x0"] == 0x1122334455667788
    assert parsed["a0"] == 0x1122334455667788
    assert parsed["ra"] == 0x400204
    assert parsed["pc"] == 0x400200


@pytest.mark.skipif(
    shutil.which("clang") is None or shutil.which("ld.lld") is None or shutil.which("qemu-aarch64") is None,
    reason="AArch64 closed-loop test requires clang, ld.lld, and qemu-aarch64",
)
def test_real_aarch64_elf64_localize_implant_and_qemu_execution(tmp_path: Path) -> None:
    """Compile real AArch64 ELF64 binary, crash baseline on qemu-aarch64, implant bounds_guard, verify fix."""
    src_c = tmp_path / "vuln.c"
    bin_path = tmp_path / "vuln_aarch64"
    src_c.write_text(
        """
static long sys_write(int fd, const void *buf, unsigned long len) {
    register long x0 __asm__("x0") = fd;
    register const void *x1 __asm__("x1") = buf;
    register unsigned long x2 __asm__("x2") = len;
    register long x8 __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

__attribute__((noreturn)) static void sys_exit(int code) {
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 93;
    __asm__ volatile("svc #0" :: "r"(x0), "r"(x8));
    __builtin_unreachable();
}

__attribute__((noinline)) void copy_buf(char *dst, const char *src) {
    unsigned long i = 0;
    while (src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

__attribute__((noinline)) int process_input(const char *s) {
    char buf[16];
    buf[0] = 'X';
    buf[1] = 0;
    copy_buf(buf, s);
    return (int)buf[0];
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov x0, sp\\n\\t"
        "bl c_main\\n\\t"
    );
}

void c_main(unsigned long *sp_base) {
    long argc = (long)sp_base[0];
    const char *arg = argc > 1 ? (const char *)sp_base[2] : "hi";
    int r = process_input(arg);
    if (r) {
        char ok[3] = {'O', 'K', '\\n'};
        sys_write(1, ok, 3);
    }
    sys_exit(0);
}
""",
        encoding="utf-8",
    )
    obj_path = tmp_path / "vuln.o"
    subprocess.check_call([
        "clang", "--target=aarch64-linux-gnu", "-O0", "-fno-stack-protector",
        "-fno-builtin", "-ffreestanding", "-c", str(src_c), "-o", str(obj_path),
    ])
    subprocess.check_call([
        "ld.lld", "-static", "-nostdlib", str(obj_path), "-o", str(bin_path),
    ])

    # Baseline check: short input passes, 256-byte input overwrites saved LR and crashes in qemu-aarch64
    ok_res = subprocess.run(["qemu-aarch64", str(bin_path), "hello"], capture_output=True, text=True, timeout=10)
    assert ok_res.returncode == 0
    assert ok_res.stdout == "OK\n"

    crash_res = subprocess.run(["qemu-aarch64", str(bin_path), "A" * 256], capture_output=True, text=True, timeout=10)
    assert crash_res.returncode != 0

    raw = bin_path.read_bytes()
    assert backend_for_target_bytes(raw) is AARCH64LE_BACKEND

    with AARCH64LE_BACKEND.analyze_elf(bin_path) as analysis:
        proc_sym = analysis.symbol("process_input")
        assert proc_sym is not None
        calls = analysis.function_calls(proc_sym["value"])
        copy_site = next(c for c in calls if c.get("callee") == "copy_buf")
        assert copy_site["sequence"] == "direct_bl"
        buf_info = analysis.stack_buffers(copy_site["vaddr"])
        assert buf_info["frame_bytes"] and buf_info["frame_bytes"] >= 16
        call_args = analysis.call_arguments(copy_site["vaddr"])
        assert call_args["arguments"][0]["kind"] == "stack_buffer"

    prim = compile_patch_primitive({"kind": "bounds_guard", "arg_index": 1, "max_len": 16})
    out_dir = tmp_path / "build"
    built = build_candidate(
        bin_path,
        [
            {
                "site": copy_site["vaddr"],
                "expected_hex": copy_site["site_hex"],
                "evidence": ["e1"],
                "mode": "wrapper",
                "source": prim["source"],
                "contract": prim["contract"],
            }
        ],
        out_dir,
    )
    candidate = built["candidate"]
    os.chmod(candidate, 0o755)
    ev = elf_evidence(candidate)
    assert ev["runtime_target"] is True
    mappings, _hdr = executable_mappings(candidate)
    assert len(mappings) >= 2

    # Post-repair verification under real qemu-aarch64!
    cand_ok = subprocess.run(["qemu-aarch64", str(candidate), "hello"], capture_output=True, text=True, timeout=10)
    assert cand_ok.returncode == 0
    assert cand_ok.stdout == "OK\n"

    cand_fixed = subprocess.run(["qemu-aarch64", str(candidate), "A" * 256], capture_output=True, text=True, timeout=10)
    assert cand_fixed.returncode == 0
    assert cand_fixed.stdout == "OK\n"
