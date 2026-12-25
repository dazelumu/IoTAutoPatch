"""ARM32/EABI5 architecture backend unit and Linux/QEMU implant integration tests."""
from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from repair_tool.arch.arm32 import ARM32LE_BACKEND
from repair_tool.arch.arm32_encoding import (
    decode_branch_target,
    decode_pc_relative_ldr,
    decode_sp_adjust,
    decode_sp_buffer_ref,
    encode_arm_imm12,
    encode_b,
    encode_bl,
    expand_arm_imm12,
    is_b,
    is_bl,
    is_pop_pc,
    is_push_lr,
)
from repair_tool.arch.platforms import architecture_for_elf_bytes, classify_elf_identity
from repair_tool.arch.registry import backend_for_target_bytes, capability_report
from repair_tool.config import RepairError
from repair_tool.firmware.implant import build_candidate

_SAMPLE_SO = Path(
    "/home/lumu/firmware-lab/arm-survey/07_dsr-150n/bw/"
    "_Z_DSR-150N_Ax_FW3.17B901C_WW.extracted/squashfs-root/"
    "lib/lua/5.1/captivePortalLib.so"
)


def _synthetic_arm32_header(*, endian_code: int = 1, e_flags: int = 0x05000002) -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 1
    header[5] = endian_code
    header[6] = 1
    order = "big" if endian_code == 2 else "little"
    header[18:20] = (40).to_bytes(2, order)
    header[36:40] = e_flags.to_bytes(4, order)
    return bytes(header)


def test_arm32_encoding_roundtrips_and_decoders() -> None:
    bl_bytes = encode_bl(0x1000, 0x2400)
    bl_word = struct.unpack("<I", bl_bytes)[0]
    assert is_bl(bl_word)
    assert not is_b(bl_word)
    assert decode_branch_target(bl_word, 0x1000) == 0x2400

    b_bytes = encode_b(0x4000, 0x3F00, cond=0x1)  # bne
    b_word = struct.unpack("<I", b_bytes)[0]
    assert is_b(b_word)
    assert (b_word >> 28) == 0x1
    assert decode_branch_target(b_word, 0x4000) == 0x3F00

    with pytest.raises(ValueError, match="aligned"):
        encode_bl(0x1001, 0x2000)
    with pytest.raises(ValueError, match="range"):
        encode_bl(0x1000, 0x04000000)

    assert is_push_lr(0xE92D4030)  # push {r4, r5, lr}
    assert is_pop_pc(0xE8BD8030)   # pop {r4, r5, pc}
    assert not is_push_lr(0xE92D0030)

    assert decode_pc_relative_ldr(0xE59F3014, 0x1860) == (3, 0x1860 + 8 + 0x14)
    assert decode_sp_adjust(0xE24DD040) == 0x40
    assert decode_sp_buffer_ref(0xE28D0010) == (0, 0x10)

    encoded = encode_arm_imm12(0x3B4)
    assert encoded is not None
    assert expand_arm_imm12(encoded) == 0x3B4


def test_arm32le_elf_classification_and_capability_report() -> None:
    eabi5_le = _synthetic_arm32_header(endian_code=1, e_flags=0x05000002)
    assert architecture_for_elf_bytes(eabi5_le) == "arm32le"
    assert backend_for_target_bytes(eabi5_le) is ARM32LE_BACKEND

    assert classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=0x05000002
    )["candidate"] == "arm32le"
    assert classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=0
    )["candidate"] == "arm32le"
    assert classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=0x05000400
    )["candidate"] is None
    be8 = classify_elf_identity(
        elf_class="ELF32", endianness="little", machine_code=40, e_flags=0x05800000
    )
    assert be8["candidate"] is None
    assert "unsupported ARM ABI" in be8["family_reason"]

    rep = capability_report("arm32le")
    assert rep["elf"]["abi"] == "eabi5"
    assert rep["compiler"]["target"] == "armv5te-linux-gnueabi"
    assert "-mfloat-abi=soft" in rep["compiler"]["flags"]
    assert "thumb-call-sites" in rep["unsupported"]


@pytest.mark.integration
def test_arm32le_wrapper_build_and_qemu_execution(tmp_path: Path) -> None:
    if not shutil.which("clang") or not shutil.which("qemu-arm") or not shutil.which("ld.lld"):
        pytest.skip("ARM32 clang/lld/qemu-arm not available")

    target_c = tmp_path / "prog.c"
    target_c.write_text(r"""
static void sys_exit(int code) {
    register int r0 __asm__("r0") = code;
    register int r7 __asm__("r7") = 1;
    __asm__ volatile("svc #0" : : "r"(r0), "r"(r7));
    __builtin_unreachable();
}

__attribute__((noinline))
int sink_six(unsigned int a0, unsigned int a1, unsigned int a2,
             unsigned int a3, unsigned int a4, unsigned int a5) {
    if (a0 == 1 && a1 == 2 && a2 == 3 && a3 == 4 && a4 == 11 && a5 == 22)
        return 42;
    return 13;
}

__attribute__((noinline))
int dispatcher(int a0) {
    return sink_six(a0, 2, 3, 4, 11, 22);
}

void _start(void) {
    int a = dispatcher(1);
    int b = dispatcher(99);
    /* Expect original: 42 + 13 = 55; patched: 42 (passthrough) + 0 (blocked) = 42 */
    sys_exit(a + b);
}
""", encoding="utf-8")

    elf_path = tmp_path / "prog.elf"
    build = subprocess.run(
        [
            "clang", "--target=armv5te-linux-gnueabi", "-marm", "-mfloat-abi=soft",
            "-nostdlib", "-static", "-O1", "-fuse-ld=lld", "-Wl,-e,_start",
            str(target_c), "-o", str(elf_path),
        ],
        capture_output=True, text=True, check=False,
    )
    if build.returncode != 0:
        pytest.fail(f"Failed compiling ARM32 fixture: {build.stderr}")

    orig = subprocess.run(["qemu-arm", str(elf_path)], capture_output=True, check=False)
    assert orig.returncode == 55

    with ARM32LE_BACKEND.analyze_elf(elf_path) as analysis:
        calls = analysis.indirect_calls("sink_six")
        assert len(calls) == 1
        target_site = calls[0]
        args = analysis.call_arguments(target_site["vaddr"])["arguments"]
        assert len(args) >= 6
        assert args[1].get("value") == 2
        assert args[4].get("value") == 11
        assert args[5].get("value") == 22

        # Verify Thumb target/unaligned address rejection.
        with pytest.raises(ValueError):
            analysis.direct_call_at(target_site["vaddr"] + 1)
        assert analysis.data_references(0x999999) == []

    repair_src = """
int repair_entry(unsigned int a0, unsigned int a1, unsigned int a2,
                 unsigned int a3, unsigned int a4, unsigned int a5) {
    (void)a1; (void)a2; (void)a3;
    if (a0 == 99 && a4 == 11 && a5 == 22)
        return 1;
    if (a0 == 1 && a4 == 11 && a5 == 22)
        return 0;
    return 1;
}
"""
    out_dir = tmp_path / "out"
    result = build_candidate(
        elf_path,
        [{"site": target_site["vaddr"], "expected_hex": target_site["bytes_hex"],
          "mode": "wrapper", "source": repair_src}],
        out_dir,
    )
    candidate = Path(result["candidate"])
    patched = subprocess.run(["qemu-arm", str(candidate)], capture_output=True, check=False)
    assert patched.returncode == 42


def test_real_captive_portal_dso_analysis_if_present() -> None:
    if not _SAMPLE_SO.is_file():
        pytest.skip("07_DSR-150N sample DSO not present")
    with ARM32LE_BACKEND.analyze_elf(_SAMPLE_SO) as analysis:
        assert backend_for_target_bytes(_SAMPLE_SO.read_bytes()[:64]) is ARM32LE_BACKEND
        assert analysis.executable_segments()
        assert isinstance(analysis.symbol_records, list)
        assert any(rec["name"] == "lua_duaLogoutInfoGet" for rec in analysis.symbol_records)
        assert "lua_duaLogoutInfoGet" in analysis.symbols
        plt_calls = analysis.indirect_calls("lua_")
        assert any(call["callee"] == "lua_pushstring" for call in plt_calls)
        sample_call = plt_calls[0]
        func = analysis.containing_function(sample_call["vaddr"])
        assert func is not None
        assert func["start"] <= sample_call["vaddr"] < func["end"]
        args = analysis.call_arguments(sample_call["vaddr"])
        assert args["sequence"] == "direct_bl"
        assert len(args["arguments"]) >= 4
        strcpy_1960 = analysis.call_arguments(0x1960)
        assert strcpy_1960["arguments"][0]["register"] == "r0"
        assert strcpy_1960["arguments"][0]["kind"] == "stack_buffer"
        assert strcpy_1960["arguments"][0]["sp_offset"] == 894
        assert strcpy_1960["capacity"]["bytes"] == 50
        assert strcpy_1960["capacity"]["memset_bytes"] == 50

        strcpy_1900 = analysis.call_arguments(0x1900)
        assert strcpy_1900["arguments"][0]["register"] == "r0"
        assert strcpy_1900["arguments"][0]["kind"] == "stack_buffer"
        assert strcpy_1900["arguments"][0]["sp_offset"] == 12
        assert strcpy_1900["capacity"]["bytes"] == 512
        assert strcpy_1900["capacity"]["memset_bytes"] == 512

        strcpy_19b8 = analysis.call_arguments(0x19B8)
        assert strcpy_19b8["arguments"][0]["kind"] == "stack_buffer"
        assert strcpy_19b8["arguments"][0]["sp_offset"] == 844
        assert strcpy_19b8["capacity"]["bytes"] == 48


def test_arm32_data_table_context_matches_query_schema(tmp_path: Path) -> None:
    import struct
    from repair_tool.arch.arm32 import Arm32ElfAnalysis

    elf = bytearray(0x200)
    elf[0:4] = b"\x7fELF"
    elf[4] = 1  # ELF32
    elf[5] = 1  # little-endian
    elf[6] = 1
    struct.pack_into("<HHIIIIIHHHHHH", elf, 16, 2, 40, 1, 0x10080, 52, 0, 0x05000200, 52, 32, 1, 40, 0, 0)
    struct.pack_into("<IIIIIIII", elf, 52, 1, 0, 0x10000, 0x10000, len(elf), len(elf), 5, 0x1000)
    elf[0x120:0x126] = b"hello\x00"
    struct.pack_into("<I", elf, 0x100, 0x10120)
    struct.pack_into("<I", elf, 0x104, 0x12345678)
    elf_path = tmp_path / "sample.arm"
    elf_path.write_bytes(bytes(elf))

    analysis = Arm32ElfAnalysis(elf_path)
    ctx = analysis.data_table_context(0x10100)
    assert ctx["address"] == 0x10100
    assert set(ctx["segment"]) == {"vaddr", "filesz", "flags"}
    assert ctx["segment"]["vaddr"] == 0x10000
    assert ctx["start"] <= 0x10100 < ctx["end"]
    by_addr = {word["vaddr"]: word for word in ctx["words"]}
    assert by_addr[0x10100]["classification"] == "ascii_pointer"
    assert by_addr[0x10100]["ascii"] == "hello"
    assert by_addr[0x10104]["classification"] == "scalar"


def test_arm32_et_exec_appended_pt_load_alignment(tmp_path: Path) -> None:
    import struct
    from repair_tool.arch.arm32 import Arm32ElfAnalysis
    from repair_tool.firmware.implant import (
        APPEND_SEGMENT_ALIGNMENT,
        _plan_appended_placement,
    )

    # Minimal ARM32 ET_EXEC with vaddr=0x8000 (align=0x8000) and zero padding.
    elf = bytearray(0x280)
    elf[0:4] = b"\x7fELF"
    elf[4] = 1  # ELF32
    elf[5] = 1  # little-endian
    elf[6] = 1
    struct.pack_into("<HHIIIIIHHHHHH", elf, 16, 2, 40, 1, 0x80A0, 52, 0, 0x05000200, 52, 32, 3, 40, 0, 0)
    # PT_PHDR
    struct.pack_into("<IIIIIIII", elf, 52, 6, 52, 0x8034, 0x8034, 96, 96, 5, 4)
    # LOAD[0]: RX at offset=0, vaddr=0x8000, align=0x8000
    struct.pack_into("<IIIIIIII", elf, 84, 1, 0, 0x8000, 0x8000, 0x200, 0x200, 5, 0x8000)
    # LOAD[1]: RW at offset=0x200, vaddr=0x10200, align=0x8000
    struct.pack_into("<IIIIIIII", elf, 116, 1, 0x200, 0x10200, 0x10200, 0x80, 0x100, 6, 0x8000)

    elf_path = tmp_path / "udhcpd.arm"
    elf_path.write_bytes(bytes(elf))
    with Arm32ElfAnalysis(elf_path) as analysis:
        placements = [{"size": 64, "placement_strategy": "appended_pt_load"}]
        index, file_offset, append_size, vaddr = _plan_appended_placement(analysis, placements)
        assert index == 3
        assert append_size > 0
        assert file_offset % APPEND_SEGMENT_ALIGNMENT == 0
        assert vaddr % APPEND_SEGMENT_ALIGNMENT == 0
        assert vaddr > 0x10300

    # Dynamically linked ARM32 ET_EXEC with PT_INTERP + PT_GNU_STACK reuses
    # PT_GNU_STACK in place instead of relocating e_phoff / PT_PHDR.
    dyn_elf = bytearray(0x280)
    dyn_elf[0:4] = b"\x7fELF"
    dyn_elf[4] = 1
    dyn_elf[5] = 1
    dyn_elf[6] = 1
    struct.pack_into("<HHIIIIIHHHHHH", dyn_elf, 16, 2, 40, 1, 0x80C0, 52, 0, 0x05000200, 52, 32, 5, 40, 0, 0)
    struct.pack_into("<IIIIIIII", dyn_elf, 52, 6, 52, 0x8034, 0x8034, 160, 160, 5, 4)
    struct.pack_into("<IIIIIIII", dyn_elf, 84, 3, 212, 0x80D4, 0x80D4, 20, 20, 4, 1)  # PT_INTERP
    struct.pack_into("<IIIIIIII", dyn_elf, 116, 1, 0, 0x8000, 0x8000, 0x200, 0x200, 5, 0x8000)
    struct.pack_into("<IIIIIIII", dyn_elf, 148, 1, 0x200, 0x10200, 0x10200, 0x80, 0x100, 6, 0x8000)
    struct.pack_into("<IIIIIIII", dyn_elf, 180, 0x6474E551, 0, 0, 0, 0, 0, 6, 4)  # PT_GNU_STACK
    dyn_path = tmp_path / "udhcpd_dyn.arm"
    dyn_path.write_bytes(bytes(dyn_elf))
    with Arm32ElfAnalysis(dyn_path) as analysis:
        placements = [{"size": 64, "placement_strategy": "appended_pt_load"}]
        index, file_offset, append_size, vaddr = _plan_appended_placement(analysis, placements)
        assert index == 4
        assert append_size > 0
        assert file_offset % APPEND_SEGMENT_ALIGNMENT == 0
        assert vaddr % APPEND_SEGMENT_ALIGNMENT == 0
        assert vaddr > 0x10300
