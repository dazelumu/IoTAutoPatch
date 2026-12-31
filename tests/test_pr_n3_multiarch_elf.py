"""PR-N3 thin ELF inspection, branch encodings and Check 3 v2 integration."""
import hashlib
import json
import platform
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from repair_tool.arch import general_elf_arch as general
from repair_tool.arch.registry import ARCHITECTURE_BACKENDS, architecture_names
from repair_tool.errors import RepairError
from repair_tool.firmware import custom_elf_patch as patch
from repair_tool.firmware.elf_structural_audit import audit_elf_pair
from repair_tool.firmware.iotpatch_mcp import RepairTools, _rpc
from repair_tool.firmware.local_preservation import verify_final_elf_preservation
from test_pr_l_verification_v2 import ARM, MIPS, _elf

A64, X64 = 183, 62
ARCH = {ARM: "arm32le", A64: "aarch64", X64: "x86_64"}
BRANCH = {ARM: "thumb_bl", A64: "aarch64_bl", X64: "x86_64_call"}
RET = {ARM: "7047", A64: "c0035fd6", X64: "c3"}
SOURCE = "int repair_entry(int n) { return n + 1; }"
BASE = {ARM: 0x10000000, A64: 0x100400000, X64: 0x100400000}
SITE = {ARM: 0x202, A64: 0x200, X64: 0x201}
TEXT = b"Device Status"


def _target(tmp_path, machine, strategy="executable_padding"):
    """Create a high-address ELF with one RX mapping and a separate RW/BSS mapping."""
    arm = machine == ARM
    header = struct.Struct("<16sHHIIIII6H" if arm else "<16sHHIQQQI6H")
    phdr = struct.Struct("<8I" if arm else "<II6Q")
    base, site = BASE[machine], SITE[machine]
    slot = {"PT_NULL": 0, "PT_NOTE": 4}.get(strategy)
    data = bytearray(0x600)
    ident = b"\x7fELF" + bytes((1 if arm else 2, 1, 1))
    header.pack_into(data, 0, ident, 3, machine, 1, base + site + int(arm), header.size, 0,
                     0x05000000 if arm else 0, header.size, phdr.size, 2 + int(slot is not None),
                     0, 0, 0)

    def segment(index, kind, off, va, size, mem, flags, align):
        values = (off, va, va, size, mem)
        fields = (kind, *values, flags, align) if arm else (kind, flags, *values, align)
        phdr.pack_into(data, header.size + index * phdr.size, *fields)

    segment(0, 1, 0, base, 0x300, 0x300, 5, 4096)
    rw = base + (0x300 if slot is not None else 0x2300)
    segment(1, 1, 0x300 if slot is not None else 0x500, rw, 0x100, 0x180, 6, 0x100)
    if slot is not None:
        segment(2, slot, 0x400, 0, 16 if slot else 0, 16 if slot else 0, 4, 4)
    if strategy == "dynamic_first_load_tail":
        data[0x300] = 1
    data[site:site + 5] = bytes.fromhex(RET[machine]).ljust(5, b"\x00")
    data[0x280:0x280 + len(TEXT)] = TEXT
    data[0x530:0x530 + len(TEXT)] = TEXT
    path = tmp_path / "target"
    path.write_bytes(data)
    return path


def _edit(path, machine, branch=None):
    site = SITE[machine]
    length = 5 if machine == X64 else 4
    return dict(vaddr=BASE[machine] + site, branch_to_helper=branch or BRANCH[machine],
                expected_hex=path.read_bytes()[site:site + length].hex())


def _verify(path, built, sources=None):
    return verify_final_elf_preservation(
        baseline_binary=path, candidate_binary=built["candidate"], patch_record=built["record"],
        c_sources_by_site=sources)


def test_general_names_do_not_extend_the_registry():
    assert general.GENERAL_ELF_ARCHITECTURES == (
        "mips32be", "mips32le", "arm32le", "arm32le_thumb", "aarch64", "x86_64")
    assert tuple(ARCHITECTURE_BACKENDS) == architecture_names() == ("mips32be", "mips32le", "arm32le")


@pytest.mark.parametrize("machine,bits,order,name,thumb", [
    (MIPS, 32, ">", "mips32be", False), (MIPS, 32, "<", "mips32le", False),
    (ARM, 32, "<", "arm32le", False), (ARM, 32, "<", "arm32le", True),
    (A64, 64, "<", "aarch64", False), (X64, 64, "<", "x86_64", False),
])
def test_detection(machine, bits, order, name, thumb):
    data = bytearray(_elf(bits, machine=machine, order=order))
    if thumb or machine == X64:
        data[24] |= 1
    assert general.detect_general_elf_arch(data[:64]) == dict(
        name=name, bits=bits, endianness="little" if order == "<" else "big", byte_order=order,
        e_machine=machine, thumb_entry=thumb)


@pytest.mark.parametrize("data", [
    b"", b"garbage", _elf()[:51], _elf(64, machine=A64)[:63], _elf(machine=999),
    _elf(machine=A64), _elf(64, machine=MIPS), _elf(order=">"), _elf(64, machine=X64, order=">"),
    _elf(etype=0), _elf()[:5] + b"\x00" + _elf()[6:], _elf()[:40] + b"\x00" + _elf()[41:],
])
def test_reject_invalid_header(data):
    with pytest.raises(ValueError):
        general.detect_general_elf_arch(data)


# Independent immediate encodings for +/-0x523454, assembled with LLVM.
_VECTORS = [
    (ARM, "thumb_bl", "bl", "23f12af2", "dcf6d6f5"),
    (ARM, "thumb_b", "b.w", "23f12ab2", "dcf6d6b5"),
    (ARM, "thumb_blx", "blx", "23f12ae2", "dcf6d6e5"),
    (A64, "aarch64_bl", "bl", "158d1494", "eb72eb97"),
    (A64, "aarch64_b", "b", "158d1414", "eb72eb17"),
    (X64, "x86_64_call", "call", "e854345200", "e8accbadff"),
    (X64, "x86_64_jmp", "jmp", "e954345200", "e9accbadff"),
]


def _pc(machine, kind, site):
    if machine == ARM:
        return (site + 4) & ~3 if kind == "thumb_blx" else site + 4
    return site + 5 if machine == X64 else site


def _destination(machine, kind, site, code):
    pc = _pc(machine, kind, site)
    if machine == X64:
        return pc + int.from_bytes(code[1:], "little", signed=True)
    if machine == A64:
        field = (int.from_bytes(code, "little") & 0x3ffffff) << 2
        sign_bit = 1 << 27
    else:
        high, low = struct.unpack("<HH", code)
        s = (high >> 10) & 1
        i1 = int(((low >> 13) & 1) == s)
        i2 = int(((low >> 11) & 1) == s)
        field = ((s << 24) | (i1 << 23) | (i2 << 22) |
                 ((high & 1023) << 12) | ((low & 2047) << 1))
        sign_bit = 1 << 24
    return pc + (field ^ sign_bit) - sign_bit


@pytest.mark.parametrize("machine,kind,mnemonic,forward,backward", _VECTORS)
def test_exact_branches_and_boundaries(tmp_path, machine, kind, mnemonic, forward, backward):
    image = patch._Layout(_target(tmp_path, machine).read_bytes())
    site = BASE[machine] + SITE[machine]
    pc = _pc(machine, kind, site)
    limit = 1 << {ARM: 24, A64: 27, X64: 31}[machine]
    step = 4 if kind == "thumb_blx" else {ARM: 2, A64: 4, X64: 1}[machine]
    for offset, expected in [(0x523454, forward), (-0x523454, backward)]:
        code = patch._branch(image, kind, site, pc + offset)
        assert code.hex() == expected
        assert _destination(machine, kind, site, code) == pc + offset
        try:
            import capstone as cs
        except ImportError:
            continue
        if machine == ARM:
            decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
        elif machine == A64:
            arch = cs.CS_ARCH_ARM64 if hasattr(cs, "CS_ARCH_ARM64") else cs.CS_ARCH_AARCH64
            decoder = cs.Cs(arch, cs.CS_MODE_LITTLE_ENDIAN)
        else:
            decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        decoder.detail = True
        insn, = decoder.disasm(code, site)
        assert insn.mnemonic == mnemonic
        assert insn.operands[0].imm == pc + offset
    for offset in (-limit, -step, 0, step, limit - step, 0x9abcdc, -0x9abcdc):
        code = patch._branch(image, kind, site, pc + offset)
        assert _destination(machine, kind, site, code) == pc + offset
    for offset in (-limit - step, limit):
        with pytest.raises(ValueError, match="range"):
            patch._branch(image, kind, site, pc + offset)
    if machine != X64:
        for bad_site, target in [(site + 1, pc), (site, pc + step // 2)]:
            with pytest.raises(ValueError, match="align"):
                patch._branch(image, kind, bad_site, target)


@pytest.mark.parametrize("machine,kind", [(m, k) for m, k, *_ in _VECTORS])
@pytest.mark.parametrize("strategy", ["executable_padding", "dynamic_first_load_tail", "PT_NULL", "PT_NOTE"])
def test_check3_placements_and_tampering(tmp_path, machine, kind, strategy):
    target = _target(tmp_path, machine, strategy)
    before = target.read_bytes()
    edit = _edit(target, machine, kind)
    payload = "1eff2fe1" if kind == "thumb_blx" else RET[machine]
    built = patch.build_custom_elf_candidate(
        target, tmp_path / "out", byte_edits=[edit], helper_code_hex=payload)
    after, record = built["candidate"].read_bytes(), built["record"]
    helper, = record["verified_helpers"]
    length = len(bytes.fromhex(edit["expected_hex"]))
    start = SITE[machine]
    assert _destination(machine, kind, edit["vaddr"], after[start:start + length]) == helper["vaddr"]
    off = helper["file_offset"]
    assert after[off:off + helper["length"]].hex() == payload
    placement, = record["placements"]
    assert patch._Layout(after).entries[placement["phdr_index"]].flags == 5
    if strategy.startswith("PT_"):
        assert placement["placement_strategy"] == "appended_pt_load"
        assert record["appended_pt_load"]["replaced_phdr_type"] == strategy
    else:
        assert placement["placement_strategy"] == strategy
        assert off == (0x300 if strategy == "executable_padding" else len(before))
    assert audit_elf_pair(before, after, declared_edits=record["declared_edits"],
                          record=record) == [(start, start + length)]
    verdict = _verify(target, built)
    assert verdict.passed, verdict.violations
    assert target.read_bytes() == before
    for pos in (off, start + length - 1, start + length):
        changed = bytearray(after)
        changed[pos] ^= 1
        built["candidate"].write_bytes(changed)
        record["candidate_sha256"] = hashlib.sha256(changed).hexdigest()
        assert not _verify(target, built).passed


@pytest.mark.parametrize("kind", ["x86_64_call", "x86_64_jmp"])
def test_x86_requires_five_bytes(tmp_path, kind):
    target = _target(tmp_path, X64)
    edit = _edit(target, X64, kind)
    for size in (4, 6):
        expected = target.read_bytes()[SITE[X64]:SITE[X64] + size].hex()
        with pytest.raises(ValueError, match="5 bytes"):
            patch.build_custom_elf_candidate(target, tmp_path / "out", helper_code_hex="c3",
                                             byte_edits=[dict(edit, expected_hex=expected)])


def test_reject_incompatible_modes(tmp_path):
    target = _target(tmp_path, ARM)
    edit = _edit(target, ARM, "thumb_blx")
    with pytest.raises(ValueError, match="Thumb"):
        patch.build_custom_elf_candidate(target, tmp_path / "out", byte_edits=[edit],
                                         helper_thumb=True, helper_c_source=SOURCE)
    with pytest.raises(ValueError, match="architecture"):
        patch.build_custom_elf_candidate(target, tmp_path / "out", helper_code_hex="7047",
                                         byte_edits=[dict(edit, branch_to_helper="aarch64_bl")])


def _call(server, name, **args):
    result = _rpc(server, dict(jsonrpc="2.0", id=1, method="tools/call",
                               params=dict(name=name, arguments=args)))["result"]
    assert not result["isError"], result
    return result["structuredContent"]


@pytest.mark.parametrize("machine", [A64, X64])
def test_elf64_mcp_modes_and_submission(tmp_path, machine):
    target = _target(tmp_path, machine)
    web = tmp_path / "web"
    web.mkdir()
    readers = {"inspect_elf_overview", "search_strings", "disassemble_window", "read_memory",
               "inspect_webroot"}
    edit = _edit(target, machine)
    addr = hex(edit["vaddr"])
    for mode in ("qa", "repair"):
        server = RepairTools(tmp_path / mode, target, web, mode=mode)
        assert server.backend is None
        listed = _rpc(server, dict(jsonrpc="2.0", id=1, method="tools/list"))["result"]["tools"]
        schemas = {item["name"]: item["inputSchema"] for item in listed}
        extra = {"submit_ep_suite"} if mode == "qa" else {
            "apply_custom_elf_patch", "submit_candidate"}
        assert set(schemas) == readers | extra
        info = _call(server, "inspect_elf_overview")
        assert info["architecture"] == ARCH[machine]
        assert info["endianness"] == "little" and info["elf_type"] == "ET_DYN"
        assert info["file_size"] == 0x600 and info["sha256"] == server.digest
        assert info["dynamic_imports"] == [] and info["dynamic_import_count"] == 0
        assert info["executable_segments"][0]["vaddr"] == BASE[machine]
        assert info["padding_regions"] == [dict(offset=0x300, vaddr=BASE[machine] + 0x300,
                                                capacity=0x200, segment_index=0,
                                                limit_vaddr=BASE[machine] + 0x500)]
        matches = _call(server, "search_strings", query="sTATus")["matches"]
        assert matches == [dict(vaddr=va, vaddr_hex=hex(va), text=TEXT.decode())
                           for va in (BASE[machine] + 0x280, BASE[machine] + 0x2330)]
        assert _call(server, "search_strings", query="Device", limit=1)["matches"] == matches[:1]
        assert _call(server, "inspect_webroot", action="list") == {"files": []}
        window = _call(server, "disassemble_window", start_vaddr=addr, byte_length=8)
        assert window["start_vaddr"] == edit["vaddr"] and window["byte_length"] == 8
        assert window["tool"] and window["disassembly"]
        mem = _call(server, "read_memory", start_vaddr=hex(BASE[machine] + 0x2330), byte_length=16)
        assert mem["start_vaddr"] == BASE[machine] + 0x2330 and mem["word_size"] == 8
        assert "rw" in mem["segment_flags"] and "Device" in mem["dump"]
        if mode == "qa":
            with pytest.raises(ValueError, match="Unknown tool"):
                server.call("apply_custom_elf_patch", {})
            continue
        assert schemas["apply_custom_elf_patch"]["properties"]["helper_thumb"] == {
            "type": "boolean", "default": False}
        result = _call(server, "apply_custom_elf_patch", byte_edits=[dict(edit, vaddr=addr)],
                       helper_code_hex=RET[machine])
        assert result["built_ok"] and result["check3_passed"], result
        assert result["helper_vaddr"] > 2**32
        submission = dict(candidate_id=result["candidate_id"], summary="Checked")
        assert _call(server, "submit_candidate", **submission)["submitted"]
        saved = json.loads((server.state / "submission.json").read_text())
        assert saved["covered_sites"] == [edit["vaddr"]]
        candidate = Path(saved["candidate_path"])
        candidate.write_bytes(candidate.read_bytes() + b"\0")
        with pytest.raises(ValueError, match="identity changed"):
            server.call("submit_candidate", submission)


@pytest.mark.parametrize("machine", [ARM, A64, X64])
def test_disassembly_bounds_and_hex_fallback(tmp_path, monkeypatch, machine):
    target = _target(tmp_path, machine)
    monkeypatch.setitem(sys.modules, "capstone", None)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    start = BASE[machine] + 0x2fc
    window = general.disassemble_general_elf_window(target, start, thumb=machine == ARM)
    assert window == dict(start_vaddr=start, byte_length=4, tool="hex",
                          disassembly=f"{start:#x}: 00000000")
    for delta in (0x300, 0x2300, 0x2400):
        with pytest.raises(ValueError, match="executable"):
            general.disassemble_general_elf_window(target, BASE[machine] + delta)


@pytest.mark.parametrize("machine", [MIPS, ARM, 243])
def test_general_inspection_outside_elf64(tmp_path, machine):
    target = tmp_path / "target"
    target.write_bytes(_elf(machine=machine, order=">" if machine == MIPS else "<"))
    info = general.inspect_general_elf_overview(target)
    assert info["executable_segments"] and info["padding_regions"] == []
    assert general.search_general_elf_strings(target, "METADATA")["matches"][0]["text"] == "metadata"


def test_dynamic_import_names_and_section_boundaries(tmp_path):
    target = _target(tmp_path, X64)
    data = bytearray(target.read_bytes())
    # Add a string table and a dynamic symbol table in the file gap after RX.
    strings = b"\0puts\0local\0read\0"
    data[0x320:0x320 + len(strings)] = strings
    for i, (name, section) in enumerate([(1, 0), (6, 1), (12, 0), (1, 0)], 1):
        struct.pack_into("<IBBHQQ", data, 0x350 + i * 24, name, 0x12, 0, section, 0, 0)
    struct.pack_into("<Q", data, 40, len(data))
    struct.pack_into("<HHH", data, 58, 64, 3, 0)
    data.extend(bytes(64))
    data.extend(struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, 0x320, len(strings), 0, 0, 1, 0))
    data.extend(struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, 0x350, 5 * 24, 1, 1, 8, 24))
    target.write_bytes(data)
    info = general.inspect_general_elf_overview(target)
    assert info["dynamic_imports"] == ["puts", "read"]
    assert info["dynamic_import_count"] == 2
    assert info["padding_regions"][0]["capacity"] == 0x20
    assert general.search_general_elf_strings(target, "puts") == {"matches": []}


@pytest.mark.parametrize("machine,order,tool,flag", [
    (ARM, "<", "arm-linux-gnueabi-objdump", "force-thumb"),
    (MIPS, "<", "mips-linux-gnu-objdump", "-EL"),
    (MIPS, ">", "mips-linux-gnu-objdump", "-EB"),
    (X64, "<", "objdump", "i386:x86-64"),
    (A64, "<", "aarch64-linux-gnu-objdump", "aarch64"),
])
def test_raw_objdump_dispatch(tmp_path, monkeypatch, machine, order, tool, flag):
    if machine == MIPS:
        target = tmp_path / "target"
        target.write_bytes(_elf(machine=MIPS, order=order))
        start, off = 0x400400, 0x400
    else:
        target = _target(tmp_path, machine)
        off = SITE[machine]
        start = BASE[machine] + off

    def decode(argv, **options):
        assert argv[0] == tool and flag in argv and f"--adjust-vma={start}" in argv
        assert Path(argv[-1]).read_bytes() == target.read_bytes()[off:off + 4]
        assert options["timeout"] > 0
        return subprocess.CompletedProcess(argv, 0, f"window.bin\n  {start:x}:  nop\n".encode())

    monkeypatch.setitem(sys.modules, "capstone", None)
    monkeypatch.setattr(shutil, "which", lambda name: name)
    monkeypatch.setattr(subprocess, "run", decode)
    result = general.disassemble_general_elf_window(target, start, 4, thumb=machine == ARM)
    assert result["tool"] == tool
    assert result["disassembly"].strip() == f"{start:x}:  nop"


def _require_compiler(machine):
    gcc = {ARM: "arm-linux-gnueabi-gcc", A64: "aarch64-linux-gnu-gcc", X64: "x86_64-linux-gnu-gcc"}
    if shutil.which(gcc[machine]):
        return
    if (machine == X64 and platform.system() == "Linux"
            and platform.machine() == "x86_64" and shutil.which("gcc")):
        return
    clang = shutil.which("clang")
    if clang:
        targets = subprocess.run([clang, "-print-targets"], capture_output=True, text=True).stdout
        if {ARM: "arm", A64: "aarch64", X64: "x86-64"}[machine] in targets.split():
            return
    pytest.skip(f"No compiler targeting {ARCH[machine]}")


@pytest.mark.parametrize("machine", [ARM, A64, X64])
def test_live_compiler_and_checked_candidate(tmp_path, machine):
    _require_compiler(machine)
    target = _target(tmp_path, machine)
    arch = "arm32le_thumb" if machine == ARM else ARCH[machine]
    code = general.compile_general_helper(arch, SOURCE, tmp_path / "compiler")
    assert 0 < len(code) <= 4096
    edit = _edit(target, machine)
    built = patch.build_custom_elf_candidate(target, tmp_path / "out", byte_edits=[edit],
                                             helper_c_source=SOURCE)
    helper, = built["record"]["verified_helpers"]
    off = helper["file_offset"]
    assert built["candidate"].read_bytes()[off:off + helper["length"]] == code
    verdict = _verify(target, built, {0: SOURCE})
    assert verdict.passed, verdict.violations
    check = _verify(target, built, {0: "strncpy(d,s,4);"})
    assert check.passed and "strncpy" in check.safety_warnings[0]


@pytest.mark.parametrize("machine", [ARM, A64, X64])
def test_live_compiler_refuses_non_flat_objects(tmp_path, machine):
    _require_compiler(machine)
    cases = [
        ("int other(void) { return 1; }", "repair_entry"),
        ("extern int f(int); int repair_entry(int n) { return f(n); }", "external|relocation"),
        ("volatile int x = 2; int repair_entry(void) { return x; }", "section|external|relocation"),
        ("volatile int x; int repair_entry(void) { return x; }", "section|external|relocation|common"),
        ("const char *repair_entry(void) { return \"abc\"; }", "section|external|relocation"),
        ("int repair_entry(void) {", "compile"),
    ]
    for source, reason in cases:
        with pytest.raises(RepairError, match=reason) as exc:
            general.compile_general_helper(ARCH[machine], source, tmp_path, thumb=machine == ARM)
        assert exc.value.status == "repair_invalid"


def test_compiler_oversized_code(tmp_path):
    _require_compiler(X64)
    source = "int repair_entry(volatile int *p) {" + "++*p;" * 2200 + "return *p;}"
    with pytest.raises(RepairError, match="4096") as exc:
        general.compile_general_helper("x86_64", source, tmp_path)
    assert exc.value.status == "repair_invalid"


def test_source_guard_deadline_and_unavailable_toolchain(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: name)
    with pytest.raises(RepairError, match="deadline") as exc:
        general.compile_general_helper("aarch64", SOURCE, tmp_path, deadline=0)
    assert exc.value.status == "repair_invalid"
    monkeypatch.setattr(shutil, "which", lambda name: None)
    for source in (SOURCE, "strncpy(x,y,n);"):
        warnings = []
        with pytest.raises(RepairError, match="compiler") as exc:
            general.compile_general_helper("arm32le", source, tmp_path, thumb=True, safety_warnings=warnings)
        assert exc.value.status == "repair_invalid"
        assert bool(warnings) == ("strncpy" in source)


def test_mcp_thumb_disassembly_and_explicit_mode(tmp_path, monkeypatch):
    target = _target(tmp_path, ARM)
    web = tmp_path / "web"
    web.mkdir()
    server = RepairTools(tmp_path / "state", target, web)
    edit = _edit(target, ARM)
    result = _call(server, "disassemble_window", start_vaddr=edit["vaddr"], byte_length=2, thumb=True)
    assert result["byte_length"] == 2 and result["disassembly"]
    calls = []

    def compile_helper(arch, source, workdir, *, thumb, deadline, safety_warnings):
        calls.append((arch, thumb, source))
        return bytes.fromhex(RET[ARM])

    monkeypatch.setattr(patch, "compile_general_helper", compile_helper)
    direct = dict(vaddr=edit["vaddr"], expected_hex=edit["expected_hex"], replacement_hex="00bf00bf")
    for change, flag in [(direct, True), (dict(edit, branch_to_helper="thumb_b"), False)]:
        result = _call(server, "apply_custom_elf_patch", byte_edits=[change], helper_c_source=SOURCE,
                       helper_thumb=flag)
        assert result["built_ok"] and result["check3_passed"], result
    assert calls == [("arm32le", True, SOURCE)] * 2
