"""PR-N2 general ELF builder, measured Check 3 evidence and MCP submission."""
import hashlib
import json
import shutil
import struct
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from repair_tool.firmware import custom_elf_patch
from repair_tool.firmware.custom_elf_patch import build_custom_elf_candidate
from repair_tool.firmware.elf_structural_audit import _parse, audit_elf_pair
from repair_tool.firmware.iotpatch_mcp import RepairTools, _rpc
from repair_tool.firmware.local_preservation import (
    verify_artifact_preservation, verify_final_elf_preservation, verify_general_elf_candidate,
)
from test_pr4_endpoint_coverage import A, B, call_elf, freeze
from test_pr_l_verification_v2 import ARM, BASE, LAYOUT, MIPS, PROC, SITE, _elf

A64 = 183
RET = {"mips": "03e0000800000000", "arm": "1eff2fe1", "aarch64": "c0035fd6"}


def _target(tmp_path, data):
    path = tmp_path / "target"
    path.write_bytes(data)
    return path


def _edit(path, off=SITE, *, value=b"edit", branch=None, base=BASE):
    expected = path.read_bytes()[off:off + len(value)]
    action = dict(branch_to_helper=branch) if branch else dict(replacement_hex=value.hex())
    return dict(vaddr=base + off, expected_hex=expected.hex(), **action)


def _build(target, *edits, **kwargs):
    return build_custom_elf_candidate(target, target.parent / "out", byte_edits=edits, **kwargs)


def _verify(target, built, **kwargs):
    return verify_final_elf_preservation(
        baseline_binary=target, candidate_binary=built["candidate"], patch_record=built["record"], **kwargs)


@pytest.mark.parametrize("machine,order", [(MIPS, ">"), (MIPS, "<"), (ARM, "<")])
def test_instruction_and_unaligned_rodata(tmp_path, machine, order):
    data = bytearray(_elf(machine=machine, order=order))
    data[0x501:0x505] = b"0256"
    target = _target(tmp_path, data)
    insn = _edit(target, value=bytes(4))
    literal = dict(_edit(target, 0x501, value=b"0064"), reason="Reduce fixed limit")
    built = _build(target, insn, literal)
    candidate, record = built["candidate"], built["record"]
    assert candidate.stat().st_mode & 0o777 == 0o755
    assert target.read_bytes() == data
    assert candidate.read_bytes()[0x501:0x505] == b"0064"
    assert record["verified_helpers"] == [] and record["appended_pt_load"] is None
    assert record["declared_edits"][1]["reason"] == literal["reason"]
    sites = [BASE + SITE, BASE + 0x501]
    verdict = _verify(target, built, expected_sites=sites[::-1])
    assert verdict.passed, verdict.violations
    assert verdict.to_dict()["per_site"] == [
        dict(site=s, file_offset=s - BASE, length=4, passed=True, violations=[]) for s in sites]
    assert verify_artifact_preservation(
        baseline_file=target, candidate_file=candidate, patch_record=record).passed
    assert not _verify(target, built, expected_sites=sites[:1]).passed
    assert not _verify(target, built, expected_sites=sites + sites[:1]).passed


@pytest.mark.parametrize("offset,error", [(SITE + 1, "replacement_hex"), (SITE + 6, "Unexplained byte")])
def test_tamper_even_with_new_digest(tmp_path, offset, error):
    target = _target(tmp_path, _elf())
    built = _build(target, _edit(target))
    changed = bytearray(built["candidate"].read_bytes())
    changed[offset] ^= 1
    built["candidate"].write_bytes(changed)
    built["record"]["candidate_sha256"] = hashlib.sha256(changed).hexdigest()
    verdict = _verify(target, built)
    assert not verdict.passed and error in str(verdict.violations)


@pytest.mark.parametrize("offset,reason", [
    (0, "ELF header"), (52, "program header"), (0x2ff, "PT_INTERP"),
    (0x320, "PT_ARM_EXIDX"), (0xD580, "PT_DYNAMIC"),
])
def test_reject_protected_overlap(tmp_path, offset, reason):
    target = _target(tmp_path, _elf(kinds=(PROC + 1, *LAYOUT[1:])))
    with pytest.raises(ValueError, match=reason):
        _build(target, _edit(target, offset))
    assert not (tmp_path / "out/candidate").exists()


@pytest.mark.parametrize("count", [0, 33])
def test_count_and_overlapping_edits(tmp_path, count):
    target = _target(tmp_path, _elf())
    edit = _edit(target)
    with pytest.raises(ValueError, match="1..32"):
        _build(target, *([edit] * count))
    with pytest.raises(ValueError, match="overlaps"):
        _build(target, edit, _edit(target, SITE + 3))


@pytest.mark.parametrize("bad", [
    dict(expected_hex="00000000"), dict(expected_hex=""), dict(expected_hex="0"),
    dict(expected_hex="aa  bb"), dict(expected_hex="00" * 257), dict(expected_hex="zz"),
    dict(replacement_hex="ff"), dict(vaddr=True), dict(vaddr=0), dict(vaddr=BASE + 0xd800),
    dict(reason=0), dict(branch_to_helper="arm_bl"),
])
def test_bad_edits(tmp_path, bad):
    target = _target(tmp_path, _elf())
    with pytest.raises(ValueError):
        _build(target, dict(_edit(target), **bad))


@pytest.mark.parametrize("machine,order,branch,opcode", [
    (MIPS, ">", "mips_jal", 0x0C000000), (MIPS, "<", "mips_j", 0x08000000),
    (ARM, "<", "arm_bl", 0xEB000000), (ARM, "<", "arm_b", 0xEA000000),
    (A64, "<", "aarch64_bl", 0x94000000), (A64, "<", "aarch64_b", 0x14000000),
])
@pytest.mark.parametrize("slot", [0, 4])
def test_branch_and_in_place_rx_header(tmp_path, machine, order, branch, opcode, slot):
    bits = 64 if machine == A64 else 32
    before = _elf(bits, machine=machine, order=order, kinds=(1, 1, slot))
    target = _target(tmp_path, before)
    payload = RET[branch.split("_")[0]]
    built = _build(target, _edit(target, branch=branch), helper_code_hex=payload)
    record, after = built["record"], built["candidate"].read_bytes()
    helper, = record["verified_helpers"]
    addr, off = helper["vaddr"], helper["file_offset"]
    assert helper["length"] == len(bytes.fromhex(payload))
    assert after[off:off + helper["length"]].hex() == payload
    assert record["appended_pt_load"]["phdr_index"] == 2
    assert record["appended_pt_load"]["replaced_phdr_type"] == ("PT_NOTE" if slot else "PT_NULL")
    old, new = _parse(before), _parse(after)
    assert old.table == new.table and new.entries[2].flags == 5
    assert all(p.flags & 3 != 3 for p in new.entries if p.kind == 1)
    assert new.file_offset(addr, helper["length"]) == off
    delta = addr - BASE - SITE
    field = {MIPS: (addr >> 2) & 0x3ffffff, ARM: (delta - 8) // 4, A64: delta // 4}[machine]
    assert after[SITE:SITE + 4] == struct.pack(order + "I", opcode | field)
    assert audit_elf_pair(before, after, declared_edits=record["declared_edits"],
                          record=record) == [(SITE, SITE + 4)]
    verdict = _verify(target, built)
    assert verdict.passed, verdict.violations
    changed = bytearray(after)
    changed[off] ^= 1
    built["candidate"].write_bytes(changed)
    record["candidate_sha256"] = hashlib.sha256(changed).hexdigest()
    assert "Helper sha256" in str(_verify(target, built).violations)


@pytest.mark.parametrize("padding", [True, False])
def test_padding_then_dynamic_tail(tmp_path, padding):
    data = call_elf("mips32be")
    if not padding:
        data[0x300] = 1
    target = _target(tmp_path, data)
    built = _build(target, _edit(target, A - BASE, branch="mips_jal"), helper_code_hex=RET["mips"])
    record, after = built["record"], built["candidate"].read_bytes()
    assert record["appended_pt_load"] is None
    assert record["placements"][0]["placement_strategy"] == (
        "executable_padding" if padding else "dynamic_first_load_tail")
    assert len(after) == len(data) + (0 if padding else 8)
    assert record["verified_helpers"][0]["file_offset"] == (0x300 if padding else len(data))
    assert _verify(target, built).passed
    assert audit_elf_pair(bytes(data), after, declared_edits=record["declared_edits"], record=record)
    record["verified_helpers"][0]["vaddr"] += 4
    assert not _verify(target, built).passed


def test_invalid_branch_or_payload(tmp_path):
    target = _target(tmp_path, _elf())
    edit = _edit(target, branch="arm_bl")
    for bad in ("", "a", "00" * 65537, "zx"):
        with pytest.raises(ValueError):
            _build(target, edit, helper_code_hex=bad)
    for change in (dict(vaddr=BASE + SITE + 1, expected_hex=_edit(target, SITE + 1)["expected_hex"]),
                   dict(branch_to_helper="mips_jal"), dict(branch_to_helper="arm_bx"),
                   dict(expected_hex=edit["expected_hex"][:2])):
        with pytest.raises(ValueError):
            _build(target, dict(edit, **change), helper_code_hex=RET["arm"])
    with pytest.raises(ValueError, match="mutually exclusive"):
        _build(target, edit, helper_c_source="int x;", helper_code_hex="00")


@pytest.mark.parametrize("machine,branch,limit", [
    (ARM, "arm_bl", 1 << 25), (A64, "aarch64_b", 1 << 27), (MIPS, "mips_j", 1 << 28)])
def test_branch_limits(machine, branch, limit):
    image = _parse(_elf(64 if machine == A64 else 32, machine=machine))
    site = 0x10000000
    if machine == MIPS:
        assert custom_elf_patch._branch(image, branch, site - 4, site)
        with pytest.raises(ValueError, match="region"):
            custom_elf_patch._branch(image, branch, site, site + limit)
    else:
        pc = site + (8 if machine == ARM else 0)
        for delta in (-limit, limit - 4):
            assert custom_elf_patch._branch(image, branch, site, pc + delta)
        for delta in (-limit - 4, limit):
            with pytest.raises(ValueError, match="range"):
                custom_elf_patch._branch(image, branch, site, pc + delta)


def test_manifest_sources_and_record_binding(tmp_path):
    target = _target(tmp_path, call_elf())
    manifest = freeze(target, A)
    built = _build(target, _edit(target, A - BASE))
    assert _verify(target, built, manifest=manifest, c_sources_by_site={}).passed
    assert not _verify(target, built, manifest=freeze(target, B)).passed
    assert not _verify(target, built, manifest=replace(
        manifest, binary_sha256="a"*64, manifest_sha256="")).passed
    check = _verify(target, built, c_sources_by_site={0: "strncpy(d,s,8);"})
    assert check.passed and "strncpy" in check.safety_warnings[0]
    record = built["record"]
    assert not verify_general_elf_candidate(target, built["candidate"], patch_record=record,
                                             declared_edits=[]).passed
    for key, value in (("expected_hex", "ff"*4), ("site", B), ("length", 3), ("file_offset", 0)):
        forged = json.loads(json.dumps(record))
        for field in ("declared_edits", "edits"):
            forged[field][0][key] = value
        assert not _verify(target, dict(built, record=forged)).passed


def test_compiled_leaf_relocated_at_final_address(tmp_path, monkeypatch):
    target = _target(tmp_path, call_elf())
    backend = Mock()
    monkeypatch.setattr(custom_elf_patch, "backend_for_target_bytes", lambda _: backend)
    backend.validate_repair_object.return_value = dict(code_hex="00000000", jumps=[], branches=[])
    def relocate(code, addr, **kwargs):
        code[:] = struct.pack("<I", addr)
    backend.relocate_implant.side_effect = relocate
    source = "int repair_entry(int ret, int cap) { return ret >= cap ? cap - 1 : ret; }"
    built = _build(target, _edit(target, A - BASE, branch="arm_bl"), helper_c_source=source, deadline=123)
    assert "clamp" in built["safety_warnings"][0]
    backend.compile_repair.assert_called_once()
    assert backend.compile_repair.call_args.kwargs["deadline"] == 123
    backend.validate_repair_object.assert_called_once_with(backend.compile_repair.return_value, mode="leaf")
    helper, = built["record"]["verified_helpers"]
    off = helper["file_offset"]
    assert built["candidate"].read_bytes()[off:off + 4] == struct.pack("<I", helper["vaddr"])
    assert _verify(target, built, c_sources_by_site={0: source}).passed


@pytest.mark.parametrize("kind", ["direct", "compiled", "elf64"])
def test_mcp_submission(tmp_path, kind):
    web = tmp_path / "web"
    web.mkdir()
    base = BASE
    if kind == "elf64":
        data = bytearray(_elf(64, machine=A64, kinds=(1, 1, 0)))
        base += 1 << 32
        for pos in (24, 80, 88, 136, 144):
            struct.pack_into("<Q", data, pos, struct.unpack_from("<Q", data, pos)[0] + (1 << 32))
    else:
        data = _elf()
    target = _target(tmp_path, data)
    server = RepairTools(tmp_path / "state", target, web)
    request = dict(jsonrpc="2.0", id=1, method="tools/list")
    listing = _rpc(server, request)["result"]
    assert "nextCursor" not in listing
    names = {tool["name"] for tool in listing["tools"]}
    assert names == set(server.active_tools())
    assert "apply_custom_elf_patch" in names
    args, sources = {}, {}
    if kind == "compiled":
        if not shutil.which("clang") or "arm " not in subprocess.run(
                ["clang", "-print-targets"], capture_output=True, text=True).stdout:
            pytest.skip("ARM clang unavailable")
        sources["0"] = args["helper_c_source"] = "int repair_entry(void) { return 0; }"
    if kind == "elf64":
        args["helper_code_hex"] = RET["aarch64"]
    branch = {"direct": None, "compiled": "arm_bl", "elf64": "aarch64_bl"}[kind]
    edit = _edit(target, branch=branch, base=base)
    edit["vaddr"] = hex(base + SITE)
    result = server.call("apply_custom_elf_patch", dict(byte_edits=[edit], **args))
    assert result["built_ok"] and result["check3_passed"], result
    assert result["implanted_sites"] == [base + SITE]
    assert bool(result["helper_vaddr"]) == bool(branch)
    submit = dict(candidate_id=result["candidate_id"], summary="Bound the operation")
    with pytest.raises(ValueError, match="Unexpected field"):
        server.call("submit_candidate", dict(submit, covered_sites=[base + SITE + 4]))
    assert server.call("submit_candidate", submit)["submitted"]
    submission = json.loads((server.state / "submission.json").read_bytes())
    assert json.loads(Path(submission["c_sources_path"]).read_bytes()) == sources
    record = json.loads(Path(submission["patch_record_path"]).read_bytes())
    assert verify_artifact_preservation(baseline_file=target, candidate_file=Path(submission["candidate_path"]),
                                        patch_record=record).passed
    qa = RepairTools(tmp_path / "qa", target, web, mode="qa")
    with pytest.raises(ValueError, match="Unknown tool"):
        qa.call("apply_custom_elf_patch", dict(byte_edits=[edit]))


def test_standalone_exact_declared_edits(tmp_path):
    target = _target(tmp_path, _elf())
    built = _build(target, _edit(target))
    edit, = built["record"]["declared_edits"]
    assert verify_general_elf_candidate(
        target, built["candidate"], declared_edits=[edit], expected_sites=[edit["site"]]).passed
    for change in (dict(replacement_hex="ff" * 4), dict(expected_hex="ff" * 4),
                   dict(file_offset=edit["file_offset"] + 1)):
        assert not verify_general_elf_candidate(
            target, built["candidate"], declared_edits=[dict(edit, **change)]).passed


def test_bss_and_section_table_are_not_padding(tmp_path):
    target = _target(tmp_path, call_elf())
    edit = _edit(target, A - BASE, branch="arm_bl")
    with pytest.raises(ValueError, match="No safe RX"):
        _build(target, edit, helper_code_hex="00" * 260)
    data = bytearray(target.read_bytes())
    struct.pack_into("<I", data, 52 + 20, 0x340)
    target.write_bytes(data)
    with pytest.raises(ValueError, match="No safe RX"):
        _build(target, edit, helper_code_hex=RET["arm"])


def test_append_alignment_gap_is_audited(tmp_path):
    target = _target(tmp_path, _elf())
    built = _build(target, _edit(target, branch="arm_bl"), helper_code_hex=RET["arm"])
    after = bytearray(built["candidate"].read_bytes())
    helper, = built["record"]["verified_helpers"]
    assert len(after) == helper["file_offset"] + helper["length"] + 4
    after[-1] = 1
    built["candidate"].write_bytes(after)
    built["record"]["candidate_sha256"] = hashlib.sha256(after).hexdigest()
    assert "Unexplained appended byte" in str(_verify(target, built).violations)


def test_mcp_rejected_source_and_failed_submission(tmp_path):
    target = _target(tmp_path, _elf())
    web = tmp_path / "web"
    web.mkdir()
    server = RepairTools(tmp_path / "state", target, web)
    edit = _edit(target, branch="arm_bl")
    edit["vaddr"] = str(edit["vaddr"])
    result = server.call("apply_custom_elf_patch", {
        "byte_edits": [edit], "helper_c_source": "int repair_entry(void) { strncpy(d,s,4); }"})
    assert not result["built_ok"] and result["check3_fail_tag"] == "FAIL_GENERATION"
    assert "strncpy" in str(result["safety_warnings"]) and not result["check3_violations"]
    with pytest.raises(ValueError, match="Fix Check 3"):
        server.call("submit_candidate", dict(candidate_id=result["candidate_id"],
                                             summary="Rejected"))
    with pytest.raises(ValueError, match="branch_to_helper"):
        server.call("apply_custom_elf_patch", {"byte_edits": [dict(edit, branch_to_helper="invalid")]})
