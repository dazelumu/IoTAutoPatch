"""Stage 1 regressions for ELF preservation and independent verification."""
import json
import struct
from dataclasses import replace

import pytest

from repair_tool.arch.arm32_encoding import encode_bl
from repair_tool.arch.registry import backend_for_target_bytes
from repair_tool.firmware import cli_patch_pipeline, implant
from repair_tool.firmware.elf_structural_audit import audit_elf_pair
from repair_tool.firmware.local_preservation import (
    verify_final_elf_preservation, verify_general_elf_candidate,
)
from test_pr6_cli_pipeline import OK_HTTP, REJECT_HTTP, baseline_case
from test_pr8c2_phase0b_pipeline import _Agents, _BINARY, _Guest, _run, qa_case

BASE, SITE, SPLIT = 0x400000, 0x400, 0xD574
ARM, MIPS = 40, 8
PROC, STACK = 0x70000000, 0x6474E551
LAYOUT = (PROC, 6, 3, 1, 1, 2, 4, STACK)


def _elf(bits=32, *, machine=ARM, kinds=LAYOUT, etype=2, order="<"):
    """Build a sectionless executable with touching RX/RW loads and a BSS tail."""
    header = struct.Struct(order + ("16sHHIIIIIHHHHHH" if bits == 32 else "16sHHIQQQIHHHHHH"))
    phdr = struct.Struct(order + ("8I" if bits == 32 else "II6Q"))
    ident = b"\x7fELF" + bytes((bits // 32, 1 if order == "<" else 2, 1))
    data = bytearray(SPLIT + 0x200)
    flags = {ARM: 0x05000002, MIPS: 0x1000}.get(machine, 0)
    header.pack_into(data, 0, ident, etype, machine, 1, BASE + SITE, header.size, 0, flags,
                     header.size, phdr.size, len(kinds), 0, 0, 0)
    interp = b"/lib/ld.so\0"
    data[0x300:0x300 + len(interp)] = interp
    data[0x320:0x328] = b"metadata"
    struct.pack_into(order + "III4s", data, 0x344, 4, 0, 1, b"GNU\0")
    # offset, file size, memory size, flags, alignment
    table_size = phdr.size * len(kinds)
    metadata = {
        PROC: (0x320, 8, 8, 4, 4),
        PROC + 1: (0x320, 8, 8, 4, 4),
        6: (header.size, table_size, table_size, 4, 4),
        3: (0x300, len(interp), len(interp), 4, 1),
        2: (0xD580, 16, 16, 6, 8),
        4: (0x344, 16, 16, 4, 4),
        STACK: (0, 0, 0, 6, 16),
        0: (0, 0, 0, 0, 0),
    }
    loads = iter([(0, SPLIT, SPLIT, 5, 4096), (SPLIT, 0x200, 0x300, 6, 4096)])
    for i, kind in enumerate(kinds):
        off, size, mem, perm, align = next(loads) if kind == 1 else metadata[kind]
        va = BASE + off if size else 0
        fields = (off, va, va, size, mem)
        entry = (kind, *fields, perm, align) if bits == 32 else (kind, perm, *fields, align)
        phdr.pack_into(data, header.size + i * phdr.size, *entry)
    if machine == MIPS:
        struct.pack_into(order + "II", data, SITE, 0x0C000000 | ((BASE + SITE + 64) >> 2), 0)
    elif machine == ARM:
        data[SITE:SITE + 4] = encode_bl(BASE + SITE, BASE + SITE + 64)
    return bytes(data)


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("change,reason", [
    ("valid", None),
    ("rwx", "New RWX"),
    ("stray", "Unexplained byte"),
    ("interp", "Changed PT_INTERP"),
    ("arm_proc", "Changed PT_ARM"),
    ("exidx", "Changed PT_ARM_EXIDX"),
    ("dynamic", "Changed PT_DYNAMIC"),
    ("phdr", "Changed PT_PHDR"),
    ("stack", "Unauthorized program header"),
    ("note", "Unauthorized program header"),
])
def test_general_elf_audit(tmp_path, bits, change, reason):
    # Exercise both PHDR encodings independently of the registered ISA backends.
    machine = ARM if bits == 32 or change in ("arm_proc", "exidx") else 62
    kinds = (PROC + 1, *LAYOUT[1:]) if change == "exidx" else LAYOUT
    before = _elf(bits, machine=machine, kinds=kinds)
    after = bytearray(before)
    after[SITE:SITE + 4] = b"edit"
    edits = [{"vaddr": BASE + SITE, "size": 4}]
    if change == "stray":
        after[SITE + 4] ^= 1
    elif change != "valid":
        slot = {"arm_proc": 0, "exidx": 0, "phdr": 1, "interp": 2, "rwx": 3,
                "dynamic": 5, "note": 6, "stack": 7}[change]
        flags_offset = 52 + 32 * slot + 24 if bits == 32 else 64 + 56 * slot + 4
        after[flags_offset] ^= 2 if change == "rwx" else 1
    original, candidate = tmp_path / "old", tmp_path / "new"
    original.write_bytes(before)
    candidate.write_bytes(after)
    verdict = verify_general_elf_candidate(original, candidate, declared_edits=edits)
    if reason is None:
        assert verdict.passed, verdict.violations
        assert audit_elf_pair(before, after, declared_edits=edits, record={}) == [(SITE, SITE + 4)]
    else:
        assert not verdict.passed and verdict.fail_tag == "FAIL_LOCAL_EQUIV"
        assert reason in str(verdict.violations)
        with pytest.raises(ValueError, match=reason):
            audit_elf_pair(before, after, declared_edits=edits, record={})


@pytest.mark.parametrize("kind,offset", [(3, 0x300), (2, 0xD580), (PROC, 0x320), (PROC + 1, 0x320)])
def test_protected_contents_cannot_be_declared_as_edits(kind, offset):
    before = _elf(kinds=(kind, 1, 1, 4))
    after = bytearray(before)
    after[offset] ^= 1
    with pytest.raises(ValueError, match="Changed PT_.* bytes"):
        audit_elf_pair(before, after, declared_edits=[(offset, 1)], record={})


@pytest.mark.parametrize("machine,order,kinds,slot,replaced", [
    (ARM, "<", LAYOUT, 6, "PT_NOTE"),
    (MIPS, ">", LAYOUT[1:], 5, "PT_NOTE"),
    (MIPS, "<", (1, 1, 2, PROC, 4), 3, "PT_REGINFO"),
    (ARM, "<", (*LAYOUT, 0), 8, "PT_NULL"),
], ids=["arm32le-note", "mips32be-note", "mips32le-reginfo", "arm32le-null"])
def test_touching_loads_reuse_one_slot(tmp_path, machine, order, kinds, slot, replaced):
    before = _elf(machine=machine, kinds=kinds, order=order)
    target = tmp_path / "target"
    target.write_bytes(before)
    code = bytes.fromhex("1eff2fe1") if machine == ARM else struct.pack(order + "II", 0x03E00008, 0)
    pending = [{"size": len(code), "placement_strategy": "appended_pt_load"}]
    with backend_for_target_bytes(before).analyze_elf(target) as view:
        assert view.elf.header["e_type"] == "ET_EXEC"
        assert not view.executable_padding_regions()
        assert not implant._plan_dynamic_tail_placement(view, pending)
        index, offset, size, va = implant._plan_appended_placement(view, pending)
        assert index == slot
        assert va > max(p["vaddr"] + p["memsz"] for p in view.load_segments())
    edit = dict(site=BASE + SITE, expected_hex=before[SITE:SITE + 4].hex(),
                mode="leaf", source="int repair_entry(void) { return 0; }")
    built = implant.build_candidate(target, [edit], tmp_path / "build",
                                    code_hex_by_site={BASE + SITE: code.hex()})
    after = built["candidate"].read_bytes()
    record = built["record"]
    load = record["appended_pt_load"]
    assert load["descriptor_reused"] and not load["phdr_table_relocated"]
    assert (load["phdr_index"], load["replaced_phdr_type"]) == (slot, replaced)
    assert record["edits"][0]["placement_strategy"] == "appended_pt_load"
    start = 52 + 32 * slot
    # Includes e_phoff, e_phnum and every untouched PHDR, even the processor-specific slot.
    assert before[:start] == after[:start]
    assert before[start + 32:SITE] == after[start + 32:SITE]
    assert struct.unpack_from(order + "8I", after, start) == (
        1, offset, va, va, size, size, 5, implant.APPEND_SEGMENT_ALIGNMENT,
    )
    assert offset >= len(before) and offset % load["alignment"] == va % load["alignment"]
    assert after[offset:offset + len(code)] == code
    verdict = verify_final_elf_preservation(baseline_binary=target, candidate_binary=built["candidate"],
                                            patch_record=record)
    assert verdict.passed, verdict.violations
    assert audit_elf_pair(before, after, declared_edits=record["edits"], record=record) == [
        (SITE, SITE + record["edits"][0]["redirect_span"])
    ]
    forged = {**record, "appended_pt_load": {**load, "replaced_phdr_type": "PT_INTERP"}}
    with pytest.raises(ValueError, match="replaced_phdr_type"):
        audit_elf_pair(before, after, declared_edits=record["edits"], record=forged)


@pytest.mark.parametrize("etype,kinds", [(2, (1, 1, 2)), (2, (3, 1, 1)), (3, (1, 1))])
def test_dynamic_image_without_slot_never_relocates_or_reuses_arm_header(tmp_path, etype, kinds):
    before = _elf(etype=etype, kinds=(PROC, *kinds))
    path = tmp_path / "input"
    path.write_bytes(before)
    pending = [{"size": 8, "placement_strategy": "appended_pt_load"}]
    with backend_for_target_bytes(before).analyze_elf(path) as view:
        assert implant._plan_appended_placement(view, pending)[0] == -1
        assert "file_off" not in pending[0]


def test_raw_processor_type_is_never_reginfo_on_arm(tmp_path, monkeypatch):
    # Some parsers return raw integers even for recognized processor-specific tags.
    kinds = (PROC, 1, 1, 2, 4)
    before = _elf(kinds=kinds)
    path = tmp_path / "input"
    path.write_bytes(before)
    pending = [{"size": 8, "placement_strategy": "appended_pt_load"}]
    with backend_for_target_bytes(before).analyze_elf(path) as view:
        segments = list(view.elf.iter_segments())
        for i in (0, 3, 4):
            segments[i].header["p_type"] = kinds[i]
        monkeypatch.setattr(view.elf, "iter_segments", lambda: iter(segments))
        assert implant._plan_appended_placement(view, pending)[0] == 4
        assert pending[0]["replaced_phdr_type"] == "PT_NOTE"


@pytest.mark.parametrize("slot", [0, 1, 2, 5, 7])
def test_declared_append_cannot_replace_protected_or_unrelated_header(slot):
    before = _elf()
    offset, va = 0x10000, BASE + 0x20000
    after = bytearray(before.ljust(offset, b"\0") + b"test")
    struct.pack_into("<8I", after, 52 + 32 * slot, 1, offset, va, va, 4, 4, 5, 4096)
    load = dict(phdr_index=slot, file_offset=offset, vaddr=va, filesz=4, memsz=4)
    with pytest.raises(ValueError, match="Changed PT_|Cannot replace occupied"):
        audit_elf_pair(before, after, declared_edits=[], record={"appended_pt_load": load})


def test_sealed_failure_stops_after_dev_pass(tmp_path, qa_case, monkeypatch):
    agents = _Agents(_BINARY)
    output = tmp_path / "run"

    def forbid_feedback(*args, **kwargs):
        pytest.fail("A sealed verdict must never be converted into repair feedback")

    monkeypatch.setattr(cli_patch_pipeline, "format_dev_non_leaky_feedback", forbid_feedback)
    result = _run(replace(qa_case, strict_sealed_holdout=True), output, agents, max_rounds=3)
    assert result.verdict == "FAIL" and result.fail_tags == ("FAIL_FUNCTIONAL",)
    assert result.rounds_used == 1 and len(agents.repair_prompts) == 1
    first, = result.rounds
    assert first.feedback_for_next_round is None
    dev = json.loads((output / "round_01/phase2/dev_verdict.json").read_bytes())
    assert dev["verdict"] == "PASS"
    assert dev["checks"]["check2"]["details"]["case_ids"] == ["typical", "sibling"]
    assert any(r.startswith("private_edge_73:") for r in first.verdict.checks["check2"].reasons)
    assert all(s not in agents.repair_prompts[0] for s in ("private_edge_73", "/limit-91"))
    guest = agents.guests[-1]
    assert [path for _, path in guest.requests].count("/limit-91") == 1
    assert guest.requests[-1][1] == "/limit-91" and guest.rollbacks == 0


@pytest.mark.parametrize("failure", ["rollback_fault_reproduced", "redeploy_normal_passed"])
def test_causal_replay_disqualifies_otherwise_passing_candidate(tmp_path, qa_case, monkeypatch, failure):
    agents = _Agents(_BINARY.replace("/limit-91", "/wide"))
    deliver = _Guest.deliver_http

    def replay(self, method, path, **kwargs):
        observed = deliver(self, method, path, **kwargs)
        if (self.rollbacks and self.redeploys == 1 and path == "/trigger"
                and failure == "rollback_fault_reproduced"):
            return replace(OK_HTTP, path=path)
        if self.redeploys == 2 and path == "/normal" and failure == "redeploy_normal_passed":
            return replace(REJECT_HTTP, path=path)
        return observed

    monkeypatch.setattr(_Guest, "deliver_http", replay)
    result = _run(replace(qa_case, strict_sealed_holdout=True), tmp_path / "run", agents, max_rounds=3)
    expected_tag = "FAIL_EVIDENCE" if failure == "rollback_fault_reproduced" else "FAIL_FUNCTIONAL"
    assert result.verdict == "FAIL" and result.fail_tags == (expected_tag,)
    assert result.rounds_used == 1
    guest = agents.guests[-1]
    assert (guest.rollbacks, guest.redeploys) == (1, 2)
    assert guest.requests[-4:] == [
        (digest, path) for digest in (result.phase0.baseline_sha256, result.final_candidate_sha256)
        for path in ("/normal", "/trigger")
    ]
    checks = result.rounds[0].verdict.checks
    assert all(checks[key].passed for key in ("check1", "check2", "check3"))
    causal = checks["causal_redeploy"]
    assert not causal.passed and causal.details[failure] is False
    assert causal.details["rollback_baseline_sha_matched"] and causal.details["redeploy_candidate_sha_matched"]
    assert causal.details["rollback_normal_passed"] and causal.details["redeploy_fault_blocked"]
    assert causal.details["rollback_fault_reproduced"] is (failure != "rollback_fault_reproduced")
    assert causal.details["redeploy_normal_passed"] is (failure != "redeploy_normal_passed")
