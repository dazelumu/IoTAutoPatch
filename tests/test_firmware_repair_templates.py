from __future__ import annotations

import pytest
import subprocess
from pathlib import Path

from repair_tool.config import RepairError
from repair_tool.firmware.implant import build_candidate
from repair_tool.firmware.repair_templates import (
    compile_input_boundary_normalizer,
    compile_capacity_aware_sink,
    compile_bounded_copy_transform,
    compile_multi_site_transaction,
    compile_allocation_expander,
)
from tests.test_firmware_implant import (
    BOUNDED_NORMALIZATION_EXEC_ASM,
    DIRECT_JAL_EXEC_ASM,
    build_executable_direct_jal_target,
    build_executable_split_jalr_target,
    qemu_run,
)
from tests.test_firmware_repair_plan import (
    TARGET_SHA,
    capacity_claim,
    coverage,
    property_report,
)


def boundary_plan(*, status: str = "deployable") -> dict:
    return {
        "schema": "repair-plan-v1",
        "target_sha256": TARGET_SHA,
        "fault_signature": "SOAPAction overflow reaches shared string sink",
        "strategy": "input-boundary-normalizer",
        "status": status,
        "actions": [{
            "id": "normalize-source",
            "strategy": "input-boundary-normalizer",
            "site": 0x4122E0,
            "evidence": [
                {"id": "e-site", "role": "action-site"},
                {"id": "e-capacity", "role": "capacity"},
            ],
            "parameters": {"argument_index": 3, "max_offset": 32},
            "capacity_claim": capacity_claim(),
        }],
        "coverage_claim": coverage(),
        "rationale": "Normalize the request-owned value before downstream copies.",
    }


def capacity_plan(*, status: str = "deployable") -> dict:
    plan = boundary_plan(status=status)
    plan["strategy"] = "capacity-aware-sink"
    plan["actions"][0]["id"] = "guard-sink"
    plan["actions"][0]["strategy"] = "capacity-aware-sink"
    plan["rationale"] = "Skip a request-owned overlong value at a dominating sink."
    return plan


def bounded_copy_plan(*, status: str = "deployable") -> dict:
    plan = boundary_plan(status=status)
    plan["strategy"] = "bounded-copy-transform"
    plan["actions"][0]["id"] = "bound-copy"
    plan["actions"][0]["strategy"] = "bounded-copy-transform"
    plan["rationale"] = "Copy the request value into the proven object bound."
    return plan


def multi_site_plan(*, status: str = "deployable") -> dict:
    first = boundary_plan(status=status)["actions"][0]
    second = capacity_plan(status=status)["actions"][0]
    first["id"] = "normalize-source"
    second["id"] = "guard-sink"
    second["site"] = 0x4122F0
    second["evidence"] = [
        {"id": "e-site-2", "role": "action-site"},
        {"id": "e-capacity-2", "role": "capacity"},
    ]
    return {
        "schema": "repair-plan-v1",
        "target_sha256": TARGET_SHA,
        "fault_signature": "SOAPAction overflow reaches multiple copy paths",
        "strategy": "multi-site-transaction",
        "status": status,
        "actions": [first, second],
        "coverage_claim": coverage(),
        "rationale": "Two dominating cuts are required to cover all paths.",
    }


def allocation_plan(*, status: str = "deployable") -> dict:
    plan = boundary_plan(status=status)
    plan["strategy"] = "allocation-expander"
    plan["actions"][0]["id"] = "expand-allocation"
    plan["actions"][0]["strategy"] = "allocation-expander"
    plan["actions"][0]["parameters"] = {
        "argument_index": 1,
        "old_size": 32,
        "new_size": 64,
    }
    plan["actions"][0]["capacity_claim"] = {
        **capacity_claim(),
        "capacity_bytes": 64,
        "safe_write_limit": 64,
    }
    plan["rationale"] = "Expand the proven request object allocation."
    return plan


def compile_kwargs(**overrides):
    kwargs = {
        "expected_hex": "8f998094000000000320f80927a40018",
        "evidence": ["e-site", "e-capacity", "e-argument"],
        "argument_index": 3,
        "max_offset": 32,
        "capacity_evidence": "e-capacity",
    }
    kwargs.update(overrides)
    return kwargs


def test_compiles_proven_boundary_plan_to_controller_patch_intent() -> None:
    plan = boundary_plan()
    result = compile_input_boundary_normalizer(
        plan, [property_report(0x4122E0)], **compile_kwargs())
    assert result["schema"] == "repair-template-intent-v1"
    edit = result["edit"]
    proof = result["proof"]
    assert edit["site"] == 0x4122E0
    assert edit["mode"] == "wrapper"
    assert edit["effect"]["kind"] == "bounded_normalization"
    assert edit["effect"]["argument"] == 3
    assert edit["effect"]["max_offset"] == 32
    assert edit["effect"]["termination"] == 0
    assert edit["effect"]["fallback"] == "call_original"
    assert proof["property_report"] == {
        "taint": "request_owned",
        "capacity": "known_safe",
        "dominance": "dominating",
        "semantic_blast_radius": "single_caller",
    }
    assert proof["writes"] == [
        {"register": "$a3", "offset": 31, "value": 0, "bytes": 1}
    ]
    assert proof["preserves_original_call"] is True
    assert proof["model_source"] is False
    assert len(proof["template_id"]) == 64


def test_rejects_non_dominating_or_capacity_unknown_candidate() -> None:
    report = property_report(
        0x4122E0,
        capacity="unknown",
        dominance="path_hit_only",
        blast="unknown",
    )
    report["deployment_blockers"] = [
        "capacity_unknown", "dominance_path_hit_only", "blast_radius_unknown"
    ]
    report["recommended_next"] = [
        "capacity_oracle", "cut_dominance_probe"
    ]
    plan = boundary_plan(status="evidence_required")
    plan["missing_evidence"] = [
        "site 0x4122e0: capacity_oracle",
        "site 0x4122e0: cut_dominance_probe",
    ]
    with pytest.raises(RepairError):
        compile_input_boundary_normalizer(
            plan, [report], **compile_kwargs())


def test_rejects_shared_sink_and_unproven_plan() -> None:
    shared = property_report(0x4122E0, blast="shared")
    shared["deployment_blockers"] = ["blast_radius_shared"]
    shared["recommended_next"] = ["semantic_blast_radius_probe"]
    with pytest.raises(RepairError) as exc_info:
        compile_input_boundary_normalizer(
            boundary_plan(), [shared], **compile_kwargs())
    assert exc_info.value.details["allowed_status"] == "evidence_required"


def test_rejects_missing_capacity_or_out_of_bound_write() -> None:
    clean = boundary_plan()
    clean["actions"][0].pop("capacity_claim")
    # Recompute plan identity by passing through validation semantics is not
    # needed here because the template validator rejects the action directly.
    with pytest.raises(RepairError):
        compile_input_boundary_normalizer(
            clean, [property_report(0x4122E0)],
            **compile_kwargs(max_offset=32))

    report = property_report(0x4122E0)
    with pytest.raises(RepairError):
        compile_input_boundary_normalizer(
            boundary_plan(), [report],
            **compile_kwargs(max_offset=64))


def test_rejects_wrong_strategy_dropped_evidence_or_bad_hex() -> None:
    guard = boundary_plan()
    guard["strategy"] = "guard-insertion"
    guard["actions"][0]["strategy"] = "guard-insertion"
    with pytest.raises(RepairError):
        compile_input_boundary_normalizer(
            guard, [property_report(0x4122E0)], **compile_kwargs())

    with pytest.raises(RepairError):
        compile_input_boundary_normalizer(
            boundary_plan(), [property_report(0x4122E0)],
            **compile_kwargs(evidence=["e-site", "e-argument"]))

    with pytest.raises(RepairError):
        compile_input_boundary_normalizer(
            boundary_plan(), [property_report(0x4122E0)],
            **compile_kwargs(expected_hex="xyz"))


def test_boundary_template_builds_and_qemu_normalizes_direct_jal(
        tmp_path: Path) -> None:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang/qemu-mips not available")
    if probe.returncode != 0:
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=BOUNDED_NORMALIZATION_EXEC_ASM)
    assert qemu_run(target).returncode == 22

    site = registered["vaddr"]
    report = property_report(site)
    plan = boundary_plan()
    plan["actions"][0]["site"] = site
    plan["actions"][0]["parameters"] = {
        "argument_index": 0, "max_offset": 8,
    }
    intent = compile_input_boundary_normalizer(
        plan, [report],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-argument"],
        argument_index=0,
        max_offset=8,
        capacity_evidence="e-capacity",
    )
    built = build_candidate(target, [intent["edit"]], tmp_path / "candidate")
    assert qemu_run(built["candidate"]).returncode == 21

    # A short, already-terminated request must preserve the original call.
    data = bytearray(target.read_bytes())
    needle = b"A" * 128
    index = data.find(needle)
    assert index >= 0
    data[index] = 0
    terminated = tmp_path / "terminated-target"
    terminated.write_bytes(data)
    short_intent = compile_input_boundary_normalizer(
        plan, [report],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-argument"],
        argument_index=0,
        max_offset=8,
        capacity_evidence="e-capacity",
    )
    short_built = build_candidate(
        terminated, [short_intent["edit"]], tmp_path / "short-candidate")
    assert qemu_run(short_built["candidate"]).returncode == 20


def test_capacity_sink_template_builds_and_qemu_guards_direct_jal(
        tmp_path: Path) -> None:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang/qemu-mips not available")
    if probe.returncode != 0:
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=BOUNDED_NORMALIZATION_EXEC_ASM)
    assert qemu_run(target).returncode == 22
    site = registered["vaddr"]
    plan = capacity_plan()
    plan["actions"][0]["site"] = site
    plan["actions"][0]["parameters"] = {
        "argument_index": 0, "max_offset": 8,
    }
    intent = compile_capacity_aware_sink(
        plan, [property_report(site)],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-argument"],
        argument_index=0,
        max_offset=8,
        capacity_evidence="e-capacity",
    )
    edit = intent["edit"]
    assert edit["effect"]["kind"] == "capacity_guard"
    assert intent["proof"]["writes"] == []
    built = build_candidate(target, [edit], tmp_path / "guarded")
    assert built["record"]["implants"][0]["patch_ir"][
        "operation"] == "capacity_guard_gate"
    # The synthetic caller enters with $v0=0. Skipping the sink preserves it.
    assert qemu_run(built["candidate"]).returncode == 0

    # A terminated value inside the proven bound reaches the original helper.
    data = bytearray(target.read_bytes())
    index = data.find(b"A" * 128)
    assert index >= 0
    data[index] = 0
    terminated = tmp_path / "terminated-guard"
    terminated.write_bytes(data)
    bounded_built = build_candidate(
        terminated, [edit], tmp_path / "bounded-guard")
    assert qemu_run(bounded_built["candidate"]).returncode == 20

    shared = property_report(site, blast="shared")
    shared["deployment_blockers"] = ["blast_radius_shared"]
    shared["recommended_next"] = ["semantic_blast_radius_probe"]
    with pytest.raises(RepairError):
        compile_capacity_aware_sink(
            plan, [shared], expected_hex=registered["bytes_hex"],
            evidence=["e-site", "e-capacity", "e-argument"],
            argument_index=0, max_offset=8,
            capacity_evidence="e-capacity")

    # The same plan must not compile when the required property is missing.
    unproven = property_report(
        site, capacity="unknown", dominance="path_hit_only", blast="unknown")
    unproven["deployment_blockers"] = [
        "capacity_unknown", "dominance_path_hit_only",
        "blast_radius_unknown",
    ]
    unproven["recommended_next"] = [
        "capacity_oracle", "cut_dominance_probe"
    ]
    unproven_plan = {**plan, "status": "evidence_required"}
    unproven_plan["missing_evidence"] = [
        f"site {site:#x}: capacity_oracle",
        f"site {site:#x}: cut_dominance_probe",
    ]
    with pytest.raises(RepairError):
        compile_input_boundary_normalizer(
            unproven_plan, [unproven], expected_hex=registered["bytes_hex"],
            evidence=["e-site", "e-capacity", "e-argument"],
            argument_index=0, max_offset=8,
            capacity_evidence="e-capacity")


def test_capacity_sink_template_builds_and_qemu_guards_split_jalr(
        tmp_path: Path) -> None:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang/qemu-mips not available")
    if probe.returncode != 0:
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_split_jalr_target(tmp_path)
    assert qemu_run(target).returncode == 22
    site = registered["vaddr"]
    plan = capacity_plan()
    plan["actions"][0]["site"] = site
    plan["actions"][0]["parameters"] = {
        "argument_index": 3, "max_offset": 8,
    }
    intent = compile_capacity_aware_sink(
        plan, [property_report(site)],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-argument"],
        argument_index=3,
        max_offset=8,
        capacity_evidence="e-capacity",
    )
    built = build_candidate(target, [intent["edit"]], tmp_path / "guarded")
    assert built["record"]["implants"][0]["patch_ir"][
        "operation"] == "capacity_guard_gate"
    assert built["record"]["implants"][0]["patch_ir"][
        "source_sequence"] == "split_t9_jalr"
    assert qemu_run(built["candidate"]).returncode == 0

    # The displaced gap advances $a3 by four bytes. A terminator visible after
    # replay is inside the proven capacity and must reach the original callee.
    data = bytearray(target.read_bytes())
    index = data.find(b"A" * 128)
    assert index >= 0
    data[index + 4] = 0
    terminated = tmp_path / "terminated-guard"
    terminated.write_bytes(data)
    bounded_built = build_candidate(
        terminated, [intent["edit"]], tmp_path / "bounded-guard")
    assert qemu_run(bounded_built["candidate"]).returncode == 20


BOUNDED_COPY_EXEC_ASM = (
    r"""
    .set noreorder
    .set noat
    .set nomicromips
    .set nomacro
    .text
    .globl __start
__start:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    jal entry
     nop
    move $a0, $v0
    andi $a0, $a0, 0xff
    li $v0, 4001
    syscall
     nop
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
1:
    b 1b
     nop

    .globl entry
    .type entry, @function
entry:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    lui $a0, %hi(request)
    addiu $a0, $a0, %lo(request)
    lui $a1, %hi(destination)
    addiu $a1, $a1, %lo(destination)
    jal direct_helper
     sll $a0, $a0, 0
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
    .size entry, .-entry

    .globl direct_helper
    .type direct_helper, @function
direct_helper:
    lbu $t0, 0($a1)
    beq $t0, $zero, terminated
     nop
    lbu $t0, 7($a1)
    beq $t0, $zero, normalized
     nop
    li $v0, 22
    jr $ra
     nop
terminated:
    li $v0, 20
    jr $ra
     nop
normalized:
    li $v0, 21
    jr $ra
     nop
    .size direct_helper, .-direct_helper
"""
)


BOUNDED_COPY_SPLIT_EXEC_ASM = (
    r"""
    .set noreorder
    .set noat
    .set nomicromips
    .set nomacro
    .text
    .globl __start
__start:
    lui $gp, %hi(_gp)
    addiu $gp, $gp, %lo(_gp)
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    lui $t9, %hi(entry)
    addiu $t9, $t9, %lo(entry)
    jalr $t9
     nop
    move $a0, $v0
    andi $a0, $a0, 0xff
    li $v0, 4001
    syscall
     nop
1:
    b 1b
     nop

    .globl entry
    .type entry, @function
entry:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    lui $a3, %hi(request)
    addiu $a3, $a3, %lo(request)
    lw $t9, %call16(normalize_me)($gp)
    addiu $a3, $a3, 4
    addiu $a2, $a3, 124
    jalr $t9
     move $a1, $zero
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
    .size entry, .-entry

    .globl normalize_me
    .type normalize_me, @function
normalize_me:
    lbu $t0, 0($a2)
    beq $t0, $zero, terminated
     nop
    lbu $t0, 7($a2)
    beq $t0, $zero, normalized
     nop
    li $v0, 22
    jr $ra
     nop
terminated:
    li $v0, 20
    jr $ra
     nop
normalized:
    li $v0, 21
    jr $ra
     nop
    .size normalize_me, .-normalize_me

    .data
request:
    .fill 128, 1, 65
destination:
    .ascii "BCOPY_OK\0"
    .fill 119, 1, 66

    .section .foo,"ax",@progbits
    .byte 0
    .space 0x1000
"""
)


ALLOCATION_EXPANDER_EXEC_ASM = (
    r"""
    .set noreorder
    .set noat
    .set nomicromips
    .set nomacro
    .text
    .globl __start
__start:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    jal entry
     nop
    move $a0, $v0
    andi $a0, $a0, 0xff
    li $v0, 4001
    syscall
     nop
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
1:
    b 1b
     nop

    .globl entry
    .type entry, @function
entry:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    addiu $a1, $zero, 32
    jal direct_helper
     sll $a0, $a0, 0
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
    .size entry, .-entry

    .globl direct_helper
    .type direct_helper, @function
direct_helper:
    move $v0, $a1
    jr $ra
     nop
    .size direct_helper, .-direct_helper

    .section .foo,"ax",@progbits
    .byte 0
    .space 0x1000
"""
)

def test_bounded_copy_template_builds_and_qemu_copies_direct_jal(
        tmp_path: Path) -> None:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang/qemu-mips not available")
    if probe.returncode != 0:
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=BOUNDED_COPY_EXEC_ASM)
    assert qemu_run(target).returncode == 22
    site = registered["vaddr"]
    plan = bounded_copy_plan()
    plan["actions"][0]["site"] = site
    plan["actions"][0]["capacity_claim"]["safe_write_limit"] = 8
    plan["actions"][0]["parameters"] = {
        "source_index": 0, "destination_index": 1, "max_bytes": 8,
    }
    intent = compile_bounded_copy_transform(
        plan, [property_report(site)],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-source"],
        source_index=0,
        destination_index=1,
        max_bytes=8,
        capacity_evidence="e-capacity",
    )
    edit = intent["edit"]
    assert edit["effect"]["kind"] == "bounded_copy"
    assert intent["proof"]["writes"][0]["bytes"] == 8
    built = build_candidate(target, [edit], tmp_path / "bounded-copy")
    assert built["record"]["implants"][0]["patch_ir"][
        "operation"] == "bounded_copy_gate"
    assert qemu_run(built["candidate"]).returncode == 21

    stale = build_candidate(
        target, [{**edit, "expected_hex": "00" * (len(edit["expected_hex"]) // 2)}],
        tmp_path / "bounded-copy-stale")
    assert stale["record"]["implants"][0]["patch_ir"][
        "operation"] == "bounded_copy_gate"


def test_bounded_copy_template_builds_and_qemu_copies_split_jalr(
        tmp_path: Path) -> None:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang/qemu-mips not available")
    if probe.returncode != 0:
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_split_jalr_target(
        tmp_path, source_asm=BOUNDED_COPY_SPLIT_EXEC_ASM)
    assert qemu_run(target).returncode == 22
    site = registered["vaddr"]
    plan = bounded_copy_plan()
    plan["actions"][0]["site"] = site
    plan["actions"][0]["capacity_claim"]["safe_write_limit"] = 8
    plan["actions"][0]["parameters"] = {
        "source_index": 3, "destination_index": 2, "max_bytes": 8,
    }
    intent = compile_bounded_copy_transform(
        plan, [property_report(site)],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-source"],
        source_index=3,
        destination_index=2,
        max_bytes=8,
        capacity_evidence="e-capacity",
    )
    built = build_candidate(
        target, [intent["edit"]], tmp_path / "split-bounded-copy")
    assert built["record"]["implants"][0]["patch_ir"][
        "source_sequence"] == "split_t9_jalr"
    assert qemu_run(built["candidate"]).returncode == 21


def test_multi_site_transaction_compiles_atomic_controller_edits() -> None:
    plan = multi_site_plan()
    result = compile_multi_site_transaction(
        plan,
        [property_report(0x4122E0), property_report(0x4122F0)],
        expected_hex_by_site={
            0x4122E0: "8f998094000000000320f80927a40018",
            0x4122F0: "8f998094000000000320f80927a40018",
        },
        evidence_by_site={
            0x4122E0: ["e-site", "e-capacity", "e-argument"],
            0x4122F0: ["e-site-2", "e-capacity-2", "e-argument"],
        },
        parameters_by_site={
            0x4122E0: {
                "argument_index": 3,
                "max_offset": 32,
                "capacity_evidence": "e-capacity",
            },
            0x4122F0: {
                "argument_index": 3,
                "max_offset": 32,
                "capacity_evidence": "e-capacity-2",
            },
        },
    )
    assert result["strategy"] == "multi-site-transaction"
    assert result["atomic_deployment"] is True
    assert result["atomic_rollback"] is True
    assert result["partial_deployment_allowed"] is False
    assert len(result["edits"]) == 2
    assert result["edits"][0]["effect"]["kind"] == "bounded_normalization"
    assert result["edits"][1]["effect"]["kind"] == "capacity_guard"
    assert result["transaction_id"]


def test_multi_site_transaction_accepts_components_under_transaction_gate() -> None:
    plan = multi_site_plan()
    reports = [
        property_report(0x4122E0, dominance="path_relevant_non_dominating"),
        property_report(0x4122F0, dominance="path_relevant_non_dominating"),
        {
            "schema": "transaction-property-report-v1",
            "normal_behavior": "preserved",
            "union_coverage": "full_observed_trigger_path",
            "minimal_cover": True,
            "atomic_rollback": True,
            "action_sites": [0x4122E0, 0x4122F0],
            "action_effects": {
                "0x004122e0": {
                    "standalone_dominance": "transaction_component"},
                "0x004122f0": {
                    "standalone_dominance": "transaction_component"},
            },
            "evidence": ["e-tx-replay"],
        },
    ]
    result = compile_multi_site_transaction(
        plan, reports,
        expected_hex_by_site={
            0x4122E0: "8f998094000000000320f80927a40018",
            0x4122F0: "8f998094000000000320f80927a40018",
        },
        evidence_by_site={
            0x4122E0: ["e-site", "e-capacity", "e-tx-replay"],
            0x4122F0: ["e-site-2", "e-capacity-2", "e-tx-replay"],
        },
        parameters_by_site={
            0x4122E0: {"argument_index": 3, "max_offset": 32,
                       "capacity_evidence": "e-capacity"},
            0x4122F0: {"argument_index": 3, "max_offset": 32,
                       "capacity_evidence": "e-capacity-2"},
        },
    )
    assert len(result["edits"]) == 2
    assert result["proofs"][0]["property_report"]["dominance"] == "dominating"
    assert result["proofs"][0]["transaction_component"] is True

    invalid = [{**reports[-1], "minimal_cover": False}]
    with pytest.raises(RepairError):
        compile_multi_site_transaction(
            plan, [*reports[:-1], invalid[0]],
            expected_hex_by_site={
                0x4122E0: "8f998094000000000320f80927a40018",
                0x4122F0: "8f998094000000000320f80927a40018",
            },
            evidence_by_site={
                0x4122E0: ["e-site", "e-capacity"],
                0x4122F0: ["e-site-2", "e-capacity-2"],
            },
            parameters_by_site={
                0x4122E0: {"argument_index": 3, "max_offset": 32,
                           "capacity_evidence": "e-capacity"},
                0x4122F0: {"argument_index": 3, "max_offset": 32,
                           "capacity_evidence": "e-capacity-2"},
            },
        )


def test_multi_site_transaction_rejects_missing_site_bytes_before_edits() -> None:
    plan = multi_site_plan()
    with pytest.raises(RepairError) as exc_info:
        compile_multi_site_transaction(
            plan,
            [property_report(0x4122E0), property_report(0x4122F0)],
            expected_hex_by_site={0x4122E0: "00" * 16},
            evidence_by_site={
                0x4122E0: ["e-site", "e-capacity", "e-argument"],
                0x4122F0: ["e-site-2", "e-capacity-2", "e-argument"],
            },
            parameters_by_site={
                0x4122E0: {
                    "argument_index": 3,
                    "max_offset": 32,
                    "capacity_evidence": "e-capacity",
                },
                0x4122F0: {
                    "argument_index": 3,
                    "max_offset": 32,
                    "capacity_evidence": "e-capacity-2",
                },
            },
        )
    assert "missing expected site bytes" in str(exc_info.value)


def test_allocation_expander_compiles_proven_doubling_only() -> None:
    result = compile_allocation_expander(
        allocation_plan(),
        [property_report(0x4122E0)],
        expected_hex="8f998094000000000320f80927a40018",
        evidence=["e-site", "e-capacity", "e-allocation"],
        argument_index=1,
        old_size=32,
        new_size=64,
        capacity_evidence="e-capacity",
    )
    assert result["edit"]["effect"] == {
        "kind": "allocation_expansion",
        "argument": 1,
        "old_size": 32,
        "new_size": 64,
        "evidence": ["e-capacity", "e-allocation"],
    }
    assert result["proof"]["operation"] == "allocation_expander_gate"
    assert result["proof"]["writes"] == []
    assert result["proof"]["always_calls_original_target"] is True

    bad = allocation_plan()
    bad["actions"][0]["parameters"]["new_size"] = 128
    bad["actions"][0]["capacity_claim"]["capacity_bytes"] = 128
    bad["actions"][0]["capacity_claim"]["safe_write_limit"] = 128
    with pytest.raises(RepairError) as exc_info:
        compile_allocation_expander(
            bad,
            [property_report(0x4122E0)],
            expected_hex="8f998094000000000320f80927a40018",
            evidence=["e-site", "e-capacity", "e-allocation"],
            argument_index=1,
            old_size=32,
            new_size=128,
            capacity_evidence="e-capacity",
        )
    assert "double" in str(exc_info.value)


def test_allocation_expander_builds_and_qemu_expands_direct_jal_argument(
        tmp_path: Path) -> None:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang/qemu-mips not available")
    if probe.returncode != 0:
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=ALLOCATION_EXPANDER_EXEC_ASM)
    assert qemu_run(target).returncode == 32
    site = registered["vaddr"]
    plan = allocation_plan()
    plan["actions"][0]["site"] = site
    plan["actions"][0]["capacity_claim"] = {
        **capacity_claim(),
        "capacity_bytes": 64,
        "safe_write_limit": 64,
    }
    intent = compile_allocation_expander(
        plan,
        [property_report(site)],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-allocation"],
        argument_index=1,
        old_size=32,
        new_size=64,
        capacity_evidence="e-capacity",
    )
    built = build_candidate(target, [intent["edit"]], tmp_path / "expanded")
    assert built["record"]["implants"][0]["patch_ir"][
        "operation"] == "allocation_expander_gate"
    assert qemu_run(built["candidate"]).returncode == 64


def test_boundary_template_builds_and_qemu_normalizes_split_jalr(
        tmp_path: Path) -> None:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang/qemu-mips not available")
    if probe.returncode != 0:
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_split_jalr_target(tmp_path)
    assert qemu_run(target).returncode == 22

    site = registered["vaddr"]
    report = property_report(site)
    plan = boundary_plan()
    plan["actions"][0]["site"] = site
    plan["actions"][0]["parameters"] = {"argument_index": 3, "max_offset": 8}
    intent = compile_input_boundary_normalizer(
        plan, [report],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-argument"],
        argument_index=3,
        max_offset=8,
        capacity_evidence="e-capacity",
    )
    built = build_candidate(target, [intent["edit"]], tmp_path / "split-candidate")
    assert qemu_run(built["candidate"]).returncode == 21

    # The split redirect replays the displaced $a3 += 4 argument setup, so a
    # terminator visible after replay must preserve the original helper exit.
    data = bytearray(target.read_bytes())
    index = data.find(b"A" * 128)
    assert index >= 0
    data[index + 4] = 0
    terminated = tmp_path / "terminated-split"
    terminated.write_bytes(data)
    short = compile_input_boundary_normalizer(
        plan, [report],
        expected_hex=registered["bytes_hex"],
        evidence=["e-site", "e-capacity", "e-argument"],
        argument_index=3,
        max_offset=8,
        capacity_evidence="e-capacity",
    )
    short_built = build_candidate(
        terminated, [short["edit"]], tmp_path / "split-short")
    assert qemu_run(short_built["candidate"]).returncode == 20
