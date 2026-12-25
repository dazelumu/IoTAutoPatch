"""Architecture-neutral MicroIR abstract-interpretation engine.

Represents lifted machine operations (SP adjustments, frame address loads,
register moves, constant/string bindings, memory stores/loads, calls) across
MIPS32, ARM32, and AArch64 so buffer recovery and call-argument tracking share
one bounded forward abstract interpreter cached by ``(sha256, func_start, site)``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class AbiSpec:
    """Calling-convention register layout for MicroIR abstract interpretation."""

    name: str
    arg_regs: tuple[str, ...]
    ret_reg: str
    sp_reg: str
    fp_reg: str | None
    lr_reg: str | None
    word_bytes: int


MIPS32_O32_ABI = AbiSpec(
    name="mips32-o32",
    arg_regs=("$a0", "$a1", "$a2", "$a3"),
    ret_reg="$v0",
    sp_reg="$sp",
    fp_reg="$fp",
    lr_reg="$ra",
    word_bytes=4,
)

MIPS64_N32_ABI = AbiSpec(
    name="mips64-n32",
    arg_regs=("$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7"),
    ret_reg="$v0",
    sp_reg="$sp",
    fp_reg="$fp",
    lr_reg="$ra",
    word_bytes=8,
)

ARM32_AAPCS_ABI = AbiSpec(
    name="arm32-aapcs",
    arg_regs=("r0", "r1", "r2", "r3"),
    ret_reg="r0",
    sp_reg="sp",
    fp_reg="r11",
    lr_reg="lr",
    word_bytes=4,
)

AARCH64_AAPCS64_ABI = AbiSpec(
    name="aarch64-aapcs64",
    arg_regs=("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"),
    ret_reg="x0",
    sp_reg="sp",
    fp_reg="x29",
    lr_reg="x30",
    word_bytes=8,
)


@dataclass(frozen=True)
class MicroOp:
    """One lifted architecture-neutral micro-operation within a function."""

    vaddr: int
    op: str
    dst: str | None = None
    src: str | None = None
    base: str | None = None
    imm: int | None = None
    callee: str | None = None
    resolved_str: str | None = None


_IR_CACHE: dict[tuple[str, int, int, str], dict] = {}
_MAX_IR_CACHE = 512


def clear_ir_cache() -> None:
    """Clear the bounded MicroIR query cache (mainly for isolated tests)."""
    _IR_CACHE.clear()


def ir_analyze_frame_buffers(
    ops: Iterable[MicroOp],
    abi: AbiSpec,
    *,
    cache_key: tuple[str, int, int, str] | None = None,
) -> dict:
    """Recover total stack frame size and stack-buffer slots from MicroOp stream."""
    if cache_key is not None and cache_key in _IR_CACHE:
        cached = _IR_CACHE[cache_key]
        if "frame_summary" in cached:
            return dict(cached["frame_summary"])

    frame_bytes = 0
    observed_sp_offsets: set[int] = set()
    observed_fp_offsets: set[int] = set()
    reg_state: dict[str, dict] = {}

    for uop in ops:
        if uop.op == "sp_adjust" and uop.imm is not None and uop.imm > 0:
            frame_bytes += uop.imm
        elif uop.op == "frame_addr" and uop.dst is not None and uop.imm is not None:
            if uop.base == abi.fp_reg:
                observed_fp_offsets.add(uop.imm)
                reg_state[uop.dst] = {"kind": "fp_offset", "offset": uop.imm}
            else:
                observed_sp_offsets.add(uop.imm)
                reg_state[uop.dst] = {"kind": "sp_offset", "offset": uop.imm}
        elif uop.op == "mem_store" and uop.imm is not None and uop.base == abi.sp_reg:
            if uop.imm >= 0:
                observed_sp_offsets.add(uop.imm)
        elif uop.op == "mem_load" and uop.imm is not None and uop.base == abi.sp_reg:
            if uop.imm >= 0:
                observed_sp_offsets.add(uop.imm)
        elif uop.op == "reg_mov" and uop.dst is not None and uop.src is not None:
            if uop.src in reg_state:
                reg_state[uop.dst] = dict(reg_state[uop.src])

    sorted_sp = sorted(observed_sp_offsets)
    buffers: list[dict] = []
    for idx, off in enumerate(sorted_sp):
        next_off = sorted_sp[idx + 1] if idx + 1 < len(sorted_sp) else (frame_bytes if frame_bytes > off else None)
        bound = (next_off - off) if (next_off is not None and next_off > off) else None
        buffers.append({
            "sp_offset": off,
            "sp_offset_hex": f"0x{off:x}",
            "estimated_bytes": bound,
        })

    summary = {
        "abi": abi.name,
        "frame_bytes": frame_bytes if frame_bytes > 0 else None,
        "sp_offsets": sorted_sp,
        "fp_offsets": sorted(observed_fp_offsets),
        "buffers": buffers,
    }
    if cache_key is not None:
        if len(_IR_CACHE) >= _MAX_IR_CACHE:
            _IR_CACHE.clear()
        _IR_CACHE.setdefault(cache_key, {})["frame_summary"] = dict(summary)
    return summary


def ir_analyze_call_arguments(
    ops: Iterable[MicroOp],
    abi: AbiSpec,
    *,
    site_vaddr: int,
    target_sha256: str = "",
    func_start: int = 0,
) -> dict:
    """Propagate MicroOp definitions through a function slice up to ``site_vaddr``."""
    cache_key = (target_sha256, func_start, site_vaddr, abi.name) if target_sha256 else None
    if cache_key is not None and cache_key in _IR_CACHE and "call_summary" in _IR_CACHE[cache_key]:
        return dict(_IR_CACHE[cache_key]["call_summary"])

    regs: dict[str, dict] = {}
    stack_slots: dict[int, dict] = {}
    frame_bytes = 0
    observed_sp_offsets: set[int] = set()
    memset_bounds: list[tuple[int, int]] = []

    for uop in ops:
        if uop.vaddr > site_vaddr:
            break
        if uop.op == "sp_adjust" and uop.imm is not None and uop.imm > 0:
            frame_bytes += uop.imm
        elif uop.op == "frame_addr" and uop.dst and uop.imm is not None:
            if uop.base == abi.fp_reg:
                regs[uop.dst] = {"kind": "frame_slot", "offset": uop.imm, "base": abi.fp_reg}
            else:
                observed_sp_offsets.add(uop.imm)
                regs[uop.dst] = {"kind": "stack_buffer", "sp_offset": uop.imm}
        elif uop.op == "const_val" and uop.dst:
            if uop.resolved_str is not None:
                regs[uop.dst] = {"kind": "constant_string", "text": uop.resolved_str, "value": uop.imm}
            elif uop.imm is not None:
                regs[uop.dst] = {"kind": "immediate", "value": uop.imm}
        elif uop.op == "reg_mov" and uop.dst and uop.src:
            if uop.src in regs:
                regs[uop.dst] = dict(regs[uop.src])
            elif uop.src == abi.sp_reg:
                observed_sp_offsets.add(0)
                regs[uop.dst] = {"kind": "stack_buffer", "sp_offset": 0}
        elif uop.op == "mem_store" and uop.imm is not None and uop.base == abi.sp_reg:
            if uop.src and uop.src in regs:
                stack_slots[uop.imm] = dict(regs[uop.src])
            observed_sp_offsets.add(uop.imm)
        elif uop.op == "mem_load" and uop.dst and uop.imm is not None and uop.base == abi.sp_reg:
            observed_sp_offsets.add(uop.imm)
            if uop.imm in stack_slots:
                regs[uop.dst] = dict(stack_slots[uop.imm])
            else:
                regs[uop.dst] = {"kind": "stack_load", "sp_offset": uop.imm}
        elif uop.op == "call_site" and uop.vaddr < site_vaddr:
            callee = (uop.callee or "").lower()
            captured_args = [dict(regs.get(r, {"kind": "unknown"})) for r in abi.arg_regs[:4]]
            if "memset" in callee:
                a0 = regs.get(abi.arg_regs[0])
                a2 = regs.get(abi.arg_regs[2])
                if (
                    isinstance(a0, dict)
                    and a0.get("kind") == "stack_buffer"
                    and isinstance(a2, dict)
                    and a2.get("kind") == "immediate"
                    and isinstance(a2.get("value"), int)
                ):
                    memset_bounds.append((int(a0["sp_offset"]), int(a2["value"])))
            regs[abi.ret_reg] = {
                "kind": "callee_return",
                "callee": uop.callee,
                "call_vaddr": uop.vaddr,
                "call_vaddr_hex": f"0x{uop.vaddr:x}",
                "arguments": captured_args,
            }
            for clobber in abi.arg_regs[1:]:
                if clobber in regs and regs[clobber].get("kind") != "clobbered_by_call":
                    regs[clobber] = {"kind": "clobbered_by_call", "previous": dict(regs[clobber])}

    arg_map = {idx: dict(regs.get(r, {"kind": "unknown"})) for idx, r in enumerate(abi.arg_regs)}
    summary = {
        "abi": abi.name,
        "registers": arg_map,
        "stack_slots": dict(stack_slots),
        "frame_bytes": frame_bytes if frame_bytes > 0 else None,
        "observed_sp_offsets": sorted(observed_sp_offsets),
        "memset_bounds": memset_bounds,
    }
    if cache_key is not None:
        if len(_IR_CACHE) >= _MAX_IR_CACHE:
            _IR_CACHE.clear()
        _IR_CACHE.setdefault(cache_key, {})["call_summary"] = dict(summary)
    return summary


def ir_analyze_post_call_return_usage(
    ops: Iterable[MicroOp],
    abi: AbiSpec,
    *,
    site_vaddr: int,
) -> dict:
    """Inspect whether ``abi.ret_reg`` is overwritten unused after ``site_vaddr`` and detect pre-zeroed buffers."""
    zeroed_stack_offsets: set[int] = set()
    zeroed_addresses: set[int] = set()
    regs: dict[str, dict] = {}
    pre_zeroed_args: list[int] = []
    post_ops: list[MicroOp] = []
    after_call = False

    for uop in ops:
        if not after_call:
            if uop.vaddr < site_vaddr:
                if uop.op == "frame_addr" and uop.dst and uop.imm is not None and uop.base != abi.fp_reg:
                    regs[uop.dst] = {"kind": "sp_offset", "imm": uop.imm}
                elif uop.op == "const_val" and uop.dst and uop.imm is not None:
                    regs[uop.dst] = {"kind": "addr", "imm": uop.imm}
                elif uop.op == "reg_mov" and uop.dst and uop.src:
                    if uop.src in regs:
                        regs[uop.dst] = dict(regs[uop.src])
                elif uop.op == "call_site" and (uop.callee or "").lower() == "memset":
                    a0 = regs.get(abi.arg_regs[0], {})
                    fill = regs.get(abi.arg_regs[1], {})
                    size = regs.get(abi.arg_regs[2], {})
                    if (
                        fill.get("kind") == "addr"
                        and fill.get("imm") == 0
                        and size.get("kind") == "addr"
                        and isinstance(size.get("imm"), int)
                        and size["imm"] > 0
                    ):
                        if a0.get("kind") == "sp_offset" and isinstance(a0.get("imm"), int):
                            zeroed_stack_offsets.add(a0["imm"])
                        elif a0.get("kind") == "addr" and isinstance(a0.get("imm"), int):
                            zeroed_addresses.add(a0["imm"])
                continue
            if uop.vaddr == site_vaddr or uop.op == "call_site":
                for idx, reg in enumerate(abi.arg_regs[:4]):
                    b = regs.get(reg, {})
                    if (
                        (b.get("kind") == "sp_offset" and b.get("imm") in zeroed_stack_offsets)
                        or (b.get("kind") == "addr" and b.get("imm") in zeroed_addresses)
                    ):
                        pre_zeroed_args.append(idx)
                after_call = True
                continue
        else:
            if uop.op == "call_site" or len(post_ops) >= 12:
                break
            post_ops.append(uop)

    dead_on_fallthrough = False
    read_before_overwrite = False
    ret_reg = abi.ret_reg
    for uop in post_ops:
        reads_ret = uop.src == ret_reg or uop.base == ret_reg
        writes_ret = uop.dst == ret_reg and uop.src != ret_reg and uop.base != ret_reg
        if writes_ret and not reads_ret:
            dead_on_fallthrough = True
            break
        if reads_ret:
            read_before_overwrite = True
            break

    return {
        "return_reg": ret_reg,
        "dead_on_fallthrough": dead_on_fallthrough,
        "read_before_overwrite": read_before_overwrite,
        "pre_zeroed_buffer_args": pre_zeroed_args,
        "skip_with_zero_return_safe": bool(dead_on_fallthrough),
    }
