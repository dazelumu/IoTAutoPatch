"""MIPS32 ELF dataflow, inline-copy, and call-argument recovery mixin."""
from __future__ import annotations

import hashlib
import os
import re

from .mips32_encoding import (
    ARGUMENT_REGISTERS,
    CALLER_SAVED_REGISTERS,
    FUNCT_ADDU,
    INSTRUCTION_JR_RA,
    MAX_GP_BASE_OFFSET_DISTANCE,
    MAX_INLINE_COPY_DEPTH,
    MAX_INLINE_COPY_HELPERS,
    MAX_INLINE_COPY_INSTRUCTIONS,
    MAX_LITERAL_PAIR_DISTANCE,
    MAX_REQUEST_SOURCE_CONSUMERS,
    MAX_REQUEST_SOURCE_MATCHES,
    MAX_REQUEST_SOURCE_REFERENCES,
    NOP,
    OPCODE_ADDIU,
    OPCODE_DADDIU,
    OPCODE_JAL,
    OPCODE_LD,
    OPCODE_LUI,
    OPCODE_LW,
    OPCODE_ORI,
    OPCODE_SPECIAL,
    REG_GP,
    REG_SP,
    REG_T9,
    REG_V0,
    REQUEST_SOURCE_LITERAL_CONSUMERS,
    contains_request_field_literal,
    encode_jal,
    encode_jalr,
    encode_lui,
    encode_ori,
    is_jalr_t9,
    request_argument_source,
    request_source_class,
    sign_extend16,
    word_to_bytes,
)


class ElfDataflowMixin:
    """Mixin providing call-argument, inline-copy, and source dataflow analysis."""

    def _inline_copy_function(self, function: dict, maximum: int, *,
                              depth: int) -> dict:
        start, end = function["start"], function["end"]
        linear_end = min(end, start + maximum * 4)
        decoded = self._decoded_window(start, linear_end)
        bindings: dict[str, dict] = {
            self._register_name(register): {
                "kind": "caller_argument", "argument": self._register_name(register)
            }
            for register in ARGUMENT_REGISTERS
        }
        loads: list[dict] = []
        stores: list[dict] = []
        backedges: list[dict] = []
        transfers: list[dict] = []
        direct_calls: list[dict] = []
        helper_targets: list[int] = []

        def binding(register: str) -> dict:
            value = bindings.get(register)
            return dict(value) if isinstance(value, dict) else {"kind": "unknown"}

        def record_transfer(vaddr: int, target: int, kind: str,
                            mnemonic: str) -> None:
            transfers.append({
                "vaddr": vaddr, "target": target, "kind": kind,
                "mnemonic": mnemonic,
            })

        for vaddr in range(start, linear_end, 4):
            word = self.read_word(vaddr)
            if word is None:
                continue
            mnemonic, operands = decoded.get(vaddr, (".word", "undecoded"))
            base = {
                "vaddr": vaddr, "mnemonic": mnemonic, "operands": operands,
                "bytes_hex": self.bytes_at(vaddr, 4).hex(),
            }
            if mnemonic in {"lb", "lbu", "lh", "lhu", "lw", "lwl", "lwr"}:
                memory = self._memory_operand(operands)
                if memory is not None:
                    value_register, base_register, offset = memory
                    value_register = self._canonical_register(value_register)
                    base_register = self._canonical_register(base_register)
                    item = {
                        **base, "kind": "load", "value_register": value_register,
                        "base_register": base_register, "offset": offset,
                        "base_binding": binding(base_register),
                    }
                    loads.append(item)
                    bindings[value_register] = {
                        "kind": "memory_load", "base_register": base_register,
                        "offset": offset,
                        "load_vaddr": vaddr,
                        "base_binding": binding(base_register),
                    }
            elif mnemonic in {"sb", "sh", "sw", "swl", "swr"}:
                memory = self._memory_operand(operands)
                if memory is not None:
                    value_register, base_register, offset = memory
                    value_register = self._canonical_register(value_register)
                    base_register = self._canonical_register(base_register)
                    stores.append({
                        **base, "kind": "store", "value_register": value_register,
                        "base_register": base_register, "offset": offset,
                        "value_binding": binding(value_register),
                        "base_binding": binding(base_register),
                        "patch_site_eligible": False,
                    })
            elif mnemonic == "move":
                move = self._move_operand(operands)
                if move is not None:
                    destination, source = move
                    source = self._canonical_register(source)
                    bindings[destination] = {
                        **binding(source), "moved_from_register": source,
                        "move_vaddr": vaddr,
                    }
            elif mnemonic in {"addiu", "addu", "subu", "ori", "andi", "xor"}:
                fields = [item.strip() for item in operands.split(",")]
                if len(fields) >= 2 and fields[0].startswith("$"):
                    source_candidates = [
                        self._canonical_register(item)
                        for item in fields[1:] if item.startswith("$")
                    ]
                    source_name = next(
                        (item for item in source_candidates
                         if item in bindings), None)
                    source_binding = (binding(source_name)
                                      if source_name is not None
                                      else {"kind": "unknown"})
                    fields[0] = self._canonical_register(fields[0])
                    bindings[fields[0]] = {
                        "kind": "derived_register", "operation": mnemonic,
                        "source_binding": source_binding,
                        "source_vaddr": vaddr,
                    }

            target = self._branch_target(vaddr, word)
            if target is not None and start <= target < end:
                if target <= vaddr:
                    backedges.append({
                        **base, "kind": "loop_backedge", "target": target,
                    })
                record_transfer(vaddr, target, "internal_branch", mnemonic)
            if word >> 26 == OPCODE_JAL:
                target = ((vaddr + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
                direct_calls.append({
                    **base, "kind": "direct_jal", "target": target,
                    "sequence": "direct_jal",
                    "redirectable": True,
                    "patch_site_eligible": True,
                })
                helper = self.containing_function(target)
                if helper is not None and not (
                        helper["start"] <= vaddr < helper["end"]):
                    record_transfer(vaddr, target, "direct_call", mnemonic)
                    if target not in helper_targets:
                        helper_targets.append(target)

        sequences = []
        for store in stores:
            value_binding = store.get("value_binding")
            base_binding = store.get("base_binding")
            if not isinstance(value_binding, dict) or not isinstance(
                    base_binding, dict):
                continue
            value_origin = value_binding.get("load_vaddr")
            base_kind = base_binding.get("kind")
            if value_origin is None and base_kind not in {
                    "caller_argument", "memory_load", "derived_register"}:
                continue
            nearby_backedge = min(
                (item for item in backedges
                 if abs(item["vaddr"] - store["vaddr"]) <= maximum * 4),
                key=lambda item: abs(item["vaddr"] - store["vaddr"]),
                default=None)
            sequences.append({
                "store_vaddr": store["vaddr"],
                "load_vaddr": value_origin,
                "value_register": store["value_register"],
                "base_register": store["base_register"],
                "offset": store["offset"],
                "value_binding": value_binding,
                "base_binding": base_binding,
                "nearest_backedge": nearby_backedge,
                "patch_site_eligible": False,
                "classification": "static_load_to_store_candidate",
            })

        helpers = []
        if depth < MAX_INLINE_COPY_DEPTH:
            for target in helper_targets[:MAX_INLINE_COPY_HELPERS]:
                helper = self.containing_function(target)
                if helper is None:
                    continue
                helpers.append(self._inline_copy_function(
                    helper, maximum, depth=depth + 1))

        return {
            "function": function,
            "window": {"start": start, "end": linear_end,
                       "instruction_limit": maximum,
                       "truncated": linear_end < end},
            "loads": loads,
            "stores": stores,
            "candidate_sequences": sequences,
            "loop_backedges": backedges,
            "internal_transfers": transfers,
            "direct_calls": direct_calls,
            "direct_helpers": helpers,
            "analysis_limit": {
                "helper_depth_remaining": MAX_INLINE_COPY_DEPTH - depth,
                "helper_count_limit": MAX_INLINE_COPY_HELPERS,
            },
        }

    def inline_copy_sequence(self, address: int, *,
                             max_instructions: int = 120) -> dict:
        """Recover bounded neutral facts about inline load/store copy loops."""
        if type(address) is not int or address <= 0 or address % 4:
            raise ValueError("address must be a positive 4-byte-aligned address")
        if type(max_instructions) is not int or not 4 <= max_instructions \
                <= MAX_INLINE_COPY_INSTRUCTIONS:
            raise ValueError("max_instructions must be 4..256")
        function = self.containing_function(address)
        if function is None:
            raise ValueError("address is outside an executable function")
        return self._inline_copy_function(function, max_instructions, depth=0)

    def call_arguments(self, site: int, *,
                       _include_callee_buffers: bool = True) -> dict:
        """Recover bounded o32 argument facts at one model-selected call.

        This is a conservative local backward slice, not a disassembler or a
        vulnerability ranking.  It recognizes literal pairs, GP-relative
        pointer loads, register moves, and simple register+offset forms.
        Anything else is returned as an explicit unknown origin.
        """
        if type(site) is not int or site <= 0 or site % 4:
            raise ValueError("call address must be positive and 4-byte aligned")
        call = next((item for item in self.indirect_calls("")
                     if item["vaddr"] == site), None)
        callee_target = None
        if call is not None:
            # The model registers the load instruction, not the eventual jalr.
            # Canonical sequences are fixed at lw/nop/jalr/delay; split records
            # carry the recovered jalr address instead.
            call_vaddr = int(call.get("jalr_vaddr", site + 8
                                      if call.get("sequence",
                                                  "canonical_16_byte")
                                      == "canonical_16_byte" else site))
            callee = call.get("callee")
            sequence = call.get("sequence", "canonical_16_byte")
            if type(call.get("target")) is int:
                callee_target = call["target"]
            elif type(call.get("got_value")) is int:
                callee_target = call["got_value"]
        else:
            word = self.read_word(site)
            if word is None or word >> 26 != OPCODE_JAL:
                raise ValueError("address is not a registered indirect or direct call")
            call_vaddr = site
            callee_target = ((site + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
            callee = self._dynsym_by_value().get(callee_target)
            sequence = "direct_jal"
        function = self.containing_function(site)
        if function is None:
            raise ValueError("call is outside an executable function")

        names = {4: "$a0", 5: "$a1", 6: "$a2", 7: "$a3"}
        bindings: dict[int, dict | None] = {
            register: ({"kind": "caller_argument", "argument": names[register]}
                       if register in names else None)
            for register in range(32)
        }
        register_history: dict[int, list[tuple[int, dict]]] = {
            register: [] for register in range(32)
        }

        def destination(word: int) -> int | None:
            opcode = word >> 26
            if opcode in {OPCODE_LUI, OPCODE_ORI, OPCODE_ADDIU, OPCODE_DADDIU,
                          OPCODE_LW, OPCODE_LD}:
                return (word >> 16) & 0x1F
            if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
                    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A,
                    0x2C, 0x2D, 0x2E, 0x2F}:
                return (word >> 11) & 0x1F
            return None

        def derive(word: int, vaddr: int) -> dict:
            opcode = word >> 26
            if opcode == OPCODE_LUI:
                return {"kind": "partial_address", "high": word & 0xFFFF,
                        "source_vaddr": vaddr}
            if opcode in {OPCODE_ORI, OPCODE_ADDIU, OPCODE_DADDIU}:
                rt = (word >> 16) & 0x1F
                rs = (word >> 21) & 0x1F
                imm = sign_extend16(word & 0xFFFF)
                if rs == 0:
                    return {"kind": "immediate", "value": imm,
                            "source_vaddr": vaddr}
                base = bindings.get(rs)
                if isinstance(base, dict) and base.get("kind") == "partial_address":
                    value = ((int(base.get("high", 0)) << 16)
                             | (word & 0xFFFF) if opcode == OPCODE_ORI
                             else (int(base.get("high", 0)) << 16) + imm)
                    return {"kind": "address", "value": value,
                            "ascii": self._ascii_at(value),
                            "source_vaddr": vaddr,
                            "origin_register": rs}
                if isinstance(base, dict) and base.get("kind") == "gp_pointer_slot" \
                        and type(base.get("slot_value")) is int:
                    value = (base["slot_value"] + imm
                             if opcode in {OPCODE_ADDIU, OPCODE_DADDIU}
                             else base["slot_value"] | (word & 0xFFFF))
                    return {"kind": "address", "value": value,
                            "ascii": self._ascii_at(value),
                            "slot_vaddr": base.get("slot_vaddr"),
                            "origin_symbol": base.get("symbol"),
                            "source_vaddr": vaddr,
                            "origin_register": rs}
                if isinstance(base, dict) and type(base.get("value")) is int \
                        and base.get("kind") not in {"partial_address", "caller_argument"}:
                    value = base["value"] | (word & 0xFFFF) \
                        if opcode == OPCODE_ORI else base["value"] + imm
                    return {"kind": "address", "value": value,
                            "ascii": self._ascii_at(value),
                            "source_vaddr": vaddr,
                            "origin_register": rs}
                return {"kind": "register_offset", "base_register": rs,
                        "base_binding": base, "offset": imm,
                        "source_vaddr": vaddr}
            if opcode in {OPCODE_LW, OPCODE_LD}:
                rt = (word >> 16) & 0x1F
                rs = (word >> 21) & 0x1F
                offset = sign_extend16(word & 0xFFFF)
                if rs == REG_GP and opcode == OPCODE_LW:
                    address = self._gp_value() + offset
                    pointer = self.read_word(address)
                    return {"kind": "gp_pointer_slot", "slot_vaddr": address,
                            "slot_value": pointer,
                            "ascii": self._ascii_at(pointer) if pointer else None,
                            "symbol": self._relocation_got_map().get(address),
                            "source_vaddr": vaddr}
                base = bindings.get(rs)
                if isinstance(base, dict) and type(base.get("value")) is int \
                        and opcode == OPCODE_LW:
                    address = base["value"] + offset
                    pointer = self.read_word(address)
                    return {"kind": "memory_pointer", "address": address,
                            "value": pointer,
                            "ascii": self._ascii_at(pointer) if pointer else None,
                            "source_vaddr": vaddr, "origin_register": rs}
                return {"kind": "memory_load", "base_register": rs,
                        "base_binding": base, "offset": offset,
                        "source_vaddr": vaddr}
            if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
                    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A,
                    0x2C, 0x2D, 0x2E, 0x2F}:
                rs = (word >> 21) & 0x1F
                rt = (word >> 16) & 0x1F
                if rt == 0 and isinstance(bindings.get(rs), dict):
                    result = dict(bindings[rs])
                    result["moved_from_register"] = rs
                    result["move_vaddr"] = vaddr
                    return result
                if rs == 0 and isinstance(bindings.get(rt), dict):
                    result = dict(bindings[rt])
                    result["moved_from_register"] = rt
                    result["move_vaddr"] = vaddr
                    return result
                if rt == 2 and isinstance(bindings.get(rs), dict) \
                        and bindings[rs].get("kind") == "callee_return":
                    result = dict(bindings[rs])
                    result["moved_from_register"] = rs
                    result["move_vaddr"] = vaddr
                    return result
                if rs == 2 and isinstance(bindings.get(rt), dict) \
                        and bindings[rt].get("kind") == "callee_return":
                    result = dict(bindings[rt])
                    result["moved_from_register"] = rt
                    result["move_vaddr"] = vaddr
                    return result
                # Stack-buffer addresses are commonly built in two steps:
                # ``addiu $r, $sp, 0x28`` then ``addu $r, $r, $k`` where
                # ``$k`` is a ``lui``/``ori`` constant.  Fold the constant
                # into the stack offset so a caller-provided destination can
                # be resolved to ``$sp + constant`` in the caller's frame.
                left, right = bindings.get(rs), bindings.get(rt)
                if isinstance(left, dict) and isinstance(right, dict):
                    def constant_value(binding: dict) -> int | None:
                        # ``lui``/``ori`` pairs synthesize an ``address``
                        # binding even for small frame offsets; both it and
                        # a plain ``immediate`` are usable as an offset.
                        if binding.get("kind") == "immediate":
                            return binding.get("value")
                        if binding.get("kind") == "address":
                            value = binding.get("value")
                            if type(value) is int and 0 <= value < 0x100000:
                                return value
                        return None

                    left_constant = constant_value(left)
                    right_constant = constant_value(right)
                    offset_binding, immediate_binding = (
                        (left, right)
                        if left.get("kind") == "register_offset"
                        and right_constant is not None
                        else ((right, left)
                              if right.get("kind") == "register_offset"
                              and left_constant is not None
                              else (None, None)))
                    if (offset_binding is not None
                            and type(offset_binding.get("offset")) is int
                            and offset_binding.get("base_register") == REG_SP):
                        return {
                            "kind": "register_offset",
                            "base_register": offset_binding["base_register"],
                            "base_binding": offset_binding.get("base_binding"),
                            "offset": (offset_binding["offset"]
                                       + (right_constant
                                          if offset_binding is left
                                          else left_constant)),
                            "source_vaddr": vaddr,
                            "folded_from": [
                                offset_binding.get("source_vaddr"),
                                (right if offset_binding is left
                                 else left).get("source_vaddr")],
                        }
            return {"kind": "unknown", "source_vaddr": vaddr}

        def call_callee(word: int) -> str | None:
            if is_jalr_t9(word):
                target_binding = bindings.get(REG_T9)
                if isinstance(target_binding, dict):
                    def resolved_callee(binding: dict) -> str | None:
                        if binding.get("kind") == "conditional":
                            alternatives = [
                                resolved_callee(item)
                                for item in binding.get("alternatives", [])
                                if isinstance(item, dict)
                            ]
                            return next((
                                item for item in reversed(alternatives)
                                if item is not None), None)
                        return binding.get("symbol") or self._dynsym_by_value().get(
                            binding.get("slot_value", -1))
                    return resolved_callee(target_binding)
                return None
            if word >> 26 == OPCODE_JAL:
                target = ((vaddr + 4) & 0xF0000000) \
                    | ((word & 0x03FFFFFF) << 2)
                return self._dynsym_by_value().get(target)
            return None

        def same_buffer(left: dict, right: dict) -> bool:
            """Whether two $a0 bindings denote the same storage.

            A global command buffer reloads as the same constant address; a
            stack command buffer reloads as the same ``$sp + offset`` (often
            through a saved ``move $a0, $s0``).  Both identify the producer's
            output being handed to the next call.
            """
            lk, rk = left.get("kind"), right.get("kind")
            if lk == "address" and rk == "address":
                return left.get("value") == right.get("value")
            if lk == "register_offset" and rk == "register_offset":
                return (left.get("base_register") == REG_SP
                        and right.get("base_register") == REG_SP
                        and type(left.get("offset")) is int
                        and left.get("offset") == right.get("offset"))
            return False

        pending_return: dict | None = None
        recent_calls: list[list[dict]] = []
        previous_word: int | None = None
        stack_arg_slots: dict[int, dict] = {}
        stack_arg_offsets = (16, 20, 24, 28)

        def call_arguments_snapshot() -> list[dict]:
            snapshot = [
                {"register": register, **dict(binding)} for register in
                ARGUMENT_REGISTERS
                for binding in (bindings.get(register),)
                if isinstance(binding, dict)
            ]
            for stack_off in stack_arg_offsets:
                s_binding = stack_arg_slots.get(stack_off)
                if isinstance(s_binding, dict):
                    snapshot.append({
                        "register": None,
                        "stack_offset": stack_off,
                        **dict(s_binding),
                    })
            return snapshot

        def record_binding(register: int, value: dict, vaddr: int) -> None:
            bindings[register] = value
            register_history[register].append((vaddr, dict(value)))

        def branch_target(vaddr: int, word: int) -> int | None:
            opcode = word >> 26
            if opcode not in {0x01, 0x04, 0x05, 0x06, 0x07}:
                return None
            offset = sign_extend16(word & 0xFFFF) << 2
            return (vaddr + 4 + offset) & 0xFFFFFFFF

        def conditional_alternatives(register: int) -> dict | None:
            """Describe the common branch-delay/fall-through value merge."""
            for branch_vaddr in range(
                    function["start"], min(call_vaddr + 4, function["end"]), 4):
                word = self.read_word(branch_vaddr)
                target = branch_target(branch_vaddr, word) if word else None
                if target is None or not (
                        function["start"] <= target <= call_vaddr + 8):
                    continue
                delay_word = self.read_word(branch_vaddr + 4)
                if delay_word is None or destination(delay_word) != register:
                    continue
                delayed = next((item for vaddr, item
                                in register_history[register]
                                if vaddr == branch_vaddr + 4), None)
                later = next((item for vaddr, item
                              in reversed(register_history[register])
                              if branch_vaddr + 4 < vaddr < target), None)
                if delayed is None or later is None or delayed == later:
                    continue
                return {
                    "kind": "conditional",
                    "branch_vaddr": branch_vaddr,
                    "branch_target": target,
                    "alternatives": [delayed, later],
                }
            return None

        branches_by_target: dict[int, list[int]] = {}
        for branch_vaddr in range(function["start"], function["end"], 4):
            branch_word = self.read_word(branch_vaddr)
            target = branch_target(branch_vaddr, branch_word) if branch_word else None
            if target is not None:
                branches_by_target.setdefault(target, []).append(branch_vaddr)

        def branch_target_merge(value: dict, vaddr: int,
                                register: int) -> dict:
            """Preserve the bypassed value when a branch target writes a register."""
            for branch_vaddr in branches_by_target.get(vaddr, ()):
                if branch_vaddr >= vaddr:
                    continue
                previous = next((
                    item for history_vaddr, item
                    in reversed(register_history[register])
                    if history_vaddr <= branch_vaddr), None)
                if isinstance(previous, dict) and previous != value:
                    return {
                        "kind": "conditional",
                        "branch_vaddr": branch_vaddr,
                        "branch_target": vaddr,
                        "alternatives": [previous, value],
                    }
            return value

        for vaddr in range(function["start"], min(call_vaddr + 8, function["end"]), 4):
            word = self.read_word(vaddr)
            if word is None:
                continue
            if (word >> 26) == 0x2B and ((word >> 21) & 0x1F) == REG_SP:
                stack_off = sign_extend16(word & 0xFFFF)
                src_reg = (word >> 16) & 0x1F
                if stack_off in stack_arg_offsets and src_reg not in {28, 29, 31}:
                    src_binding = (
                        {"kind": "immediate", "value": 0, "source_vaddr": vaddr}
                        if src_reg == 0 else bindings.get(src_reg))
                    if isinstance(src_binding, dict):
                        stack_arg_slots[stack_off] = {
                            **dict(src_binding),
                            "store_register": src_reg,
                            "store_vaddr": vaddr,
                        }
            target = destination(word)
            if target is not None and not (
                    previous_word == INSTRUCTION_JR_RA
                    and vaddr < call_vaddr
                    and target == REG_SP):
                value = derive(word, vaddr)
                value = branch_target_merge(value, vaddr, target)
                if target == 4 and isinstance(value, dict):
                    # The caller reloads the very buffer it passed as the
                    # previous call's $a0 (sprintf/snprintf/strcpy output):
                    # the current $a0 carries that callee's output, which
                    # may embed request-owned arguments.
                    prior_a0 = next(
                        (item for call in reversed(recent_calls)
                         for item in call if item.get("register") == 4
                         and same_buffer(item, value)), None)
                    if isinstance(prior_a0, dict) \
                            and same_buffer(prior_a0, value):
                        value = {
                            **value,
                            "kind": "call_output_buffer",
                            "produced_by": {
                                "callee": prior_a0.get("producer_callee"),
                                "call_vaddr": prior_a0.get(
                                    "producer_call_vaddr"),
                                "arguments": prior_a0.get(
                                    "producer_arguments"),
                            },
                        }
                record_binding(target, value, vaddr)
            # Finalize a return only after its delay slot has executed.  MIPS
            # compilers commonly place the next argument move in that slot, so
            # snapping at jalr loses the actual argument provenance.
            if pending_return is not None and previous_word is not None:
                completed = dict(pending_return)
                completed["arguments"] = call_arguments_snapshot()
                last_call_arguments = [dict(item) for item in
                                       completed["arguments"]]
                recent_calls.append(last_call_arguments)
                del recent_calls[:-8]
                for item in last_call_arguments:
                    item["producer_callee"] = completed["callee"]
                    item["producer_call_vaddr"] = completed["return_vaddr"]
                    item["producer_arguments"] = [
                        {k: v for k, v in other.items()
                         if not k.startswith("producer_")}
                        for other in last_call_arguments]
                # The callee returned: every caller-saved register not
                # rewritten in the delay slot now holds the callee's
                # leftovers, not the caller's binding.  Keep the previous
                # binding as evidence so the model can still see what the
                # caller had loaded, but mark the register as unreliable.
                call_vaddr_done = completed["return_vaddr"]
                if call_vaddr_done >= call_vaddr:
                    # This is the model-selected call itself; its return
                    # is beyond the argument slice.
                    record_binding(2, completed, vaddr)
                    pending_return = None
                    previous_word = word
                    continue
                for register in CALLER_SAVED_REGISTERS:
                    if register == REG_V0:
                        continue
                    history = register_history[register]
                    last_vaddr = history[-1][0] if history else None
                    # A delay-slot write (call_vaddr+4) feeds the callee and is
                    # already stale when it returns; only a write after the
                    # call completes (at vaddr, the first post-call
                    # instruction) is the caller's new binding.
                    if last_vaddr is None or last_vaddr > call_vaddr_done + 4:
                        continue
                    previous_binding = history[-1][1]
                    if previous_binding.get("kind") in {
                            "clobbered_by_call"} or (
                            previous_binding.get("kind") == "caller_argument"
                            and "moved_from_register" not in previous_binding):
                        # The function's own incoming arguments and an
                        # already-invalidated binding are not re-marked; a
                        # moved caller_argument is a caller-saved value like
                        # any other and does go stale across the call.
                        continue
                    record_binding(register, {
                        "kind": "clobbered_by_call",
                        "clobbering_callee": completed["callee"],
                        "clobbering_call_vaddr": call_vaddr_done,
                        "previous": previous_binding,
                        "source_vaddr": last_vaddr,
                    }, vaddr)
                record_binding(2, completed, vaddr)
                pending_return = None
                stack_arg_slots.clear()
            previous_word = word
            current_callee = call_callee(word)
            if current_callee is not None:
                pending_return = {
                    "kind": "callee_return",
                    "callee": current_callee,
                    "return_vaddr": vaddr,
                }

        if site >= function["start"] + 8:
            barrier_word = self.read_word(site - 8)
            non_fallthrough = (
                barrier_word is not None
                and (
                    barrier_word == INSTRUCTION_JR_RA
                    or (barrier_word >> 26) == 0x02
                    or ((barrier_word >> 26) == 0x04
                        and ((barrier_word >> 16) & 0x3FF) == 0)
                )
            )
            if non_fallthrough:
                incoming = [
                    branch for branch in branches_by_target.get(site, ())
                    if branch < site
                ]
                if incoming:
                    for register in ARGUMENT_REGISTERS:
                        if any(site <= hv <= call_vaddr + 4
                               for hv, _ in register_history[register]):
                            continue
                        branch_vals: list[dict] = []
                        for branch in incoming:
                            val = next((
                                item for hv, item
                                in reversed(register_history[register])
                                if hv <= branch + 4
                            ), None)
                            if isinstance(val, dict) and val not in branch_vals:
                                branch_vals.append(val)
                        if len(branch_vals) == 1:
                            bindings[register] = dict(branch_vals[0])
                        elif len(branch_vals) > 1:
                            bindings[register] = {
                                "kind": "conditional",
                                "branch_vaddr": incoming[-1],
                                "branch_target": site,
                                "alternatives": branch_vals[-2:],
                            }

        arguments = []
        for register in ARGUMENT_REGISTERS:
            binding = bindings.get(register)
            if isinstance(binding, dict) \
                    and type(binding.get("moved_from_register")) is int:
                source_register = binding["moved_from_register"]
                merged = conditional_alternatives(source_register)
                if merged is not None:
                    binding = {
                        **merged,
                        "moved_from_register": source_register,
                    }
            arguments.append({
                "register": register,
                "name": names[register],
                **(binding if isinstance(binding, dict)
                   else {"kind": "unknown"}),
            })
        max_stack_off = max(stack_arg_slots, default=12)
        for stack_off in range(16, max_stack_off + 1, 4):
            arg_idx = 4 + (stack_off - 16) // 4
            s_binding = stack_arg_slots.get(stack_off)
            if isinstance(s_binding, dict) \
                    and type(s_binding.get("moved_from_register")) is int:
                source_register = s_binding["moved_from_register"]
                merged = conditional_alternatives(source_register)
                if merged is not None:
                    s_binding = {
                        **merged,
                        "moved_from_register": source_register,
                    }
            arguments.append({
                "register": None,
                "stack_offset": stack_off,
                "name": f"$a{arg_idx}_stack_{stack_off}",
                **(dict(s_binding) if isinstance(s_binding, dict)
                   else {"kind": "unknown"}),
            })
        result = {
            "site": site,
            "site_hex": f"0x{site:08x}",
            "call_vaddr": call_vaddr,
            "call_vaddr_hex": f"0x{call_vaddr:08x}",
            "callee": callee,
            "sequence": sequence,
            "function": function,
            "arguments": arguments,
            "analysis": "bounded_static_backward_slice",
        }
        capacity = self._stack_destination_capacity(result)
        if capacity is not None:
            result["capacity"] = capacity
        if _include_callee_buffers:
            if type(callee_target) is int:
                callee_buf = self._local_callee_internal_stack_buffer(
                    callee_target)
                if callee_buf is not None:
                    result["callee_internal_stack_buffer"] = callee_buf
            downstream_buf = self._downstream_local_stack_buffer(
                function, call_vaddr, arguments[0] if arguments else None,
                capacity.get("bytes") if isinstance(capacity, dict) else None)
            if downstream_buf is not None:
                result["downstream_callee_stack_buffer"] = downstream_buf
        pre_zeroed_args = [
            idx for idx, arg in enumerate(arguments[:4])
            if any(
                any(
                    item.get("register") == 5
                    and item.get("kind") == "immediate"
                    and item.get("value") == 0
                    for item in call
                )
                and any(
                    item.get("register") == 4 and same_buffer(item, arg)
                    for item in call
                )
                for call in recent_calls
                if any(
                    str(item.get("producer_callee") or "").lower() == "memset"
                    for item in call
                )
            )
        ]
        result["return_value_usage"] = self._post_call_return_usage(
            function, call_vaddr, pre_zeroed_args=pre_zeroed_args)
        return result

    def _post_call_return_usage(
        self,
        function: dict,
        call_vaddr: int,
        *,
        pre_zeroed_args: list[int] | None = None,
    ) -> dict:
        """Inspect whether MIPS ``$v0`` is overwritten unread on the post-call fallthrough path."""
        start = call_vaddr + 8
        stop = min(function["end"], start + 48)
        dead_on_fallthrough = False
        read_before_overwrite = False
        overwrite_vaddr: int | None = None
        for vaddr in range(start, stop, 4):
            word = self.read_word(vaddr)
            if word is None:
                continue
            opcode = (word >> 26) & 0x3F
            rs = (word >> 21) & 0x1F
            rt = (word >> 16) & 0x1F
            rd = (word >> 11) & 0x1F
            funct = word & 0x3F
            if opcode in {0x02, 0x03} or (opcode == 0x00 and funct in {0x08, 0x09}):
                break
            reads_v0 = (
                (opcode == 0x00 and (rs == 2 or rt == 2))
                or (opcode in {0x01, 0x06, 0x07} and rs == 2)
                or (opcode in {0x04, 0x05} and (rs == 2 or rt == 2))
                or (opcode in {0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E} and rs == 2)
                or (opcode in {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26} and rs == 2)
                or (opcode in {0x28, 0x29, 0x2A, 0x2B, 0x2E} and (rs == 2 or rt == 2))
            )
            if reads_v0:
                read_before_overwrite = True
                break
            writes_v0 = (
                (opcode == 0x00 and rd == 2 and funct not in {0x08, 0x09, 0x0C, 0x0D})
                or (opcode in {0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
                               0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26} and rt == 2)
            )
            if writes_v0:
                dead_on_fallthrough = True
                overwrite_vaddr = vaddr
                break
        return {
            "return_reg": "$v0",
            "dead_on_fallthrough": dead_on_fallthrough,
            "read_before_overwrite": read_before_overwrite,
            "overwrite_vaddr_hex": f"0x{overwrite_vaddr:08x}" if overwrite_vaddr is not None else None,
            "pre_zeroed_buffer_args": list(pre_zeroed_args or []),
            "skip_with_zero_return_safe": bool(dead_on_fallthrough),
        }

    def request_source_dataflow(self, field: str) -> dict:
        """Resolve a request field using bounded, protocol-shaped aliases.

        Model conclusions often name the semantic field (``uid``) while the
        firmware literal includes its URL delimiter (``?uid=``).  Prefer the
        more specific literal so a substring inside unrelated symbols such as
        ``getuid`` cannot hide the real handler.
        """
        self._validate_request_field(field)
        literals: list[str] = []
        for literal in (f"?{field}=", f"&{field}=", f"{field}=", field):
            if literal not in literals:
                literals.append(literal)
        selected: dict | None = None
        for literal in literals:
            if not self.ascii_matches(literal):
                continue
            selected = self._request_source_dataflow_literal(literal, field)
            selected["literal"] = literal
            if (selected.get("functions")
                    or selected.get("input_lookups")
                    or selected.get("direct_source_consumers")
                    or selected.get("derived_source_consumers")):
                return selected
        if selected is not None:
            return selected
        result = self._request_source_dataflow_literal(field, field)
        result["literal"] = field
        return result

    @staticmethod
    def _validate_request_field(field: str) -> None:
        if (not isinstance(field, str) or not field
                or len(field) > 128
                or not field.isascii()
                or any(character.isspace() for character in field)):
            raise ValueError("request field must be bounded non-space ASCII text")

    def _request_source_dataflow_literal(self, literal: str,
                                         field: str) -> dict:
        """Recover bounded provenance for one confirmed request field.

        This is deliberately read-only and conservative.  It distinguishes an
        argument that still points into the original input-lookup return from
        a derived return such as ``strrchr(input, '/') + 1``.  The latter is
        not a safe in-place normalization target without additional ownership
        evidence.
        """
        self._validate_request_field(field)

        matches: list[dict] = []
        unresolved: list[dict] = []
        functions: dict[tuple[int, int], dict] = {}
        function_references: dict[tuple[int, int], list[dict]] = {}
        for address in self.ascii_matches(literal)[:MAX_REQUEST_SOURCE_MATCHES]:
            matches.append({"address": address,
                            "address_hex": f"0x{address:08x}",
                            "aligned": address % 4 == 0})
            try:
                references = self.data_references(address)
            except ValueError as exc:
                unresolved.append({
                    "field_address": address,
                    "field_address_hex": f"0x{address:08x}",
                    "reason": str(exc),
                })
                continue
            for reference in references[:MAX_REQUEST_SOURCE_REFERENCES]:
                reference_address = reference.get("vaddr")
                if type(reference_address) is not int:
                    continue
                function = self.containing_function(reference_address)
                if function is None:
                    unresolved.append({
                        "reference_address": reference_address,
                        "reference_address_hex": f"0x{reference_address:08x}",
                        "reason": "reference_outside_recovered_function",
                    })
                    continue
                key = (function["start"], function["end"])
                functions[key] = function
                function_references.setdefault(key, []).append({
                    **reference,
                    "vaddr_hex": f"0x{reference_address:08x}",
                    "field_address": address,
                    "field_address_hex": f"0x{address:08x}",
                })

        input_lookups: list[dict] = []
        direct_consumers: list[dict] = []
        derived_consumers: list[dict] = []
        unknown_consumers: list[dict] = []
        for key in sorted(functions):
            function = functions[key]
            calls = self.function_calls(function["start"])
            for call in calls:
                site = call.get("vaddr")
                if type(site) is not int:
                    continue
                try:
                    arguments = self.call_arguments(site).get("arguments", [])
                except ValueError:
                    continue
                if not isinstance(arguments, list):
                    continue
                callee = str(call.get("callee") or "").lower()
                field_lookup = (
                    # Identify the lookup by data shape, not by a vendor or
                    # protocol function name: a call handed the confirmed field
                    # literal is that field's lookup whatever the firmware
                    # calls it (get_cgi, websGetVar,
                    # ixmlGetElementValueByTag, ...).  Comparison/copy/format
                    # helpers are excluded: they consume the literal without
                    # producing the field value.
                    contains_request_field_literal(arguments, field)
                    and callee not in REQUEST_SOURCE_LITERAL_CONSUMERS)
                record = {
                    "site": site,
                    "site_hex": f"0x{site:08x}",
                    "callee": call.get("callee"),
                    "function": function,
                    "redirectable": call.get("redirectable") is True,
                }
                if field_lookup:
                    record["arguments"] = arguments
                    input_lookups.append(record)
                    continue
                origin, argument = None, None
                argument_index = None
                for index, candidate_argument in enumerate(arguments):
                    if not isinstance(candidate_argument, dict):
                        continue
                    candidate_origin = request_source_class(
                        candidate_argument, field)
                    if candidate_origin is None:
                        continue
                    origin, argument = candidate_origin, candidate_argument
                    argument_index = index
                    break
                if origin is not None:
                    consumer = {
                        **record,
                        "origin_class": origin,
                        "argument": argument,
                        "argument_index": argument_index,
                    }
                    (direct_consumers if origin == "direct"
                     else derived_consumers).append(consumer)
                elif call.get("redirectable") is True:
                    unknown_consumers.append(record)

        def bounded(items: list[dict]) -> tuple[list[dict], bool]:
            return (items[:MAX_REQUEST_SOURCE_CONSUMERS],
                    len(items) > MAX_REQUEST_SOURCE_CONSUMERS)

        direct_visible, direct_truncated = bounded(direct_consumers)
        derived_visible, derived_truncated = bounded(derived_consumers)
        unknown_visible, unknown_truncated = bounded(unknown_consumers)
        candidates: list[dict] = []
        seen_functions: set[tuple[int, int]] = set()
        lookup_function_keys = {
            (item["function"]["start"], item["function"]["end"])
            for item in input_lookups
            if isinstance(item.get("function"), dict)
        }
        for consumer in sorted(
                (item for item in direct_consumers
                 if ((item["function"]["start"], item["function"]["end"])
                     if isinstance(item.get("function"), dict) else None)
                 in lookup_function_keys),
                key=lambda item: item["site"]):
            function = consumer.get("function")
            key = ((function.get("start"), function.get("end"))
                   if isinstance(function, dict) else None)
            if key in seen_functions or consumer.get("redirectable") is not True:
                continue
            seen_functions.add(key)
            candidates.append({
                "site": consumer["site"],
                "site_hex": consumer["site_hex"],
                "callee": consumer["callee"],
                "argument_index": consumer.get("argument_index"),
                "origin_class": "direct",
                "basis": "earliest_direct_request_source_argument",
            })
        # Prefer redirectable confirmed lookups in the handler that reads the
        # field. A lower-address consumer in another CGI alias can be direct,
        # yet unreachable after argv[0] dispatch selects a different handler.
        for item in input_lookups:
            if item.get("redirectable") is not True:
                continue
            # A lookup *produces* the field value; a direct consumer merely
            # *uses* it.  Sharing a function with a direct consumer must not
            # suppress the lookup, otherwise the source-boundary probe never
            # sees the getenv call it is designed to normalise.  Direct
            # consumers stay first (earliest-use semantics); the loop layer
            # re-ranks input_lookup candidates ahead of direct ones.
            candidates.append({
                "site": item["site"],
                "site_hex": item["site_hex"],
                "callee": item["callee"],
                "argument_index": 0,
                "origin_class": "input_lookup",
                "basis": "confirmed_redirectable_request_lookup",
            })

        warnings = [
            "derived_source_arguments_do_not_prove_ownership_of_the_original_input_buffer"
        ]
        if not matches:
            warnings.append("field_literal_not_found")
        if not input_lookups:
            warnings.append("confirmed_input_lookup_not_recovered")
        if not direct_consumers:
            warnings.append("no_direct_source_consumer_recovered")
        if unresolved:
            warnings.append("some_literals_or_references_were_not_resolved")

        return {
            "field": field,
            "requested_field": field,
            "literal_matches": matches,
            "functions": [{
                **functions[key],
                "start_hex": f"0x{functions[key]['start']:08x}",
                "end_hex": f"0x{functions[key]['end']:08x}",
                "references": function_references.get(key, [])[:8],
            } for key in sorted(functions)],
            "input_lookups": input_lookups[:MAX_REQUEST_SOURCE_CONSUMERS],
            "direct_source_consumers": direct_visible,
            "derived_source_consumers": derived_visible,
            "unknown_redirectable_consumers": unknown_visible,
            "candidate_source_normalizers": candidates,
            "limits": {
                "max_matches": MAX_REQUEST_SOURCE_MATCHES,
                "max_references_per_match": MAX_REQUEST_SOURCE_REFERENCES,
                "max_visible_consumers": MAX_REQUEST_SOURCE_CONSUMERS,
                "direct_truncated": direct_truncated,
                "derived_truncated": derived_truncated,
                "unknown_truncated": unknown_truncated,
            },
            "unresolved": unresolved[:MAX_REQUEST_SOURCE_CONSUMERS],
            "warnings": list(dict.fromkeys(warnings)),
            "analysis": "bounded_static_request_source_slice",
            "decision": ("direct_source_available" if candidates
                         else "direct_source_not_proven"),
        }

    def argument_flow(self, site: int, field: str, *,
                      max_instructions: int = 120) -> dict:
        """Combine one selected call's arguments with request-source facts.

        This is a narrow read-only diagnostic for the bounded-normalization
        decision.  It never asserts writability: capacity, helper reads/writes,
        and propagation remain explicit facts that the controller and model
        must cite before any in-place operation is authorized.
        """
        arguments_answer = self.call_arguments(site)
        source_answer = self.request_source_dataflow(field)
        function = arguments_answer["function"]
        inline = self._inline_copy_function(
            function, max_instructions, depth=0)

        argument_summaries = []
        for argument in arguments_answer["arguments"]:
            summary = dict(argument)
            origin, source_argument = request_argument_source(
                [argument], field)
            summary["request_source_class"] = origin
            if source_argument is not None:
                summary["request_source_argument"] = source_argument
            argument_summaries.append(summary)

        input_lookup_sites = {
            item.get("site") for item in source_answer["input_lookups"]
            if isinstance(item, dict) and type(item.get("site")) is int
        }
        helper_targets = {
            item.get("target") for item in inline["direct_calls"]
            if isinstance(item, dict) and type(item.get("target")) is int
        }
        destination_capacity = self._stack_destination_capacity(
            arguments_answer)
        source_direct = source_answer.get("decision") == (
            "direct_source_available")
        return {
            "site": site,
            "site_hex": f"0x{site:08x}",
            "field": field,
            "call_sequence": arguments_answer["sequence"],
            "callee": arguments_answer["callee"],
            "function": function,
            "arguments": argument_summaries,
            "request_source_decision": source_answer["decision"],
            "request_source_warnings": source_answer["warnings"],
            "input_lookup_sites": sorted(input_lookup_sites),
            "input_lookup_sites_hex": [
                f"0x{item:08x}" for item in sorted(input_lookup_sites)],
            "helper_reads": inline["loads"],
            "helper_stores": inline["stores"],
            "helper_direct_calls": inline["direct_calls"],
            "helper_backedges": inline["loop_backedges"],
            "helper_window": inline["window"],
            "propagation": {
                "call_has_direct_helpers": bool(helper_targets),
                "original_input_lookup_return_observed": bool(
                    input_lookup_sites),
                "later_copy_proof": "not_established",
            },
            "capacity": (destination_capacity or {
                "decision": "not_established",
                "reason": (
                    "static evidence has no bounded allocation or observed "
                    "destination capacity"),
            }),
            "return_value_usage": arguments_answer.get("return_value_usage"),
            **({"wrapper_guard_evidence": {
                "request_source_decision": source_answer["decision"],
                "destination_capacity": destination_capacity,
                "source_argument_index": next((
                    index for index, argument
                    in enumerate(argument_summaries)
                    if argument.get("request_source_class") == "direct"), None),
                "use": (
                    "A call-layer wrapper may reject only an argument that "
                    "exceeds the statically established destination capacity; "
                    "this is evidence, not automatic patch authorization"),
            }} if destination_capacity is not None and source_direct else {}),
            "normalization": {
                "ownership": ("request_owned_pointer_candidate"
                              if any(argument.get("request_source_class")
                                     == "direct"
                                     for argument in argument_summaries)
                              else "not_proven"),
                "capacity": "not_established",
                "safe_to_write": False,
            },
            "analysis": "bounded_argument_flow_slice",
        }

    def _stack_destination_capacity(self, arguments_answer: dict) -> dict | None:
        """Derive a conservative remaining stack capacity for a call destination.

        Firmware copy/format calls commonly receive a destination at
        ``$sp + offset`` in a fixed frame.  When the destination extends to the
        top of that frame, the bytes from its offset to the frame boundary are
        a static destination bound.  This does not authorize an in-place edit;
        it only supplies a wrapper predicate with a non-guessed threshold.
        """
        callee = str(arguments_answer.get("callee") or "").lower()
        destination_index = {
            "strcpy": 0, "strcat": 0, "sprintf": 0, "snprintf": 0,
            "memcpy": 0, "memmove": 0,
            # Firmware libraries commonly wrap string copies under a buffer
            # API.  These names imply the same destination-first ABI; capacity
            # remains a stack-frame observation and never authorizes an edit.
            "buffer_copy_string": 0,
            "buffer_copy_string_buffer": 0,
        }.get(callee)
        if destination_index is None:
            return None
        arguments = arguments_answer.get("arguments")
        if not isinstance(arguments, list) or destination_index >= len(arguments):
            return None
        destination = arguments[destination_index]
        function = arguments_answer.get("function")
        if not isinstance(function, dict):
            return None

        caller_chain: list[dict] = []
        # A handler often receives the destination buffer from its caller
        # (the dispatcher passes ``main``'s stack slot).  The capacity then
        # lives in the caller's frame.  Follow exactly one caller, and only
        # when the callee has a single direct caller so the resolved slot is
        # unambiguous; otherwise the destination is not statically bounded.
        hops = 0
        while (isinstance(destination, dict)
               and destination.get("kind") == "caller_argument"
               and hops < 2):
            callers = self.direct_callers(function["start"])
            if len(callers) != 1:
                return None
            caller_vaddr = callers[0]["vaddr"]
            try:
                caller_answer = self.call_arguments(caller_vaddr)
            except ValueError:
                return None
            caller_function = caller_answer.get("function")
            if not isinstance(caller_function, dict):
                return None
            argument_index = {
                "$a0": 0, "$a1": 1, "$a2": 2, "$a3": 3}.get(
                destination.get("argument"))
            caller_arguments = caller_answer.get("arguments")
            if (argument_index is None or not isinstance(caller_arguments, list)
                    or argument_index >= len(caller_arguments)):
                return None
            caller_chain.append({
                "call_vaddr": caller_vaddr,
                "call_vaddr_hex": f"0x{caller_vaddr:08x}",
                "function_start": caller_function.get("start"),
                "function_start_hex": (
                    f"0x{caller_function['start']:08x}"
                    if type(caller_function.get("start")) is int else None),
                "argument": destination.get("argument"),
            })
            destination = caller_arguments[argument_index]
            function = caller_function
            hops += 1

        if not isinstance(destination, dict) or destination.get("kind") not in {
                "register_offset", "call_output_buffer"} or (
                destination.get("base_register") != REG_SP):
            return None
        offset = destination.get("offset")
        if type(offset) is not int or offset < 0:
            return None
        start, end = function.get("start"), function.get("end")
        if type(start) is not int or type(end) is not int:
            return None
        frame_size: int | None = None
        prologue_vaddr: int | None = None
        variable_frame_part = 0
        variable_frame_vaddr: int | None = None
        constants: dict[int, int] = {}
        for vaddr in range(start, min(start + 64, end), 4):
            word = self.read_word(vaddr)
            if word is None:
                continue
            opcode = word >> 26
            rt = (word >> 16) & 0x1F
            rs = (word >> 21) & 0x1F
            if opcode == OPCODE_LUI:
                constants[rt] = (word & 0xFFFF) << 16
                continue
            if opcode == OPCODE_ORI and rs == 0:
                constants[rt] = word & 0xFFFF
                continue
            if opcode == OPCODE_ORI and rs == rt and rt in constants:
                constants[rt] |= word & 0xFFFF
                continue
            if opcode == OPCODE_ADDIU and rs == rt and rt in constants:
                constants[rt] += sign_extend16(word & 0xFFFF)
                continue
            # A variable-length frame is a fixed-size ``addiu`` followed by a
            # ``subu $sp, $sp, $k`` with a ``lui``/``ori`` constant; both
            # parts belong to the frame the destination offset refers to.
            rd = (word >> 11) & 0x1F
            if (opcode == OPCODE_SPECIAL and (word & 0x3F) == 0x23
                    and rs == REG_SP and rd == REG_SP
                    and frame_size is not None):
                amount_register = rt
                if amount_register not in constants:
                    break
                frame_size += constants[amount_register]
                variable_frame_part += constants[amount_register]
                variable_frame_vaddr = vaddr
                continue
            if opcode != OPCODE_ADDIU:
                continue
            immediate = sign_extend16(word & 0xFFFF)
            if rs == REG_SP and rt == REG_SP and immediate < 0:
                frame_size = -immediate
                prologue_vaddr = vaddr
                continue
        if frame_size is None or offset >= frame_size:
            return None
        saved_offsets: list[int] = []
        for saved_vaddr in range(start, min(start + 64, end), 4):
            saved_word = self.read_word(saved_vaddr)
            if saved_word is None or saved_word >> 26 != 0x2B:  # sw
                continue
            base = (saved_word >> 21) & 0x1F
            saved_offset = sign_extend16(saved_word & 0xFFFF)
            if base == REG_SP:
                # Stores before the variable-size ``subu`` are relative to
                # the upper frame; shift them into the final frame so they
                # can be compared with the destination offset.
                if variable_frame_part and saved_vaddr < variable_frame_vaddr:
                    saved_offset += variable_frame_part
                if saved_offset > offset:
                    saved_offsets.append(saved_offset)
        boundary = min([frame_size, *saved_offsets])
        available = boundary - offset
        if available <= 0:
            return None
        return {
            "decision": "destination_stack_frame_established",
            "bytes": available,
            "frame_size": frame_size,
            "destination_stack_offset": offset,
            **({"via_caller": caller_chain} if caller_chain else {}),
            **({"next_stack_store_offset": min(saved_offsets)}
               if saved_offsets else {}),
            "prologue_vaddr": prologue_vaddr,
            "prologue_vaddr_hex": (
                f"0x{prologue_vaddr:08x}" if prologue_vaddr is not None else None),
            "evidence": (
                "negative addiu $sp adjustment and the nearest higher "
                "stack store/frame boundary in the function prologue"
                + (" of the single caller that owns the destination slot"
                   if caller_chain else "")),
        }

    def _iter_words(self, start: int, end: int):
        for segment in sorted(self.load_segments(), key=lambda item: item["vaddr"]):
            segment_end = segment["vaddr"] + segment["filesz"]
            lo = max(start, segment["vaddr"])
            hi = min(end, segment_end)
            if lo >= hi:
                continue
            offset = segment["offset"] + lo - segment["vaddr"]
            for index in range(0, hi - lo - 3, 4):
                yield lo + index, self.word_struct.unpack_from(
                    self.data, offset + index)[0]

    def _ascii_at(self, address: int, *, maximum: int = 128) -> str | None:
        if address <= 0:
            return None
        homes = [segment for segment in self.load_segments()
                 if segment["vaddr"] <= address <
                 segment["vaddr"] + segment["filesz"]]
        if not homes:
            return None
        segment = homes[0]
        available = min(
            maximum,
            segment["vaddr"] + segment["filesz"] - address,
        )
        if available <= 0:
            return None
        try:
            raw = self.bytes_at(address, available)
        except ValueError:
            return None
        end = raw.find(b"\x00")
        if end < 0:
            return None
        value = raw[:end]
        if len(value) < 4 or any(byte < 0x20 or byte > 0x7e
                                 for byte in value):
            return None
        return value.decode("ascii")

    def _is_return_end(self, vaddr: int) -> bool:
        return (self.read_word(vaddr) == INSTRUCTION_JR_RA
                and self.read_word(vaddr + 4) == NOP)

    def _is_pic_gp_prologue(self, vaddr: int) -> bool:
        """Recognize the bounded `lui/addiu/addu $gp,$gp,$t9` prologue."""
        first = self.read_word(vaddr)
        if ((first >> 26) != OPCODE_LUI
                or ((first >> 16) & 0x1F) != REG_GP):
            return False
        low_vaddr = None
        for cursor in range(vaddr + 4, vaddr + 20, 4):
            word = self.read_word(cursor)
            if (word is not None and (word >> 26) == OPCODE_ADDIU
                    and ((word >> 21) & 0x1F) == REG_GP
                    and ((word >> 16) & 0x1F) == REG_GP):
                low_vaddr = cursor
                break
        if low_vaddr is None:
            return False
        return any(
            (self.read_word(cursor) is not None
             and (self.read_word(cursor) >> 26) == OPCODE_SPECIAL
             and (self.read_word(cursor) & 0x3F) == FUNCT_ADDU
             and ((self.read_word(cursor) >> 21) & 0x1F) == REG_GP
             and ((self.read_word(cursor) >> 16) & 0x1F) == REG_T9
             and ((self.read_word(cursor) >> 11) & 0x1F) == REG_GP)
            for cursor in range(low_vaddr + 4, low_vaddr + 20, 4)
        )

    def _is_imported_stub_address(self, callee_vaddr: int) -> bool:
        """True when callee_vaddr lies inside .MIPS.stubs or .plt."""
        stub_ranges = getattr(self, "_imported_stub_ranges", None)
        if stub_ranges is None:
            stub_ranges = []
            elf = getattr(self, "elf", None)
            if elf is not None:
                for sec in elf.iter_sections():
                    if sec.name in {".MIPS.stubs", ".plt"}:
                        start = int(sec["sh_addr"])
                        size = int(sec["sh_size"])
                        if size > 0:
                            stub_ranges.append((start, start + size))
            self._imported_stub_ranges = stub_ranges
        return any(lo <= callee_vaddr < hi for lo, hi in stub_ranges)

    def _local_callee_internal_stack_buffer(
            self, callee_vaddr: int) -> dict | None:
        """Summarize an internal fixed-size stack buffer inside a local callee."""
        cache = getattr(self, "_callee_stack_buffer_cache", None)
        if cache is None:
            cache = {}
            self._callee_stack_buffer_cache = cache
        if callee_vaddr in cache:
            return cache[callee_vaddr]
        # Reserve the cache entry before recursing via function_calls/call_arguments.
        cache[callee_vaddr] = None
        if self._is_imported_stub_address(callee_vaddr) or not any(
                seg["vaddr"] <= callee_vaddr < seg["vaddr"] + seg["filesz"]
                for seg in self.executable_segments()):
            return None
        fn = self.containing_function(callee_vaddr)
        if fn is None or fn["end"] - fn["start"] > 0x1000:
            return None
        frame_size = None
        saved_offsets: list[int] = []
        reg_sp_offsets: dict[int, int] = {}
        reg_sp_indexed: set[int] = set()
        buf_off: int | None = None
        memset_len: int | None = None
        for vaddr in range(fn["start"], fn["end"] - 3, 4):
            word = self.read_word(vaddr)
            if word is None:
                continue
            opcode = word >> 26
            rs = (word >> 21) & 0x1F
            rt = (word >> 16) & 0x1F
            rd = (word >> 11) & 0x1F
            imm = sign_extend16(word & 0xFFFF)
            if (frame_size is None and opcode == OPCODE_ADDIU
                    and rs == REG_SP and rt == REG_SP and imm < 0
                    and vaddr < fn["start"] + 64):
                frame_size = -imm
                continue
            if (opcode == 0x2B and rs == REG_SP and imm >= 0
                    and vaddr < fn["start"] + 64):
                if rt == 31 or 16 <= rt <= 23 or rt == 30:
                    saved_offsets.append(imm)
                continue
            if opcode == OPCODE_ADDIU and rs == REG_SP and rt != REG_SP and imm >= 0:
                reg_sp_offsets[rt] = imm
                reg_sp_indexed.discard(rt)
            elif (opcode == OPCODE_SPECIAL and (word & 0x3F) == FUNCT_ADDU
                  and (rs == REG_SP or rt == REG_SP) and rd not in {0, REG_SP}):
                reg_sp_indexed.add(rd)
                reg_sp_offsets.pop(rd, None)
            elif (opcode in {0x28, 0x29, 0x2B} and imm >= 0):
                candidate = None
                if rs == REG_SP and rt not in {31, *range(16, 24), 30}:
                    candidate = imm
                elif rs in reg_sp_indexed:
                    candidate = imm
                elif rs in reg_sp_offsets:
                    candidate = reg_sp_offsets[rs] + imm
                if candidate is not None and (buf_off is None or candidate < buf_off):
                    buf_off = candidate
        if frame_size is None or buf_off is None:
            cache[callee_vaddr] = None
            return None
        min_saved = min(
            (off for off in saved_offsets if buf_off < off < frame_size),
            default=frame_size)
        frame_limit = min_saved - buf_off
        if frame_limit <= 0 or frame_limit >= 4096:
            cache[callee_vaddr] = None
            return None
        # Also look for an explicit memset($sp + buf_off, _, const_len) call.
        for call in self.function_calls(fn["start"]):
            if str(call.get("callee") or "").lower() != "memset":
                continue
            try:
                args = self.call_arguments(
                    call["vaddr"], _include_callee_buffers=False
                ).get("arguments", [])
            except ValueError:
                continue
            if (len(args) >= 3 and isinstance(args[0], dict)
                    and args[0].get("base_register") == REG_SP
                    and args[0].get("offset") == buf_off
                    and isinstance(args[2], dict)
                    and type(args[2].get("value")) is int
                    and 0 < args[2]["value"] <= frame_limit):
                memset_len = int(args[2]["value"])
                break
        effective = memset_len if memset_len is not None else frame_limit
        info = {
            "callee_vaddr": callee_vaddr,
            "callee_vaddr_hex": f"0x{callee_vaddr:08x}",
            "callee": self._dynsym_by_value().get(callee_vaddr),
            "buffer_sp_offset": buf_off,
            "saved_register_boundary_bytes": frame_limit,
            **({"memset_bytes": memset_len} if memset_len is not None else {}),
            "effective_capacity_bytes": effective,
        }
        cache[callee_vaddr] = info
        return info

    def _downstream_local_stack_buffer(
            self, function: dict, call_vaddr: int, a0_binding: object,
            own_capacity: int | None) -> dict | None:
        """Detect when `$a0` stack buffer is later passed to a smaller local callee."""
        if (not isinstance(a0_binding, dict)
                or a0_binding.get("base_register") != REG_SP
                or type(a0_binding.get("offset")) is not int):
            return None
        dst_off = a0_binding["offset"]
        scan_end = min(call_vaddr + 8 + 24 * 4, function["end"])
        calls_in_window: list[tuple[int, int]] = []
        for next_call in self.function_calls(function["start"]):
            next_vaddr = next_call.get("vaddr")
            if type(next_vaddr) is not int or not call_vaddr < next_vaddr < scan_end:
                continue
            target = (next_call.get("target")
                      if type(next_call.get("target")) is int
                      else next_call.get("got_value"))
            if type(target) is int:
                calls_in_window.append((next_vaddr, target))
        for vaddr, target in calls_in_window:
            info = self._local_callee_internal_stack_buffer(target)
            if info is None:
                continue
            if own_capacity is not None and info["effective_capacity_bytes"] >= own_capacity:
                continue
            # Confirm the downstream call passes $sp + dst_off in $a0..$a3.
            try:
                args = self.call_arguments(
                    vaddr, _include_callee_buffers=False
                ).get("arguments", [])
            except ValueError:
                continue
            passes_buf = any(
                isinstance(arg, dict)
                and arg.get("base_register") == REG_SP
                and arg.get("offset") == dst_off
                for arg in args)
            if passes_buf:
                return {
                    "call_site": vaddr,
                    "call_site_hex": f"0x{vaddr:08x}",
                    **info,
                }
        return None

    def _looks_like_ascii_string_word(self, file_offset: int) -> bool:
        """Whether 4 bytes in a data section appear to be part of printable ASCII."""
        chunk = self.data[file_offset:file_offset + 4]
        if len(chunk) < 4:
            return False
        printable = sum(1 for byte in chunk if 0x20 <= byte <= 0x7E)
        if printable == 4:
            return True
        if (printable == 3 and 0 in chunk and file_offset >= 1
                and 0x20 <= self.data[file_offset - 1] <= 0x7E):
            return True
        return False

    def _ends_previous_block(self, vaddr: int) -> bool:
        """True if `vaddr` is a boundary after an unconditional return or jump."""
        cursor = vaddr
        skipped = 0
        while skipped < 3 and self.read_word(cursor - 4) == NOP:
            cursor -= 4
            skipped += 1
        for back in (4, 8):
            word = self.read_word(cursor - back)
            if word is None:
                continue
            if word == INSTRUCTION_JR_RA:
                return True
            opcode = word >> 26
            if opcode == 0x02 or (opcode == OPCODE_SPECIAL and (word & 0x3F) in {0x08}):
                return True
            if opcode == 0x04 and ((word >> 16) & 0x3FF) == 0:
                return True
        return False

    def _is_plausible_pointer_function_entry(
            self, vaddr: int, definite_starts: set[int]) -> bool:
        """Validate a raw data-word code pointer before treating it as a function start."""
        if vaddr in definite_starts:
            return True
        text = self.sections.get(".text")
        if text is not None:
            t_start = int(text.header["sh_addr"])
            t_end = t_start + int(text.header["sh_size"])
            if not t_start <= vaddr < t_end:
                return False
        if self._is_pic_gp_prologue(vaddr):
            return True
        for cursor in range(vaddr, vaddr + 24, 4):
            word = self.read_word(cursor)
            if word is None:
                break
            opcode = word >> 26
            if (opcode == OPCODE_ADDIU
                    and ((word >> 21) & 0x1F) == REG_SP
                    and ((word >> 16) & 0x1F) == REG_SP
                    and sign_extend16(word & 0xFFFF) < 0):
                return True
            if opcode in {0x02, 0x03, 0x01, 0x04, 0x05, 0x06, 0x07} or (
                    opcode == OPCODE_SPECIAL and (word & 0x3F) in {0x08, 0x09}):
                break
        if not self._ends_previous_block(vaddr):
            return False
        prev_candidates = [s for s in definite_starts if vaddr - 0x4000 <= s < vaddr]
        if prev_candidates:
            prev_start = max(prev_candidates)
            for cursor in range(prev_start, vaddr, 4):
                word = self.read_word(cursor)
                if word is None:
                    continue
                target = self._branch_target(cursor, word)
                if target == vaddr:
                    return False
        for cursor in range(vaddr, vaddr + 32, 4):
            word = self.read_word(cursor)
            if word is None:
                continue
            target = self._branch_target(cursor, word)
            if target is not None and vaddr - 0x4000 <= target < vaddr:
                return False
        return True

    @staticmethod
    def _branch_target(vaddr: int, word: int) -> int | None:
        opcode = word >> 26
        if opcode in {0x01, 0x04, 0x05, 0x06, 0x07}:
            return (vaddr + 4 + (sign_extend16(word & 0xFFFF) << 2)) & 0xFFFFFFFF
        return None

    def _function_start_candidates(self) -> set[int]:
        """Neutral function starts recoverable from static control/data flow."""
        if self._function_starts_cache is not None:
            return set(self._function_starts_cache)
        starts: set[int] = {int(self.elf.header["e_entry"])}
        starts.update(record["value"] for record in self.symbol_records
                      if record["type"] == "STT_FUNC" and record["value"])
        executable = self.executable_segments()

        def is_executable_address(value: int) -> bool:
            return value % 4 == 0 and any(
                segment["vaddr"] <= value <
                segment["vaddr"] + segment["filesz"]
                for segment in executable)

        for segment in executable:
            for vaddr, word in self._iter_words(
                    segment["vaddr"],
                    segment["vaddr"] + segment["filesz"]):
                if word >> 26 == OPCODE_JAL:
                    target = ((vaddr + 4) & 0xF0000000) | (
                        (word & 0x03FFFFFF) << 2)
                    if is_executable_address(target):
                        starts.add(target)
                if (word >> 26) == OPCODE_LUI \
                        and ((word >> 16) & 0x1F) == REG_GP \
                        and self._is_pic_gp_prologue(vaddr):
                    starts.add(vaddr)
        data_ranges: list[tuple[int, int]] = []
        for section in self.elf.iter_sections():
            hdr = section.header
            flags = int(hdr["sh_flags"])
            name = section.name or ""
            if (hdr["sh_type"] == "SHT_PROGBITS"
                    and (flags & 0x2) and not (flags & 0x4)
                    and not name.startswith((".dynstr", ".strtab", ".comment", ".pdr"))):
                start_off = int(hdr["sh_offset"])
                end_off = min(start_off + int(hdr["sh_size"]), len(self.data))
                if end_off - start_off >= 4:
                    data_ranges.append((start_off, end_off))
        if not data_ranges:
            for segment in self.load_segments():
                if segment["flags"] & 0x1:
                    continue
                start_off = segment["offset"]
                end_off = min(start_off + segment["filesz"], len(self.data))
                if end_off - start_off >= 4:
                    data_ranges.append((start_off, end_off))
        definite_starts = set(starts)
        for start_off, end_off in data_ranges:
            for offset in range(start_off, end_off - 3, 4):
                if self._looks_like_ascii_string_word(offset):
                    continue
                value = self.word_struct.unpack_from(self.data, offset)[0]
                if (is_executable_address(value)
                        and self._is_plausible_pointer_function_entry(
                            value, definite_starts)):
                    starts.add(value)
        self._function_starts_cache = sorted(starts)
        return set(self._function_starts_cache)

    def _next_function_address(self, address: int) -> int | None:
        values = [record["value"] for record in self.symbol_records
                  if record["type"] == "STT_FUNC" and record["value"] > address]
        return min(values) if values else None

    def _next_symbol_address(self, address: int) -> int | None:
        values = [record["value"] for record in self.symbol_records
                  if record["value"] > address]
        return min(values) if values else None

    # -- danger scan -------------------------------------------------------
    def call_sites(self, callee_names: tuple[str, ...] = ("strcat", "strcpy",
                                                          "sprintf", "vsprintf")) -> list[dict]:
        """Find `lw $t9,off($gp); nop; jalr $t9; <delay>` sequences and
        resolve the callee each GOT slot targets.

        Resolution order: a dynamic relocation at the slot address, else the
        slot's current value matched against dynamic symbol values (covers
        .MIPS.stubs-style binaries where the slot holds a stub address that
        the dynsym entry also points at). Sites with unresolvable callees are
        skipped: they cannot be safely named in evidence."""
        names = set(callee_names)
        return [site for site in self.indirect_calls("")
                if site["callee"] in names]

    # -- patch encoding ----------------------------------------------------
    def redirect_words(self, site_vaddr: int, target_vaddr: int, *,
                       position_independent: bool = False) -> bytes:
        """Encode `lui $t9,hi; ori $t9,$t9,lo; jalr $t9; <original delay>`
        replacing its redirect window. The original delay slot word is
        preserved verbatim: it executes before the jump both before and after
        the redirect."""
        site = self.indirect_call_at(site_vaddr)
        redirect_vaddr = site["redirect_vaddr"]
        original = self.bytes_at(redirect_vaddr, site["redirect_span"])
        if position_independent:
            delta = target_vaddr - (redirect_vaddr + 4)
            if delta % 4 or not -131068 <= delta <= 131068:
                raise ValueError(
                    "position-independent redirect leaves branch range")
            bal = 0x04110000 | (((delta // 4) & 0xFFFF))
            if (site.get("sequence") != "split_t9_jalr"
                    or site["redirect_span"] not in (4, 8, 12)):
                if (site.get("sequence") != "canonical_16_byte"
                        or site["redirect_span"] != 8):
                    raise ValueError(
                        "position-independent redirect requires an 8-byte "
                        "canonical window or supported split call window")
                return b"".join(word_to_bytes(word, self.byte_order)
                                for word in (bal, 0))
            if site["redirect_span"] == 4:
                # Zero-gap split jalr window spans only the 4-byte jalr $t9
                # instruction; the delay slot at redirect_vaddr + 4 remains
                # untouched in the binary (just like direct jal).
                return word_to_bytes(bal, self.byte_order)
            words = [bal, 0]
            if site["redirect_span"] == 12:
                words.append(0)
            return b"".join(word_to_bytes(word, self.byte_order)
                            for word in words)
        if site["redirect_span"] == 4:
            return word_to_bytes(
                encode_jal(redirect_vaddr, target_vaddr), self.byte_order)
        delay = original[12:16]
        hi = (target_vaddr >> 16) & 0xFFFF
        lo = target_vaddr & 0xFFFF
        # ori zero-extends: (hi<<16)|lo reconstructs target exactly.
        words = [encode_lui(REG_T9, hi), encode_ori(REG_T9, REG_T9, lo),
                 encode_jalr(REG_T9)]
        return b"".join(
            word_to_bytes(w, self.byte_order) for w in words) + delay

    def redirect_region(self, site_vaddr: int) -> dict:
        """Return the exact file-backed window replaced by redirect_words."""
        site = self.indirect_call_at(site_vaddr)
        return {
            "site": site_vaddr,
            "vaddr": site["redirect_vaddr"],
            "span": site["redirect_span"],
            "original_hex": self.bytes_at(
                site["redirect_vaddr"], site["redirect_span"]).hex(),
        }

    def padding_region(self, min_size: int) -> dict:
        """First executable PT_LOAD whose file padding after its data can host
        `min_size` bytes without moving anything (p_filesz/p_memsz grow to
        cover the implant; nothing else shifts)."""
        for region in self.executable_padding_regions():
            if min_size <= region["capacity"]:
                return region
        raise ValueError(f"No executable padding region >= {min_size} bytes")

    def executable_padding_regions(self, *, alignment: int = 8,
                                   page: int = 0x1000) -> list[dict]:
        """Safe, aligned file padding after executable load segments.

        Extending a segment must not consume another LOAD mapping, a real ELF
        section, the section-header table, or an existing zero-initialized
        tail (``p_memsz > p_filesz``).  The previous implementation considered
        only the next *executable* segment and calculated capacity before
        alignment, which could overrun the real boundary by up to seven bytes.
        """
        if alignment <= 0 or alignment & (alignment - 1):
            raise ValueError("alignment must be a positive power of two")
        loads = self.load_segments()
        executable = sorted(self.executable_segments(),
                            key=lambda item: item["vaddr"])
        regions: list[dict] = []
        section_ranges: list[tuple[int, int]] = []
        for section in self.elf.iter_sections():
            header = section.header
            if header["sh_type"] == "SHT_NOBITS" or not header["sh_size"]:
                continue
            start = int(header["sh_offset"])
            section_ranges.append((start, start + int(header["sh_size"])))
        shoff = int(self.elf.header["e_shoff"])
        shsize = (int(self.elf.header["e_shentsize"])
                  * int(self.elf.header["e_shnum"]))
        if shoff and shsize:
            section_ranges.append((shoff, shoff + shsize))

        for segment_index, segment in enumerate(executable):
            # Turning an existing BSS tail into file-backed executable bytes
            # changes program state.  Reject this segment instead of silently
            # consuming that zero-initialized range.
            if segment["memsz"] != segment["filesz"]:
                continue
            data_end = segment["offset"] + segment["filesz"]
            memory_end = segment["vaddr"] + segment["memsz"]
            file_limit = min(len(self.data),
                             ((data_end + page - 1) // page) * page)
            memory_limit = segment["vaddr"] + (file_limit - segment["offset"])

            for other in loads:
                if (other["offset"] == segment["offset"]
                        and other["vaddr"] == segment["vaddr"]):
                    continue
                start = other["offset"]
                end = start + other["filesz"]
                if end > data_end:
                    file_limit = min(file_limit,
                                     data_end if start <= data_end else start)
                vstart = other["vaddr"]
                vend = vstart + other["memsz"]
                if vend > memory_end:
                    memory_limit = min(
                        memory_limit,
                        memory_end if vstart <= memory_end else vstart)

            for start, end in section_ranges:
                if end > data_end:
                    file_limit = min(file_limit,
                                     data_end if start <= data_end else start)

            padding = (-memory_end) & (alignment - 1)
            start_vaddr = memory_end + padding
            start_offset = data_end + padding
            mapped_file_limit = (segment["vaddr"]
                                 + file_limit - segment["offset"])
            limit_vaddr = min(memory_limit, mapped_file_limit)
            capacity = min(file_limit - start_offset,
                           limit_vaddr - start_vaddr)
            if capacity > 0:
                regions.append({"vaddr": start_vaddr,
                                "offset": start_offset,
                                "capacity": capacity,
                                "limit_vaddr": start_vaddr + capacity,
                                "segment_index": segment_index})
        return regions
