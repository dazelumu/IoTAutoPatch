"""MIPS32 (big/little-endian, o32) architecture backends.

Owns everything CPU-specific: ELF32 MIPS segment/symbol/GOT parsing, opcode
encoding (lw/jalr/lui/ori/nop), validation of a model-selected indirect call
site and the re-encoding used to redirect that call into implanted repair
code.
No device names, addresses or sizes appear here.

Encoding reference (verified against the DIR-825 httpd binary):
  lw  $t9, off($gp)  -> 0x8f99....  opcode 0x23, base 28, rt 25
  jalr $t9           -> 0x0320f809  SPECIAL (opcode 0) funct 0x09, rs 25, rd 31
  lui $t9, imm       -> 0x3c19....  opcode 0x0F, rs 0, rt 25
  ori $t9, $t9, imm  -> 0x3739....  opcode 0x0D, rs 25, rt 25
Call sequence at a site: [lw $t9,off($gp)][nop][jalr $t9][delay slot].
The delay slot executes before the jump and must be preserved by a redirect.
Split call sequences keep argument setup between the GOT load and jalr.  For
safely replayable tails, the final two gap words plus jalr are redirected;
the wrapper replays only those overwritten gap words.  The original delay slot
remains inline and executes exactly once before wrapper entry.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import subprocess
import os
import struct
from pathlib import Path

from .names import (MIPS32BE, MIPS32LE, MIPS32BE_E_FLAGS_ABI_MASK,
                    MIPS32BE_E_FLAGS_ABI_O32, MIPS32BE_E_FLAGS_MICROMIPS)
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

OPCODE_LW = 0x23
OPCODE_ORI = 0x0D
OPCODE_LUI = 0x0F
OPCODE_ADDIU = 0x09
OPCODE_JAL = 0x03
OPCODE_J = 0x02
OPCODE_SPECIAL = 0x00
FUNCT_JALR = 0x09
FUNCT_JR = 0x08
FUNCT_ADDU = 0x21
INSTRUCTION_JR_RA = 0x03E00008
REG_GP = 28
REG_V0 = 2
REG_V1 = 3
REG_T0 = 8
REG_T9 = 25
REG_SP = 29
REG_RA = 31
ARGUMENT_REGISTERS = (4, 5, 6, 7)
# o32 caller-saved registers: a callee may destroy any of them, so a
# binding recorded before a call does not describe the register after it.
CALLER_SAVED_REGISTERS = frozenset(
    (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31))
NOP = 0x00000000
MAX_LITERAL_PAIR_DISTANCE = 8
MAX_GP_BASE_OFFSET_DISTANCE = 4
DATA_TABLE_CONTEXT_RADIUS = 8
MAX_SPLIT_CALL_DISTANCE = 16
MAX_TRAMPOLINE_BYTES = 4096
MAX_INLINE_COPY_INSTRUCTIONS = 256
MAX_INLINE_COPY_HELPERS = 4
MAX_INLINE_COPY_DEPTH = 2
MAX_BOUNDED_NORMALIZATION_OFFSET = 64
MAX_CAPACITY_GUARD_OFFSET = 64
MAX_BOUNDED_COPY_BYTES = 64
MAX_ALLOCATION_EXPAND_BYTES = 4096
STORE_OPCODES = {
    0x28,  # sb
    0x29,  # sh
    0x2A,  # swl
    0x2B,  # sw
    0x2C,  # sdl
    0x2D,  # sdr
    0x2E,  # swr
    0x38,  # sc
}
# Helpers that receive a field literal only to compare, copy, or format it.
# They never produce the request value, so they are not input lookups.
# ``strstr`` is deliberately absent: locating a field marker inside the
# request URL yields the pointer from which the field value is derived.
REQUEST_SOURCE_LITERAL_CONSUMERS = {
    "strlen", "strcmp", "strcasecmp", "strncmp", "strncasecmp",
    "strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf",
    "memcpy", "memmove", "memset", "strchr", "strrchr",
    "buffer_copy_string", "buffer_copy_string_buffer",
}
MAX_REQUEST_SOURCE_MATCHES = 8
MAX_REQUEST_SOURCE_REFERENCES = 40
MAX_REQUEST_SOURCE_CONSUMERS = 24

# [lw][nop][jalr][delay slot] -- 16 bytes replaced by [lui][ori][jalr][delay].
CALL_SEQUENCE_SPAN = 16
SPLIT_REDIRECT_SPAN = 12
EF_MIPS_ABI_MASK = MIPS32BE_E_FLAGS_ABI_MASK
EF_MIPS_ABI_O32 = MIPS32BE_E_FLAGS_ABI_O32
EF_MIPS_MICROMIPS = MIPS32BE_E_FLAGS_MICROMIPS


def _contains_request_field_literal(value: object, field: str) -> bool:
    """Return whether a bounded argument tree cites an exact field literal."""
    if isinstance(value, list):
        return any(_contains_request_field_literal(item, field)
                   for item in value)
    if not isinstance(value, dict):
        return False
    if (value.get("kind") == "address"
            and value.get("ascii") in {
                field, f"?{field}=", f"&{field}=", f"{field}="}):
        return True
    return any(_contains_request_field_literal(item, field)
               for item in value.values())


def _request_source_class(value: object, field: str) -> str | None:
    """Classify a static binding as direct or derived request storage.

    A direct class means the argument still points into the value returned by
    the confirmed input lookup (including a register offset into it).  Any
    intervening callee return, such as ``strrchr(getenv(...))``, is derived:
    truncating that derived buffer does not prove that later readers of the
    original environment value are protected.
    """
    if isinstance(value, list):
        classes = [_request_source_class(item, field) for item in value]
        return ("derived" if "derived" in classes else
                "direct" if "direct" in classes else None)
    if not isinstance(value, dict):
        return None

    if value.get("kind") == "callee_return":
        callee = str(value.get("callee") or "").lower()
        arguments = value.get("arguments")
        # Same data-shape rule as the lookup recovery: a callee that is
        # handed the confirmed field literal and returns the value a sink
        # copies is the direct source, regardless of its firmware name.
        if (_contains_request_field_literal(arguments, field)
                and callee not in REQUEST_SOURCE_LITERAL_CONSUMERS):
            return "direct"
        classes = [_request_source_class(item, field)
                   for item in (arguments if isinstance(arguments, list)
                                else [arguments])]
        if "derived" in classes:
            return "derived"
        if "direct" in classes:
            return "derived"
        return None

    containers = [value.get(key) for key in
                  ("base_binding", "value_binding", "arguments",
                   "alternatives")]
    classes = [_request_source_class(item, field)
               for item in containers if item is not None]
    return ("derived" if "derived" in classes else
            "direct" if "direct" in classes else None)


def _request_argument_source(arguments: list[dict],
                             field: str) -> tuple[str | None, dict | None]:
    for argument in arguments:
        if not isinstance(argument, dict):
            continue
        origin = _request_source_class(argument, field)
        if origin is not None:
            return origin, argument
    return None, None


def encode_lw(rt: int, base: int, offset: int) -> int:
    return (OPCODE_LW << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_ori(rs: int, rt: int, imm: int) -> int:
    return (OPCODE_ORI << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def encode_lui(rt: int, imm: int) -> int:
    return (OPCODE_LUI << 26) | (rt << 16) | (imm & 0xFFFF)


def encode_jalr(rs: int, rd: int = 31, shamt: int = 0) -> int:
    return (OPCODE_SPECIAL << 26) | (rs << 21) | (rd << 11) | (shamt << 6) | FUNCT_JALR


def encode_jal(source_vaddr: int, target_vaddr: int) -> int:
    """Encode a same-256MiB-region JAL without consuming its delay slot."""
    if type(source_vaddr) is not int or type(target_vaddr) is not int \
            or source_vaddr % 4 or target_vaddr % 4:
        raise ValueError("JAL source and target must be word aligned")
    if (source_vaddr + 4) & 0xF0000000 != target_vaddr & 0xF0000000:
        raise ValueError("JAL target is outside the source 256MiB region")
    return ((OPCODE_JAL << 26) | ((target_vaddr >> 2) & 0x03FFFFFF)) & 0xFFFFFFFF


def encode_j(source_vaddr: int, target_vaddr: int) -> int:
    """Encode a same-256MiB-region J without consuming its delay slot."""
    if type(source_vaddr) is not int or type(target_vaddr) is not int \
            or source_vaddr % 4 or target_vaddr % 4:
        raise ValueError("J source and target must be word aligned")
    if (source_vaddr + 4) & 0xF0000000 != target_vaddr & 0xF0000000:
        raise ValueError("J target is outside the source 256MiB region")
    return ((OPCODE_J << 26) | ((target_vaddr >> 2) & 0x03FFFFFF)) & 0xFFFFFFFF


def _control_transfer(word: int, pc: int) -> dict | None:
    opcode = word >> 26
    if opcode in {OPCODE_J, OPCODE_JAL}:
        target = ((pc + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        return {"kind": "j" if opcode == OPCODE_J else "jal",
                "target": target, "delay_offset": 4}
    if opcode == OPCODE_SPECIAL and (word & 0x3F) in {FUNCT_JR, FUNCT_JALR}:
        return {"kind": "jr" if (word & 0x3F) == FUNCT_JR else "jalr",
                "register": (word >> 21) & 0x1F,
                "delay_offset": 4}
    # BEQ/BLEZ/BGTZ and REGIMM branches.  The exact condition is irrelevant
    # here; all of them own the following architectural delay slot.
    if opcode in {0x01, 0x04, 0x05, 0x06, 0x07}:
        return {"kind": "branch", "delay_offset": 4}
    return None


def validate_trampoline_code(code: bytes, base_vaddr: int, *,
                             allowed_writes: set[int] | None = None,
                             byte_order: str = ">") -> dict:
    """Validate controller-generated MIPS trampoline structure.

    This is deliberately a structural proof, not a general disassembler.  It
    checks every controller-generated control transfer, rejects another
    control transfer in its delay slot, verifies J/JAL reachability, and
    constrains architectural-register writes when the caller declares the
    contract.
    """
    if not isinstance(code, bytes | bytearray) or not code \
            or len(code) % 4 or len(code) > MAX_TRAMPOLINE_BYTES:
        raise ValueError("trampoline code must be non-empty, word-aligned, bounded bytes")
    if type(base_vaddr) is not int or base_vaddr <= 0 or base_vaddr % 4:
        raise ValueError("trampoline base address must be positive and word aligned")
    transfers: list[dict] = []
    delay_slots: list[dict] = []
    writes: set[int] = set()
    for offset in range(0, len(code), 4):
        word = struct.unpack_from(byte_order + "I", code, offset)[0]
        pc = base_vaddr + offset
        destination = (word >> 16) & 0x1F
        opcode = word >> 26
        funct = word & 0x3F
        if destination:
            # J/JAL carry an immediate, not a register destination.  The
            # destination bits are part of the target encoding and must not be
            # misread as a state write.
            # Store rt is a source operand, not an architectural
            # destination.  Real split tails commonly preserve caller $v0 in
            # a stack slot, which must not be misread as a register write.
            if opcode in STORE_OPCODES:
                pass
            elif opcode not in {OPCODE_J, OPCODE_JAL}:
                writes.add(destination)
            elif opcode == OPCODE_SPECIAL and funct in {FUNCT_JR, FUNCT_JALR}:
                pass
        transfer = _control_transfer(word, pc)
        if transfer is None:
            continue
        transfer = {**transfer, "offset": offset, "pc": pc}
        transfers.append(transfer)
        delay_offset = offset + 4
        if delay_offset + 4 > len(code):
            raise ValueError("trampoline control transfer lacks a delay slot")
        delay_word = struct.unpack_from(
            byte_order + "I", code, delay_offset)[0]
        delay_transfer = _control_transfer(delay_word, base_vaddr + delay_offset)
        if delay_transfer is not None:
            raise ValueError(
                "trampoline delay slot contains another control transfer")
        if transfer["kind"] in {"j", "jal"} and (
                (pc + 4) & 0xF0000000) != (transfer["target"] & 0xF0000000):
            raise ValueError("trampoline J/JAL leaves its 256MiB region")
        delay_slots.append({"offset": delay_offset, "word": delay_word,
                            "owner_offset": offset,
                            "owner_kind": transfer["kind"]})
    if allowed_writes is not None:
        illegal = writes - set(allowed_writes)
        if illegal:
            raise ValueError(
                f"trampoline writes undeclared registers: {sorted(illegal)}")
        # Control transfers are allowed to write their architectural link
        # register only when the IR declares that state window.
        control_kinds = {item["kind"] for item in transfers}
        if "jal" in control_kinds and REG_RA not in allowed_writes:
            raise ValueError("trampoline JAL writes undeclared $ra")
    return {"schema": "mips32-trampoline-proof-v1", "base_vaddr": base_vaddr,
            "size": len(code), "control_transfers": transfers,
            "delay_slots": delay_slots, "writes": sorted(writes)}


def build_patch_trampoline(site: dict, operation: str,
                           implant_vaddr: int, *,
                           entry_offset: int = 0,
                           intent: object = None,
                           byte_order: str = ">") -> dict:
    """Build one sequence-specific controller trampoline from patch IR.

    Firmware orchestration names the operation and passes the registered call
    site; this architecture module owns instruction selection, delay-slot
    semantics, and the structural proof.  Keeping both in one place prevents
    protocol state machines from silently inventing an ABI.
    """
    if not isinstance(site, dict) or operation not in {
            "redirect_passthrough", "wrapper_gate",
            "bounded_normalization_gate", "capacity_guard_gate",
            "bounded_copy_gate", "allocation_expander_gate",
            "return_normalization_gate", "return_capacity_gate"}:
        raise ValueError("unsupported patch trampoline operation")
    sequence = site.get("sequence")
    if sequence == "direct_jal":
        target = site.get("target")
        if type(target) is not int or target <= 0 or target % 4:
            raise ValueError("direct JAL pass-through target is invalid")
        if operation in {"wrapper_gate", "bounded_normalization_gate",
                         "capacity_guard_gate", "bounded_copy_gate",
                         "allocation_expander_gate",
                         "return_normalization_gate", "return_capacity_gate"}:
            if type(entry_offset) is not int or entry_offset <= 0 \
                    or entry_offset % 4:
                raise ValueError("direct JAL gate entry offset is invalid")
            if operation == "wrapper_gate":
                words = _direct_jal_wrapper_words(
                    implant_vaddr + entry_offset, target,
                    implant_entry_vaddr=implant_vaddr)
                allowed_writes = {1, 2, 3, 4, 5, 6, 7, 25, 28, 29, 31}
            elif operation == "return_normalization_gate":
                return_intent = _return_normalization_intent(intent)
                words = _direct_return_normalization_words(
                    implant_vaddr + entry_offset, target,
                    int(return_intent["max_offset"]))
                allowed_writes = {
                    1, 4, 5, 6, 7, 8, 9, 25, 28, 29, 31, REG_RA}
            elif operation == "return_capacity_gate":
                words = _direct_return_capacity_words(
                    implant_vaddr + entry_offset, target,
                    implant_entry_vaddr=implant_vaddr)
                allowed_writes = {
                    1, 2, 3, 4, 5, 6, 7, 8, 9, *range(16, 24), 25, 28,
                    29, 31}
            else:
                allowed_writes = {1, 2, 3, 4, 5, 6, 7, 8, 9, 28, 29, 31}
                if operation == "bounded_normalization_gate":
                    normal_intent = _bounded_normalization_intent(intent)
                    argument_register = 4 + int(normal_intent["argument"])
                    words = _bounded_normalization_words(
                        implant_vaddr + entry_offset, target,
                        argument_register, int(normal_intent["max_offset"]))
                elif operation == "bounded_copy_gate":
                    copy_intent = _bounded_copy_intent(intent)
                    words = _bounded_copy_words(
                        implant_vaddr + entry_offset, target,
                        source_register=4 + int(copy_intent["source"]),
                        destination_register=4 + int(copy_intent["destination"]),
                        max_bytes=int(copy_intent["max_bytes"]))
                    allowed_writes = {
                        1, 2, 3, 4, 5, 6, 7, 8, 9, 25, 28, 29, 31}
                elif operation == "allocation_expander_gate":
                    expand_intent = _allocation_expander_intent(intent)
                    argument_register = 4 + int(expand_intent["argument"])
                    words = _allocation_expander_words(
                        implant_vaddr + entry_offset, target,
                        argument_register=argument_register,
                        new_size=int(expand_intent["new_size"]))
                    allowed_writes = {argument_register, 25}
                else:
                    guard_intent = _capacity_guard_intent(intent)
                    argument_register = 4 + int(guard_intent["argument"])
                    words = _capacity_guard_words(
                        implant_vaddr + entry_offset, target,
                        argument_register, int(guard_intent["max_offset"]))
                    allowed_writes = {
                        1, 2, 3, 4, 5, 6, 7, 25, 28, 29, 31}
        else:
            words = [encode_j(implant_vaddr, target), NOP]
            allowed_writes = set()
        policy = ("save/restore caller state; branch; tail jump or return"
                  if operation in {"wrapper_gate", "bounded_normalization_gate",
                                   "capacity_guard_gate",
                                   "return_normalization_gate",
                                   "return_capacity_gate"}
                  else "j original target; nop")
    elif sequence in {"canonical_16_byte", "split_t9_jalr"}:
        target = site.get("got_value")
        if type(target) is not int or target <= 0 or target % 4:
            raise ValueError("indirect pass-through target is invalid")
        if sequence == "split_t9_jalr":
            replay_hex = site.get("replayed_gap_hex", "")
            if not isinstance(replay_hex, str) or len(replay_hex) % 8:
                raise ValueError("split gap replay is malformed")
            replay_words = [
                int.from_bytes(
                    bytes.fromhex(replay_hex[index:index + 8]),
                    "big" if byte_order == ">" else "little")
                for index in range(0, len(replay_hex), 8)
            ]
            if any(_control_transfer(word, 0) is not None
                   for word in replay_words):
                raise ValueError("split gap replay contains a control transfer")
            replay_writes = _split_replay_writes(replay_words)
            if operation in {"bounded_normalization_gate",
                             "capacity_guard_gate", "bounded_copy_gate",
                             "allocation_expander_gate",
                             "return_normalization_gate",
                             "return_capacity_gate"}:
                if operation == "allocation_expander_gate":
                    expand_intent = _allocation_expander_intent(intent)
                    argument_register = 4 + int(expand_intent["argument"])
                    words = [
                        *replay_words,
                        *_allocation_expander_words(
                            implant_vaddr + entry_offset, target,
                            argument_register=argument_register,
                            new_size=int(expand_intent["new_size"])),
                    ]
                    allowed_writes = {argument_register, 25}
                elif operation == "return_normalization_gate":
                    return_intent = _return_normalization_intent(intent)
                    allowed_writes = (
                        {1, 4, 5, 6, 7, 8, 9, 25, 28, 29, 31}
                        | {REG_RA}
                        | replay_writes)
                    words = _split_return_normalization_words(
                        implant_vaddr + entry_offset, target, replay_words,
                        int(return_intent["max_offset"]))
                elif operation == "return_capacity_gate":
                    allowed_writes = (
                        {1, 2, 3, 4, 5, 6, 7, 8, 9, *range(16, 24), 25,
                         28, 29, 31}
                        | replay_writes)
                    words = _split_return_capacity_words(
                        implant_vaddr + entry_offset, target, replay_words,
                        implant_entry_vaddr=implant_vaddr)
                elif operation == "bounded_copy_gate":
                    copy_intent = _bounded_copy_intent(intent)
                    words = _split_bounded_copy_words(
                        implant_vaddr + entry_offset, target, replay_words,
                        source_register=4 + int(copy_intent["source"]),
                        destination_register=4 + int(
                            copy_intent["destination"]),
                        max_bytes=int(copy_intent["max_bytes"]))
                    allowed_writes = (
                        {1, 2, 3, 4, 5, 6, 7, 8, 9, 25, 28, 29, 31}
                        | replay_writes)
                elif operation == "bounded_normalization_gate":
                    normal_intent = _bounded_normalization_intent(intent)
                    allowed_writes = (
                        {1, 2, 3, 4, 5, 6, 7, 8, 9, 28, 29, 31}
                        | replay_writes)
                    argument_register = 4 + int(normal_intent["argument"])
                    words = _split_bounded_normalization_words(
                        implant_vaddr + entry_offset, target, replay_words,
                        argument_register, int(normal_intent["max_offset"]))
                else:
                    guard_intent = _capacity_guard_intent(intent)
                    allowed_writes = (
                        {1, 2, 3, 4, 5, 6, 7, 25, 28, 29, 31}
                        | replay_writes)
                    argument_register = 4 + int(guard_intent["argument"])
                    words = _split_capacity_guard_words(
                        implant_vaddr + entry_offset, target, replay_words,
                        argument_register, int(guard_intent["max_offset"]))
            else:
                high, low = target >> 16, target & 0xFFFF
                words = [encode_lui(REG_T9, high),
                         encode_ori(REG_T9, REG_T9, low), *replay_words,
                         encode_jr(REG_T9), NOP]
                allowed_writes = {REG_T9, *ARGUMENT_REGISTERS} | replay_writes
        else:
            high, low = target >> 16, target & 0xFFFF
            if high & 0x8000:
                low |= 0x8000
            words = [encode_lui(REG_T9, high),
                     encode_ori(REG_T9, REG_T9, low),
                     encode_jr(REG_T9), NOP]
        if sequence != "split_t9_jalr":
            allowed_writes = {REG_T9}
        if sequence == "split_t9_jalr":
            policy = (
                "replay displaced gap; normalize the authorized argument; "
                "lui $t9; ori $t9; jr $t9; nop"
                if operation == "bounded_normalization_gate" else
                ("replay displaced gap; capacity-guard the authorized "
                 "argument; lui $t9; ori $t9; jr $t9; nop"
                 if operation == "capacity_guard_gate" else
                 "replay displaced gap; copy at most the authorized bytes; "
                 "terminate; lui $t9; ori $t9; jr $t9; nop"
                 if operation == "bounded_copy_gate" else
                "replay displaced gap; materialize the proven allocation "
                "size; lui $t9; ori $t9; jr $t9; nop"
                if operation == "allocation_expander_gate" else
                "replay displaced gap; call the original lookup; normalize "
                "its return value; return to the original caller"
                if operation == "return_normalization_gate" else
                "replay displaced gap; call the original lookup; invoke the "
                "read-only return observer; restore and return the original "
                "lookup result"
                if operation == "return_capacity_gate" else
                 "replay displaced gap; lui $t9; ori $t9; jr $t9; nop")
            )
        else:
            policy = "lui $t9; ori $t9; jr $t9; nop"
    else:
        raise ValueError(f"unsupported call sequence: {sequence!r}")
    code = b"".join(word_to_bytes(word, byte_order) for word in words)
    proof = validate_trampoline_code(
        code, implant_vaddr, allowed_writes=allowed_writes,
        byte_order=byte_order)
    return {
        "schema": "mips32-patch-ir-v1",
        "source_sequence": sequence,
        "operation": operation,
        "original_target": target,
        "original_call_recovery": policy,
        "delay_slot_policy": ("preserve_original_inline_delay_slot"
                              if sequence == "direct_jal"
                              else "safe_non_control_flow"),
        "trampoline_contract_version": 2,
        **({"intent": (
                _bounded_normalization_intent(intent)
                if operation == "bounded_normalization_gate" else
                _capacity_guard_intent(intent)
                if operation == "capacity_guard_gate" else
                _bounded_copy_intent(intent)
                if operation == "bounded_copy_gate" else
                _allocation_expander_intent(intent)
                if operation == "allocation_expander_gate" else
                _return_normalization_intent(intent))}
           if operation in {
               "bounded_normalization_gate", "capacity_guard_gate",
               "bounded_copy_gate", "allocation_expander_gate",
               "return_normalization_gate"} else {}),
        **({"replayed_gap_hex": site.get("replayed_gap_hex", "")}
           if operation in {
               "bounded_normalization_gate", "capacity_guard_gate",
               "bounded_copy_gate", "allocation_expander_gate",
               "return_normalization_gate"}
           and sequence == "split_t9_jalr" else {}),
        **({"effect": {
               "bounded_normalization_gate": (
                   "scan the authorized request argument; write one "
                   "terminating NUL only when no terminator was found; "
                   "always restore caller state and call the original target"
               ),
               "capacity_guard_gate": (
                   "scan the authorized request argument; if no terminator "
                   "is found before the proven capacity bound, restore "
                   "caller state and skip the capacity-limited target; "
                   "bounded values tail-jump to the original target"
               ),
               "bounded_copy_gate": (
                   "copy source bytes to the proven destination bound; "
                   "terminate the final authorized byte; restore caller "
                   "state; tail-jump to the original target"
               ),
               "allocation_expander_gate": (
                   "materialize the proven doubled allocation-size argument "
                   "and tail-jump to the original allocator"
               ),
               "return_normalization_gate": (
                   "call the confirmed input lookup, scan its returned "
                   "request-owned pointer, write one NUL only when no "
                   "terminator was found, then return the original return "
                   "value to the caller"
               ),
               "return_capacity_gate": (
                   "call the confirmed input lookup; pass its result to the "
                   "read-only controller observer; restore the original "
                   "lookup result and caller state"
               ),
           }[operation]}
           if operation in {
               "bounded_normalization_gate", "capacity_guard_gate",
               "bounded_copy_gate",
               "allocation_expander_gate",
               "return_normalization_gate",
               "return_capacity_gate"} else {}),
        "code_hex": code.hex(),
        "code_sha256": hashlib.sha256(code).hexdigest(),
        "proof": proof,
    }


def _direct_jal_wrapper_words(base_vaddr: int, target: int, *,
                              implant_entry_vaddr: int) -> list[int]:
    """Build a state-preserving direct-JAL gate trampoline.

    The entry C function is immediately before this trampoline.  The original
    JAL delay slot remains inline and has already executed on entry.
    """
    state = [(REG_RA, 0), (REG_GP, 4), (2, 8), (3, 12),
             (4, 16), (5, 20), (6, 24), (7, 28)]
    words = [encode_addiu(REG_SP, REG_SP, -40)]
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    words.extend([encode_jal(base_vaddr, implant_entry_vaddr), NOP,
                  encode_sw(2, REG_SP, 32)])
    words.extend(encode_lw(reg, REG_SP, off) for reg, off in state)
    words.extend([
        encode_lw(1, REG_SP, 32),
        encode_bne(1, 0, 2),       # delay slot below restores $sp for both exits
        encode_addiu(REG_SP, REG_SP, 40),
        encode_j(base_vaddr, target),
        NOP,
        encode_jr(REG_RA),
        NOP,
    ])
    return words


def encode_jr(rs: int) -> int:
    return (OPCODE_SPECIAL << 26) | (rs << 21) | FUNCT_JR


def encode_sw(rt: int, base: int, offset: int) -> int:
    return (0x2B << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_lw(rt: int, base: int, offset: int) -> int:
    return (OPCODE_LW << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_bne(rs: int, rt: int, offset: int) -> int:
    return (0x05 << 26) | (rs << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_beq(rs: int, rt: int, offset: int) -> int:
    return (0x04 << 26) | (rs << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_or(rd: int, rs: int, rt: int) -> int:
    return (OPCODE_SPECIAL << 26) | (rs << 21) | (rt << 16) | (
        rd << 11) | 0x25


def encode_lbu(rt: int, base: int, offset: int) -> int:
    return (0x24 << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_sb(rt: int, base: int, offset: int) -> int:
    return (0x28 << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def _return_normalization_intent(intent: object) -> dict:
    """Validate normalization of one confirmed input lookup's return value."""
    if not isinstance(intent, dict) or set(intent) != {
            "kind", "max_offset", "termination", "fallback", "evidence"}:
        raise ValueError(
            "return normalization intent fields are kind, max_offset, "
            "termination, fallback, evidence")
    if intent.get("kind") != "return_normalization":
        raise ValueError("unsupported return normalization intent kind")
    max_offset = intent.get("max_offset")
    if (type(max_offset) is not int
            or not 1 <= max_offset <= MAX_BOUNDED_NORMALIZATION_OFFSET):
        raise ValueError(
            "return normalization max_offset must be 1.."
            f"{MAX_BOUNDED_NORMALIZATION_OFFSET}")
    if intent.get("termination") != 0:
        raise ValueError("return normalization termination must be NUL")
    if intent.get("fallback") != "return_original":
        raise ValueError(
            "return normalization must return the original lookup result")
    evidence = intent.get("evidence")
    if (not isinstance(evidence, list) or not evidence
            or not all(isinstance(item, str) and item for item in evidence)):
        raise ValueError("return normalization evidence must be ledger ids")
    return dict(intent)


def _return_normalization_words(base_vaddr: int, target: int,
                                max_offset: int, *,
                                replay_words: list[int] | None = None,
                                direct_target: bool = False) -> list[int]:
    """Normalize an input lookup return value after calling the lookup.

    The gate owns a new stack frame and ``$ra``.  It calls the original input
    lookup, scans only the returned pointer, then restores all caller state.
    An unterminated value receives exactly one NUL at the authorized bound;
    the original return value is returned to the original caller.
    """
    replay = list(replay_words or [])
    # $v0/$v1 are the original lookup's return registers.  They must pass
    # through unchanged; restoring their pre-call values would erase the
    # lookup result.  Other caller-saved argument/temporary state is restored.
    state = [(REG_RA, 0), (REG_GP, 4),
             (4, 16), (5, 20), (6, 24), (7, 28), (8, 32), (9, 36)]
    words = [
        *replay,
        encode_addiu(REG_SP, REG_SP, -48),
    ]
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    original_call = (
        encode_jal(base_vaddr, target)
        if direct_target else encode_lui(REG_T9, target >> 16))
    if direct_target:
        words.extend([
                # This JAL returns to the gate after the original lookup.
                # Its return address is the following NOP, as required by the
                # state-save contract below.
            original_call,
            NOP,
        ])
    else:
        low = target & 0xFFFF
        words.extend([
            original_call,
            encode_ori(REG_T9, REG_T9, low),
            encode_jalr(REG_T9),
            NOP,
        ])
    words.extend([
        # A null lookup result must pass through unchanged and unwritable.
        encode_beq(REG_V0, 0, 2 + max_offset * 3),
        NOP,
    ])
    scan_start = len(words)
    for offset in reversed(range(max_offset)):
        words.extend([
            encode_lbu(REG_T0, REG_V0, offset),
            0,  # BEQ to the common caller-state restore
            NOP,
        ])
    normalize_index = len(words)
    words.append(encode_sb(0, REG_V0, max_offset - 1))
    restore_index = len(words)
    words.extend(encode_lw(reg, REG_SP, off) for reg, off in state)
    words.extend([
        encode_addiu(REG_SP, REG_SP, 48),
        encode_jr(REG_RA),
        NOP,
    ])
    for index in range(max_offset):
        branch_index = scan_start + index * 3 + 1
        words[branch_index] = encode_beq(
            REG_T0, 0, restore_index - (branch_index + 1))
    assert normalize_index == scan_start + max_offset * 3
    return words


def _return_capacity_words(base_vaddr: int, target: int, *,
                           implant_entry_vaddr: int,
                           replay_words: list[int] | None = None,
                           direct_target: bool = False) -> list[int]:
    """Call an input lookup, observe its return, then return that result.

    This gate is controller-only.  It replaces one call site, calls the
    original lookup, invokes ``repair_entry`` with the lookup result in $a0,
    then restores the original $v0/$v1.  The C observer is read-only and has
    no authority to modify the repair decision.
    """
    replay = list(replay_words or [])
    saved = [REG_RA, REG_GP, 4, 5, 6, 7, 8, 9, *range(16, 24)]
    # MIPS o32 reserves 0..15($sp) as the caller-provided outgoing argument
    # area.  A callee may store its incoming arguments there without moving
    # $sp, so saved caller state must start above that area.  Keep $v0/$v1 in
    # separate slots as well; they are not part of the saved argument state.
    outgoing_argument_area = 16
    saved_offset = outgoing_argument_area
    return_offset = saved_offset + len(saved) * 4
    frame_size = return_offset + 8
    state = [(reg, saved_offset + offset * 4)
             for offset, reg in enumerate(saved)]
    words = [*replay, encode_addiu(REG_SP, REG_SP, -frame_size)]
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    original_call = (
        encode_jal(base_vaddr, target)
        if direct_target else encode_lui(REG_T9, target >> 16))
    if direct_target:
        words.extend([original_call, NOP])
    else:
        words.extend([
            original_call,
            encode_ori(REG_T9, REG_T9, target & 0xFFFF),
            encode_jalr(REG_T9),
            NOP,
        ])
    words.extend([
        encode_sw(REG_V0, REG_SP, return_offset),
        encode_sw(3, REG_SP, return_offset + 4),
        encode_or(4, REG_V0, 0),
        encode_jal(base_vaddr, implant_entry_vaddr),
        NOP,
        encode_lw(REG_V0, REG_SP, return_offset),
        encode_lw(3, REG_SP, return_offset + 4),
    ])
    words.extend(encode_lw(reg, REG_SP, off) for reg, off in state)
    words.extend([
        encode_addiu(REG_SP, REG_SP, frame_size),
        encode_jr(REG_RA),
        NOP,
    ])
    return words


def _direct_return_capacity_words(base_vaddr: int, target: int, *,
                                  implant_entry_vaddr: int) -> list[int]:
    return _return_capacity_words(
        base_vaddr, target, implant_entry_vaddr=implant_entry_vaddr,
        direct_target=True)


def _split_return_capacity_words(base_vaddr: int, target: int,
                                 replay_words: list[int], *,
                                 implant_entry_vaddr: int) -> list[int]:
    return _return_capacity_words(
        base_vaddr, target, implant_entry_vaddr=implant_entry_vaddr,
        replay_words=replay_words)


def _direct_return_normalization_words(base_vaddr: int, target: int,
                                       max_offset: int) -> list[int]:
    return _return_normalization_words(
        base_vaddr, target, max_offset, direct_target=True)


def _split_return_normalization_words(base_vaddr: int, target: int,
                                      replay_words: list[int],
                                      max_offset: int) -> list[int]:
    return _return_normalization_words(
        base_vaddr, target, max_offset, replay_words=replay_words)


def _bounded_normalization_intent(intent: object) -> dict:
    """Validate the narrow request-buffer normalization intent."""
    if not isinstance(intent, dict) or set(intent) != {
            "kind", "argument", "max_offset", "termination", "fallback",
            "evidence"}:
        raise ValueError(
            "bounded normalization intent fields are kind, argument, "
            "max_offset, termination, fallback, evidence")
    if intent.get("kind") != "bounded_normalization":
        raise ValueError("unsupported normalization intent kind")
    argument = intent.get("argument")
    max_offset = intent.get("max_offset")
    termination = intent.get("termination")
    if type(argument) is not int or argument not in range(4):
        raise ValueError("normalization argument must be o32 $a0..$a3 index 0..3")
    if (type(max_offset) is not int
            or not 1 <= max_offset <= MAX_BOUNDED_NORMALIZATION_OFFSET):
        raise ValueError(
            f"normalization max_offset must be 1.."
            f"{MAX_BOUNDED_NORMALIZATION_OFFSET}")
    if termination != 0:
        raise ValueError("first-stage normalization termination must be NUL")
    if intent.get("fallback") != "call_original":
        raise ValueError("normalization must continue through original target")
    evidence = intent.get("evidence")
    if (not isinstance(evidence, list) or not evidence
            or not all(isinstance(item, str) and item for item in evidence)):
        raise ValueError("normalization evidence must be non-empty ledger ids")
    return dict(intent)


def _bounded_normalization_words(base_vaddr: int, target: int,
                                 argument_register: int,
                                 max_offset: int) -> list[int]:
    """Build a bounded, state-preserving request-string normalizer."""
    state = [(REG_RA, 0), (REG_GP, 4), (2, 8), (3, 12),
             (4, 16), (5, 20), (6, 24), (7, 28), (8, 32), (9, 36)]
    words = [encode_addiu(REG_SP, REG_SP, -48)]
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)

    # A terminating input is left unchanged. A non-terminating prefix is cut
    # at the last authorized byte, then the original callee is always called.
    scan_start = len(words)
    for offset in range(max_offset):
        words.append(encode_lbu(8, argument_register, offset))
        branch_index = len(words)
        words.append(0)  # replaced after the sequence size is known
        words.append(NOP)
    words.extend([
        encode_sb(0, argument_register, max_offset - 1),
    ])
    words.extend([
        encode_lw(reg, REG_SP, off) for reg, off in state
    ])
    original_index = len(words)
    words.extend([
        encode_addiu(REG_SP, REG_SP, 48),
        encode_j(base_vaddr, target),
        NOP,
    ])

    # Each BEQ skips the remaining scan and the one terminating store.
    for index in range(max_offset):
        branch_offset = scan_start + index * 3
        words[branch_offset + 1] = encode_beq(
            8, 0, original_index - (branch_offset + 2))
    return words


def _split_bounded_normalization_words(base_vaddr: int, target: int,
                                       replay_words: list[int],
                                       argument_register: int,
                                       max_offset: int) -> list[int]:
    """Build a split-JALR normalizer after argument tail replay.

    The redirect replaces the final two gap words and JALR.  Those two words
    may set argument registers, so normalization is emitted only after they
    have been replayed.  The original delay slot remains inline and executes
    exactly once before this gate is entered.
    """
    # The displaced tail can set argument registers.  Replay it before taking
    # the state snapshot so the original callee always receives those writes.
    words = list(replay_words)
    state = [(REG_RA, 0), (REG_GP, 4), (2, 8), (3, 12),
             (4, 16), (5, 20), (6, 24), (7, 28), (8, 32), (9, 36)]
    words.append(encode_addiu(REG_SP, REG_SP, -48))
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)

    scan_start = len(words)
    for offset in reversed(range(max_offset)):
        words.append(encode_lbu(8, argument_register, offset))
        words.append(0)  # branch placeholder
        words.append(NOP)
    normalize_index = len(words)
    words.append(encode_sb(0, argument_register, max_offset - 1))
    words.extend(encode_lw(reg, REG_SP, off) for reg, off in state)

    original_index = len(words)
    words.extend([
        encode_addiu(REG_SP, REG_SP, 48),
        encode_j(base_vaddr, target),
        NOP,
    ])
    for index in range(max_offset):
        branch_offset = scan_start + index * 3
        words[branch_offset + 1] = encode_beq(
            8, 0, original_index - (branch_offset + 2))
    assert normalize_index == scan_start + max_offset * 3
    return words


def _capacity_guard_intent(intent: object) -> dict:
    """Validate the read-only capacity guard intent."""
    if not isinstance(intent, dict) or set(intent) != {
            "kind", "argument", "max_offset", "fallback", "evidence"}:
        raise ValueError(
            "capacity guard intent fields are kind, argument, max_offset, "
            "fallback, evidence")
    if intent.get("kind") != "capacity_guard":
        raise ValueError("unsupported capacity guard intent kind")
    argument = intent.get("argument")
    max_offset = intent.get("max_offset")
    if type(argument) is not int or argument not in range(4):
        raise ValueError("capacity guard argument must be o32 $a0..$a3 index")
    if (type(max_offset) is not int
            or not 1 <= max_offset <= MAX_CAPACITY_GUARD_OFFSET):
        raise ValueError(
            f"capacity guard max_offset must be 1..{MAX_CAPACITY_GUARD_OFFSET}")
    if intent.get("fallback") != "skip_original":
        raise ValueError("capacity guard must skip the original on overflow")
    evidence = intent.get("evidence")
    if (not isinstance(evidence, list) or not evidence
            or not all(isinstance(item, str) and item for item in evidence)):
        raise ValueError("capacity guard evidence must be non-empty ledger ids")
    return dict(intent)


def _bounded_copy_intent(intent: object) -> dict:
    """Validate the narrow capacity-aware copy intent."""
    if not isinstance(intent, dict) or set(intent) != {
            "kind", "source", "destination", "max_bytes", "termination",
            "evidence"}:
        raise ValueError(
            "bounded copy intent fields are kind, source, destination, "
            "max_bytes, termination, evidence")
    if intent.get("kind") != "bounded_copy":
        raise ValueError("unsupported bounded copy intent kind")
    source = intent.get("source")
    destination = intent.get("destination")
    max_bytes = intent.get("max_bytes")
    if type(source) is not int or source not in range(4):
        raise ValueError("bounded copy source must be o32 $a0..$a3 index")
    if type(destination) is not int or destination not in range(4):
        raise ValueError("bounded copy destination must be o32 $a0..$a3 index")
    if source == destination:
        raise ValueError("bounded copy source and destination must differ")
    if (type(max_bytes) is not int
            or not 1 <= max_bytes <= MAX_BOUNDED_COPY_BYTES):
        raise ValueError(
            f"bounded copy max_bytes must be 1..{MAX_BOUNDED_COPY_BYTES}")
    if intent.get("termination") != "NUL":
        raise ValueError("bounded copy termination must be NUL")
    evidence = intent.get("evidence")
    if (not isinstance(evidence, list) or not evidence
            or not all(isinstance(item, str) and item for item in evidence)):
        raise ValueError("bounded copy evidence must be non-empty ledger ids")
    return dict(intent)


def _allocation_expander_intent(intent: object) -> dict:
    """Validate a conservative allocation-size expansion intent."""
    if not isinstance(intent, dict) or set(intent) != {
            "kind", "argument", "old_size", "new_size", "evidence"}:
        raise ValueError(
            "allocation expander intent fields are kind, argument, old_size, "
            "new_size, evidence")
    if intent.get("kind") != "allocation_expansion":
        raise ValueError("unsupported allocation expander intent kind")
    argument = intent.get("argument")
    old_size = intent.get("old_size")
    new_size = intent.get("new_size")
    if type(argument) is not int or argument not in range(4):
        raise ValueError(
            "allocation expander argument must be o32 $a0..$a3 index")
    if type(old_size) is not int or type(new_size) is not int:
        raise ValueError("allocation sizes must be integers")
    if not 1 <= old_size <= MAX_ALLOCATION_EXPAND_BYTES:
        raise ValueError(
            f"allocation old_size must be 1..{MAX_ALLOCATION_EXPAND_BYTES}")
    if new_size != old_size * 2:
        raise ValueError("first-stage allocation expansion must double size")
    if new_size > MAX_ALLOCATION_EXPAND_BYTES:
        raise ValueError(
            f"allocation new_size exceeds {MAX_ALLOCATION_EXPAND_BYTES}")
    evidence = intent.get("evidence")
    if (not isinstance(evidence, list) or not evidence
            or not all(isinstance(item, str) and item for item in evidence)):
        raise ValueError("allocation expander evidence must be non-empty ids")
    return dict(intent)


def _allocation_expander_words(base_vaddr: int, target: int, *,
                               argument_register: int,
                               new_size: int) -> list[int]:
    """Expand one o32 allocation-size argument and call the original target."""
    return [
        encode_addiu(argument_register, argument_register, 0),
        # LUI/ORI is used even for small sizes so the generator does not
        # silently encode a signed ADDIU value.
        encode_lui(REG_T9, new_size >> 16),
        encode_ori(REG_T9, REG_T9, new_size & 0xFFFF),
        encode_or(argument_register, REG_T9, 0),
        NOP,
        encode_j(base_vaddr, target),
        NOP,
    ]


def _bounded_copy_words(base_vaddr: int, target: int, *,
                        source_register: int, destination_register: int,
                        max_bytes: int) -> list[int]:
    """Build a fixed-capacity byte copy with unconditional termination."""
    state = [(REG_RA, 0), (REG_GP, 4), (2, 8), (3, 12),
             (4, 16), (5, 20), (6, 24), (7, 28), (8, 32), (9, 36)]
    words = [encode_addiu(REG_SP, REG_SP, -48)]
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    for offset in range(max_bytes):
        words.extend([
            encode_lbu(REG_T9, source_register, offset),
            encode_sb(REG_T9, destination_register, offset),
        ])
        if offset < max_bytes - 1:
            branch_index = len(words)
            words.extend([
                0,  # BEQ terminator -> done
                NOP,
            ])
    words.append(encode_sb(0, destination_register, max_bytes - 1))
    words.extend(encode_lw(reg, REG_SP, off) for reg, off in state)
    words.extend([
        encode_addiu(REG_SP, REG_SP, 48),
        encode_j(base_vaddr, target),
        NOP,
    ])
    done_index = len(words) - 3
    for offset in range(max_bytes - 1):
        branch_index = 9 + offset * 4 + 3
        words[branch_index] = encode_beq(
            REG_T9, 0, done_index - (branch_index + 1))
    return words


def _split_bounded_copy_words(base_vaddr: int, target: int,
                              replay_words: list[int], *,
                              source_register: int,
                              destination_register: int,
                              max_bytes: int) -> list[int]:
    """Build a split-JALR capacity-aware copy after argument replay."""
    words = list(replay_words)
    state = [(REG_RA, 0), (REG_GP, 4), (2, 8), (3, 12),
             (4, 16), (5, 20), (6, 24), (7, 28), (8, 32), (9, 36)]
    words.append(encode_addiu(REG_SP, REG_SP, -48))
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    scan_start = len(words)
    for offset in range(max_bytes):
        words.extend([
            encode_lbu(REG_T9, source_register, offset),
            encode_sb(REG_T9, destination_register, offset),
        ])
        if offset < max_bytes - 1:
            words.append(0)  # BEQ terminator -> bounded restore
            words.append(NOP)
    words.append(encode_sb(0, destination_register, max_bytes - 1))
    words.extend(encode_lw(reg, REG_SP, off) for reg, off in state)
    words.extend([
        encode_addiu(REG_SP, REG_SP, 48),
        encode_lui(REG_T9, target >> 16),
        encode_ori(REG_T9, REG_T9, target & 0xFFFF),
        encode_jr(REG_T9),
        NOP,
    ])
    done_index = len(words) - 5
    for offset in range(max_bytes - 1):
        branch_index = scan_start + offset * 4 + 2
        words[branch_index] = encode_beq(
            REG_T9, 0, done_index - (branch_index + 1))
    return words


def _capacity_guard_words(base_vaddr: int, target: int,
                          argument_register: int,
                          max_offset: int) -> list[int]:
    """Build a read-only, state-preserving capacity guard."""
    state = [(REG_RA, 0), (REG_GP, 4), (2, 8), (3, 12),
             (4, 16), (5, 20), (6, 24), (7, 28)]
    words = [encode_addiu(REG_SP, REG_SP, -40)]
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    scan_start = len(words)
    for _offset in range(max_offset):
        words.append(encode_lbu(REG_T9, argument_register, _offset))
        words.append(0)  # branch placeholder

    # No terminator was found inside the authorized capacity.  Restore the
    # caller state and skip the capacity-limited target.
    overflow_index = len(words)
    words.extend([
        encode_lw(reg, REG_SP, off) for reg, off in state
    ])
    words.extend([
        encode_addiu(REG_SP, REG_SP, 40),
        INSTRUCTION_JR_RA,
        NOP,
    ])

    # A terminator was found inside the authorized capacity.  Restore the
    # caller state and tail-jump to the original target.
    bounded_index = len(words)
    words.extend([
        encode_lw(reg, REG_SP, off) for reg, off in state
    ])
    words.extend([
        encode_addiu(REG_SP, REG_SP, 40),
        encode_j(base_vaddr, target),
        NOP,
    ])
    for index in range(max_offset):
        branch_index = scan_start + index * 2 + 1
        words[branch_index] = encode_beq(
            REG_T9, 0, bounded_index - (branch_index + 1))
    assert overflow_index == scan_start + max_offset * 2
    assert bounded_index == overflow_index + len(state) + 3
    return words


def _split_capacity_guard_words(base_vaddr: int, target: int,
                                replay_words: list[int],
                                argument_register: int,
                                max_offset: int) -> list[int]:
    """Build a split-JALR capacity guard after replaying the argument tail."""
    words = list(replay_words)
    state = [(REG_RA, 0), (REG_GP, 4), (2, 8), (3, 12),
             (4, 16), (5, 20), (6, 24), (7, 28)]
    words.append(encode_addiu(REG_SP, REG_SP, -40))
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    scan_start = len(words)
    for _offset in range(max_offset):
        words.append(encode_lbu(REG_T9, argument_register, _offset))
        words.append(0)  # branch placeholder

    overflow_index = len(words)
    words.extend([
        encode_lw(reg, REG_SP, off) for reg, off in state
    ])
    words.extend([
        encode_addiu(REG_SP, REG_SP, 40),
        INSTRUCTION_JR_RA,
        NOP,
    ])

    bounded_index = len(words)
    words.extend([
        encode_lw(reg, REG_SP, off) for reg, off in state
    ])
    words.extend([
        encode_addiu(REG_SP, REG_SP, 40),
        encode_lui(REG_T9, target >> 16),
        encode_ori(REG_T9, REG_T9, target & 0xFFFF),
        encode_jr(REG_T9),
        NOP,
    ])
    for index in range(max_offset):
        branch_index = scan_start + index * 2 + 1
        words[branch_index] = encode_beq(
            REG_T9, 0, bounded_index - (branch_index + 1))
    assert overflow_index == scan_start + max_offset * 2
    assert bounded_index == overflow_index + len(state) + 3
    return words


def encode_addiu(rt: int, rs: int, immediate: int) -> int:
    return (OPCODE_ADDIU << 26) | (rs << 21) | (rt << 16) | (
        immediate & 0xFFFF)


def _is_lw_t9_from_gp(word: int) -> bool:
    return ((word >> 26) == OPCODE_LW
            and ((word >> 21) & 0x1F) == REG_GP
            and ((word >> 16) & 0x1F) == REG_T9)


def _is_jalr_t9(word: int) -> bool:
    return (word >> 26) == OPCODE_SPECIAL and word == encode_jalr(REG_T9)


def _writes_t9(word: int) -> bool:
    """Conservative destination check for common MIPS I instruction forms."""
    opcode = word >> 26
    if opcode == OPCODE_LW:
        return ((word >> 16) & 0x1F) == REG_T9
    if opcode == OPCODE_LUI:
        return ((word >> 16) & 0x1F) == REG_T9
    if opcode in {OPCODE_ORI, OPCODE_ADDIU}:
        return ((word >> 16) & 0x1F) == REG_T9
    if opcode == OPCODE_SPECIAL:
        funct = word & 0x3F
        if funct in {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:  # add/sub/logic/slt
            return ((word >> 11) & 0x1F) == REG_T9
        if funct == FUNCT_JALR:
            return ((word >> 11) & 0x1F) == REG_T9
    return False


def _writes_ra(word: int) -> bool:
    """Conservative $ra destination check for the replayable tail subset."""
    opcode = word >> 26
    if opcode in {OPCODE_ORI, OPCODE_ADDIU, OPCODE_LUI}:
        return ((word >> 16) & 0x1F) == 31
    if opcode == OPCODE_SPECIAL and (word & 0x3F) == FUNCT_JALR:
        return ((word >> 11) & 0x1F) == 31
    return False


def _writes_gp(word: int) -> bool:
    opcode = word >> 26
    if opcode in {OPCODE_ORI, OPCODE_ADDIU, OPCODE_LUI, OPCODE_LW}:
        return ((word >> 16) & 0x1F) == REG_GP
    if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
        return ((word >> 11) & 0x1F) == REG_GP
    return False


def _writes_sp(word: int) -> bool:
    opcode = word >> 26
    if opcode in {OPCODE_ORI, OPCODE_ADDIU, OPCODE_LUI, OPCODE_LW}:
        return ((word >> 16) & 0x1F) == REG_SP
    if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
        return ((word >> 11) & 0x1F) == REG_SP
    return False


def _writes_register(word: int, register: int) -> bool:
    opcode = word >> 26
    if opcode in {OPCODE_ORI, OPCODE_ADDIU, OPCODE_LUI, OPCODE_LW}:
        return ((word >> 16) & 0x1F) == register
    if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
        return ((word >> 11) & 0x1F) == register
    return False


def _is_safe_split_tail_word(word: int) -> bool:
    """Allow only non-control-flow words that preserve call control state.

    The two words immediately before jalr are overwritten by the redirect and
    replayed verbatim at wrapper entry.  Branches/jumps cannot be relocated,
    and clobbering $t9/$ra/$gp/$sp would invalidate the call/return contract.
    Other writes may be intentional argument or temporary setup and are
    declared by the generated trampoline proof.
    """
    if word == NOP:
        return True
    if (_writes_t9(word) or _writes_ra(word) or _writes_gp(word)
            or _writes_sp(word) or _writes_register(word, REG_V0)
            or _writes_register(word, REG_V1)):
        return False
    opcode = word >> 26
    if opcode in {0x02, 0x03, 0x04, 0x05, 0x06, 0x07}:  # j/jal/branches
        return False
    if opcode == 0x01:  # REGIMM branches/traps
        return False
    if opcode in {0x10, 0x11, 0x12, 0x13, 0x1C}:  # COP0-COP3/special2
        return False
    if opcode == OPCODE_SPECIAL:
        funct = word & 0x3F
        if funct in {0x08, 0x09, 0x0C, 0x0D, 0x0F}:  # jr/jalr/syscall/break/sync
            return False
    return True


def _split_replay_writes(replay_words: list[int]) -> set[int]:
    """Return architectural writes made by a verbatim split-gap replay."""
    if not replay_words:
        return set()
    proof = validate_trampoline_code(
        b"".join(word_to_bytes(word) for word in replay_words), 4)
    writes = set(proof["writes"])
    if writes & {REG_T9, REG_RA, REG_GP, REG_SP}:
        raise ValueError("split gap replay writes call control state")
    return writes


def _is_safe_split_delay_word(word: int) -> bool:
    """Allow a relocated delay slot only when wrapper state remains valid.

    Unlike the two replayed gap words, the delay slot may intentionally set an
    argument register (for example, ``move $a1, $s0``).  It is replayed before
    the wrapper prologue so the C decision function sees the original o32
    arguments.  Control flow and writes to $gp/$sp/$ra/$t9 remain unsupported.
    """
    if word == NOP:
        return True
    if (_writes_t9(word) or _writes_ra(word) or _writes_gp(word)
            or _writes_sp(word)):
        return False
    return _is_safe_split_tail_word(word)


def word_to_bytes(word: int, byte_order: str = ">") -> bytes:
    return struct.pack(byte_order + "I", word & 0xFFFFFFFF)


def bytes_to_word(data: bytes) -> int:
    return struct.unpack(">I", data)[0]


class Mips32Backend:
    """Capability and dispatch boundary for one MIPS32/o32 byte order."""

    name: str
    elf_machine = "MIPS"
    elf_class = "ELF32"
    endianness: str
    abi = "o32"
    compiler_target: str
    compiler_flags: tuple[str, ...]
    byte_order: str
    call_sequence = "lw $t9; nop; jalr $t9; delay"
    split_call_sequence = "lw $t9; replayable gaps; jalr $t9; delay"
    direct_call_sequence = "jal target; delay"
    redirect_sequence = "lui/ori/jalr/original delay"
    split_redirect_sequence = "replay tail gaps; wrapper; lui/ori/jalr at tail"
    direct_redirect_sequence = "direct JAL immediate target replacement"
    call_sequence_span = CALL_SEQUENCE_SPAN

    def __init__(self, *, name: str, endianness: str, compiler_target: str,
                 compiler_flags: tuple[str, ...], byte_order: str):
        self.name = name
        self.endianness = endianness
        self.compiler_target = compiler_target
        self.compiler_flags = compiler_flags
        self.byte_order = byte_order

    def capability_report(self) -> dict:
        return {
            "schema": "architecture-capability-v1",
            "architecture": self.name,
            "elf": {
                "machine": self.elf_machine,
                "class": self.elf_class,
                "endianness": self.endianness,
                "abi": self.abi,
            },
            "repair": {
                "call_sequences": [
                    self.call_sequence,
                    self.split_call_sequence,
                    self.direct_call_sequence,
                ],
                "redirect_encoder": True,
                "redirect_sequence": self.redirect_sequence,
                "split_redirect_sequence": self.split_redirect_sequence,
                "direct_redirect_sequence": self.direct_redirect_sequence,
                "implant_region": True,
                "leaf_function_abi": True,
            },
            "compiler": {
                "target": self.compiler_target,
                "flags": list(self.compiler_flags),
            },
            "unsupported": [],
        }

    def analyze_elf(self, path: Path) -> ElfAnalysis:
        return ElfAnalysis(path, byte_order=self.byte_order)

    def register_patch_site(self, analysis: ElfAnalysis, address: int) -> dict:
        return analysis.indirect_call_at(address)

    def encode_redirect(self, site: dict, implant_address: int) -> bytes:
        """Encode a redirect from a registered call-site record."""
        if not isinstance(site, dict) or not isinstance(site.get("bytes_hex"), str):
            raise ValueError("patch site must contain bytes_hex")
        original = bytes.fromhex(site["bytes_hex"])
        sequence = site.get("sequence", "canonical_16_byte")
        if sequence == "canonical_16_byte":
            if len(original) != self.call_sequence_span:
                raise ValueError("patch site has the wrong call-sequence size")
            lw, gap, jalr, _ = struct.unpack(self.byte_order + "4I", original)
            if ((lw >> 26) != OPCODE_LW
                    or ((lw >> 21) & 0x1F) != REG_GP
                    or ((lw >> 16) & 0x1F) != REG_T9
                    or gap != NOP
                    or jalr != encode_jalr(REG_T9)):
                raise ValueError(
                    "patch site is not the supported MIPS32 call sequence")
        elif sequence == "split_t9_jalr":
            jalr_offset = int(site["jalr_vaddr"] - site["vaddr"])
            if len(original) < jalr_offset + 8 or jalr_offset < 4:
                raise ValueError("split patch site is malformed")
            lw = struct.unpack_from(self.byte_order + "I", original)[0]
            jalr = struct.unpack_from(
                self.byte_order + "I", original, jalr_offset)[0]
            if ((lw >> 26) != OPCODE_LW
                    or ((lw >> 21) & 0x1F) != REG_GP
                    or ((lw >> 16) & 0x1F) != REG_T9
                    or jalr != encode_jalr(REG_T9)):
                raise ValueError(
                    "patch site is not the supported MIPS32 split call")
        elif sequence == "direct_jal":
            if len(original) != 8:
                raise ValueError("direct JAL patch site has the wrong size")
            jal = struct.unpack_from(self.byte_order + "I", original)[0]
            site_vaddr = site.get("vaddr")
            original_target = site.get("target")
            if (jal >> 26 != OPCODE_JAL
                    or type(site_vaddr) is not int
                    or type(original_target) is not int):
                raise ValueError(
                    "patch site is not the supported direct MIPS32 JAL")
            decoded_target = ((site_vaddr + 4) & 0xF0000000) | (
                (jal & 0x03FFFFFF) << 2)
            if original_target != decoded_target:
                raise ValueError("direct JAL patch site target is stale")
            if (site.get("redirect_vaddr") != site_vaddr
                    or site.get("redirect_span") != 4):
                raise ValueError("direct JAL patch site has invalid geometry")
        else:
            raise ValueError("unknown MIPS32BE call sequence")
        if type(implant_address) is not int or implant_address <= 0 or implant_address % 4:
            raise ValueError("implant address must be a positive 4-byte-aligned address")
        if sequence == "split_t9_jalr":
            redirect_vaddr = site.get("redirect_vaddr")
            redirect_span = site.get("redirect_span")
            jalr_vaddr = site["jalr_vaddr"]
            if type(redirect_vaddr) is not int or type(redirect_span) is not int:
                raise ValueError("split patch site lacks redirect geometry")
            if redirect_span == 4:
                if redirect_vaddr != jalr_vaddr:
                    raise ValueError("four-byte split redirect must replace jalr")
                return word_to_bytes(
                    encode_jal(redirect_vaddr, implant_address),
                    self.byte_order)
            if (redirect_span != SPLIT_REDIRECT_SPAN
                    or redirect_vaddr != jalr_vaddr - 8):
                raise ValueError("split patch site has invalid redirect geometry")
        if sequence == "direct_jal":
            return word_to_bytes(
                encode_jal(int(site["vaddr"]), implant_address),
                self.byte_order)
        hi = (implant_address >> 16) & 0xFFFF
        lo = implant_address & 0xFFFF
        words = [encode_lui(REG_T9, hi), encode_ori(REG_T9, REG_T9, lo),
                 encode_jalr(REG_T9)]
        redirect = b"".join(
            word_to_bytes(word, self.byte_order) for word in words)
        return redirect + (original[12:16]
                           if sequence == "canonical_16_byte" else b"")

    def find_implant_region(self, analysis: ElfAnalysis, size: int) -> dict:
        return analysis.padding_region(size)

    def compile_repair(self, source: str, workdir: Path,
                       deadline: float | None = None) -> Path:
        # Compile execution remains in the firmware implant stage; the backend
        # owns its target and flags without duplicating subprocess handling.
        from ..firmware.implant import compile_repair_object
        return compile_repair_object(
            source, workdir, deadline=deadline, architecture=self.name)


class Mips32BigEndianBackend(Mips32Backend):
    def __init__(self) -> None:
        super().__init__(
            name=MIPS32BE,
            endianness="big",
            compiler_target="mips-linux-gnu",
            compiler_flags=("-march=mips32", "-mabi=32", "-EB", "-G0"),
            byte_order=">")


class Mips32LittleEndianBackend(Mips32Backend):
    def __init__(self) -> None:
        super().__init__(
            name=MIPS32LE,
            endianness="little",
            compiler_target="mipsel-linux-gnu",
            compiler_flags=("-march=mips32", "-mabi=32", "-EL", "-G0"),
            byte_order="<")


MIPS32BE_BACKEND = Mips32BigEndianBackend()
MIPS32LE_BACKEND = Mips32LittleEndianBackend()


def _sign_extend16(value: int) -> int:
    return value - 0x10000 if value >= 0x8000 else value


class ElfAnalysis:
    """Static view of one byte-order-specific ELF32 MIPS executable."""

    def __init__(self, path: Path, *, byte_order: str = ">"):
        self.path = Path(path)
        if byte_order not in {">", "<"}:
            raise ValueError("MIPS32 byte order must be '>' or '<'")
        self.byte_order = byte_order
        self.word_struct = struct.Struct(byte_order + "I")
        self.data = self.path.read_bytes()
        expected_ident = b"\x7fELF\x01" + (
            b"\x02" if byte_order == ">" else b"\x01")
        if self.data[:6] != expected_ident:
            raise ValueError("Target ELF32 byte order does not match backend")
        machine = self.data[19] if byte_order == ">" else self.data[18]
        if machine != 8:
            raise ValueError("Target must be MIPS (e_machine=8)")
        e_flags = self.word_struct.unpack(self.data[36:40])[0]
        if e_flags & EF_MIPS_MICROMIPS:
            raise ValueError("Target uses microMIPS; only MIPS32 o32 is supported")
        if e_flags & EF_MIPS_ABI_MASK != EF_MIPS_ABI_O32:
            raise ValueError("Target ABI is not o32; only MIPS32 o32 is supported")
        self.elf = ELFFile(open(self.path, "rb"))     # closed in close()
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        # Prefer full symbols with values; fall back to dynamic symbols.
        self.symbols = {}
        self.symbol_records: list[dict] = []
        seen_symbols: set[tuple] = set()
        for section in self.elf.iter_sections():
            if section.header["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM"):
                for symbol in section.iter_symbols():
                    if symbol.name and symbol["st_value"]:
                        self.symbols.setdefault(symbol.name, symbol["st_value"])
                        record = {
                            "name": symbol.name,
                            "value": symbol["st_value"],
                            "size": symbol["st_size"],
                            "type": symbol["st_info"]["type"],
                            "bind": symbol["st_info"]["bind"],
                        }
                        identity = tuple(record.values())
                        if identity not in seen_symbols:
                            seen_symbols.add(identity)
                            self.symbol_records.append(record)
        self.symbol_records.sort(key=lambda item: (item["value"], item["name"]))
        self._load_segments_cache: list[dict] | None = None
        self._elf_segments_cache: list | None = None
        self._indirect_calls_cache: dict[str, list[dict]] = {}
        self._dynsym_by_value_cache: dict[int, str] | None = None
        self._relocation_got_map_cache: dict[int, str] | None = None
        self._function_starts_cache: list[int] | None = None
        self._all_indirect_calls_cache: list[dict] | None = None
        self._branch_targets_cache: set[int] | None = None
        self._gp_base_offset_references_cache: dict[int, list[dict]] | None = None
        self._gp_slot_base_values_cache: set[int] | None = None
        self._gp_relative_addends_cache: list[dict] | None = None

    def close(self):
        self.elf.stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # -- segments ----------------------------------------------------------
    def _elf_segments(self) -> list:
        """Return pyelftools segment objects once per immutable ELF view."""
        if self._elf_segments_cache is None:
            self._elf_segments_cache = list(self.elf.iter_segments())
        return self._elf_segments_cache

    def load_segments(self) -> list[dict]:
        """All file-backed PT_LOAD mappings, without interpreting their use."""
        if self._load_segments_cache is not None:
            return self._load_segments_cache
        result = []
        for segment in self._elf_segments():
            header = segment.header
            if header["p_type"] == "PT_LOAD":
                result.append({"vaddr": header["p_vaddr"],
                               "filesz": header["p_filesz"],
                               "memsz": header["p_memsz"],
                               "offset": header["p_offset"],
                               "flags": header["p_flags"]})
        self._load_segments_cache = result
        return result

    def executable_segments(self) -> list[dict]:
        """PT_LOAD segments with execute permission."""
        return [segment for segment in self.load_segments()
                if segment["flags"] & 0x1]

    def _file_offset(self, vaddr: int) -> int | None:
        for segment in self.load_segments():
            base = segment["vaddr"]
            if base <= vaddr < base + segment["filesz"]:
                return segment["offset"] + (vaddr - base)
        return None

    def vaddr_to_offset(self, vaddr: int) -> int:
        offset = self._file_offset(vaddr)
        if offset is None:
            raise ValueError(f"vaddr {vaddr:#x} not backed by file bytes")
        return offset

    def bytes_at(self, vaddr: int, size: int) -> bytes:
        if type(size) is not int or size < 0:
            raise ValueError("byte range size must be a non-negative integer")
        for segment in self.load_segments():
            if segment["vaddr"] <= vaddr and vaddr + size <= \
                    segment["vaddr"] + segment["filesz"]:
                offset = segment["offset"] + vaddr - segment["vaddr"]
                if offset + size <= len(self.data):
                    return self.data[offset:offset + size]
        raise ValueError("Requested range is not entirely file-backed in one LOAD segment")

    def read_word(self, vaddr: int) -> int | None:
        try:
            data = self.bytes_at(vaddr, 4)
        except ValueError:
            return None
        return self.word_struct.unpack(data)[0]

    def symbol(self, name: str) -> int | None:
        return self.symbols.get(name)

    def matching_symbols(self, contains: str = "") -> list[dict]:
        """Return symbols matching model-provided text in stable address order."""
        return [dict(record) for record in self.symbol_records
                if contains in record["name"]]

    def ascii_matches(self, text: str) -> list[int]:
        """Virtual addresses of exact ASCII text in file-backed LOAD segments."""
        needle = text.encode("ascii")
        matches: list[int] = []
        for segment in self.load_segments():
            start = segment["offset"]
            end = min(start + segment["filesz"], len(self.data))
            cursor = start
            while True:
                found = self.data.find(needle, cursor, end)
                if found < 0:
                    break
                matches.append(segment["vaddr"] + found - start)
                cursor = found + 1
        return matches

    def relocations(self) -> list[dict]:
        result = []
        for section in self.elf.iter_sections():
            if isinstance(section, RelocationSection):
                for rel in section.iter_relocations():
                    result.append({"offset": rel["r_offset"],
                                   "type": rel["r_info_type"]})
        return result

    # -- $gp / GOT ---------------------------------------------------------
    def _gp_value(self) -> int:
        if "_gp" in self.symbols:
            return self.symbols["_gp"]
        # .reginfo ri_gp_value: authoritative for o32 executables.
        reginfo = self.sections.get(".reginfo")
        if reginfo is not None and reginfo["sh_size"] >= 24:
            offset = reginfo["sh_offset"] + 20
            value = self.word_struct.unpack(self.data[offset:offset + 4])[0]
            if value:
                return value
        if "_GLOBAL_OFFSET_TABLE_" in self.symbols:
            return self.symbols["_GLOBAL_OFFSET_TABLE_"]
        # o32 linker convention: _gp = .got start + 0x7ff0 (mid-GOT, so
        # %call16 offsets stay positive 16-bit). Derive from the .got or
        # DT_PLTGOT when no _gp symbol exists (lld-built binaries).
        got = self.sections.get(".got")
        if got is not None and got["sh_addr"]:
            return got["sh_addr"] + 0x7FF0
        for segment in self._elf_segments():
            if segment.header["p_type"] == "PT_DYNAMIC":
                for tag in segment.iter_tags():
                    if tag.entry.d_tag == "DT_PLTGOT" and tag.entry.d_val:
                        return tag.entry.d_val + 0x7FF0
        raise ValueError("Cannot locate $gp base for GOT addressing")

    def _dynsym_by_value(self) -> dict[int, str]:
        if self._dynsym_by_value_cache is not None:
            return self._dynsym_by_value_cache
        mapping: dict[int, str] = {}
        for section in self.elf.iter_sections():
            # Both .dynsym and .symtab: lld-built executables keep locally
            # defined callees only in .symtab, while .MIPS.stubs-style
            # firmware (real DIR-825 httpd) stores the stub address in the
            # st_value of an UNDEF dynsym entry -- both must map.
            if section.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for symbol in section.iter_symbols():
                    if symbol.name and symbol["st_value"]:
                        mapping.setdefault(symbol["st_value"], symbol.name)
        self._dynsym_by_value_cache = mapping
        return mapping

    def _relocation_got_map(self) -> dict[int, str]:
        if self._relocation_got_map_cache is not None:
            return self._relocation_got_map_cache
        got_map: dict[int, str] = {}
        for section in self.elf.iter_sections():
            if isinstance(section, RelocationSection):
                table = self.elf.get_section(section.header["sh_link"])
                for rel in section.iter_relocations():
                    got_map[rel["r_offset"]] = table.get_symbol(
                        rel["r_info_sym"]).name
        self._relocation_got_map_cache = got_map
        return got_map

    def direct_call_at(self, vaddr: int) -> dict:
        """Validate and describe one model-selected direct JAL site."""
        if type(vaddr) is not int or vaddr <= 0 or vaddr % 4:
            raise ValueError("patch site must be a positive 4-byte-aligned address")
        executable = self.executable_segments()
        home = next((segment for segment in executable
                     if segment["vaddr"] <= vaddr
                     and vaddr + 8 <= segment["vaddr"] + segment["filesz"]),
                    None)
        if home is None:
            raise ValueError(
                "direct JAL and its delay slot are not both file-backed "
                "executable instructions")
        original = self.bytes_at(vaddr, 8)
        jal, delay = struct.unpack(self.byte_order + "2I", original)
        if jal >> 26 != OPCODE_JAL:
            raise ValueError("patch site is not a direct JAL instruction")
        target = ((vaddr + 4) & 0xF0000000) | ((jal & 0x03FFFFFF) << 2)
        target_segment = next((segment for segment in executable
                               if segment["vaddr"] <= target
                               and target + 4 <= segment["vaddr"]
                               + segment["filesz"]), None)
        target_function = self.containing_function(target)
        if (target_segment is None or target_function is None
                or not target_function["start"] <= target < target_function["end"]):
            raise ValueError(
                "direct JAL target is not a recoverable executable function")
        if ((vaddr + 4) & 0xF0000000) != (target & 0xF0000000):
            raise ValueError(
                "direct JAL target is outside the source 256MiB region")
        callee = self._dynsym_by_value().get(target)
        return {
            "vaddr": vaddr,
            "site_hex": original[:4].hex(),
            "bytes_hex": original.hex(),
            "sequence": "direct_jal",
            "kind": "direct_jal",
            "redirectable": True,
            "redirect_vaddr": vaddr,
            "redirect_span": 4,
            "target": target,
            "target_hex": f"0x{target:08x}",
            "callee": callee,
            "delay_slot_hex": word_to_bytes(delay, self.byte_order).hex(),
            "replayed_gap_hex": "",
            "replayed_delay_hex": (word_to_bytes(delay, self.byte_order).hex()
                                   if _is_safe_split_delay_word(delay) else ""),
            "preserved_delay_hex": word_to_bytes(delay, self.byte_order).hex(),
        }

    def indirect_calls(self, contains: str) -> list[dict]:
        """Resolved indirect calls matching model-provided text.

        This is a neutral index, not a vulnerability candidate scan: callers
        choose the text and receive matching resolved callees in address order.
        Canonical 16-byte sites are redirectable; split load/call sequences are
        evidence only and are explicitly marked non-redirectable.
        """
        if self._all_indirect_calls_cache is None:
            self._all_indirect_calls_cache = self._scan_indirect_calls()
        return [site for site in self._all_indirect_calls_cache
                if contains in site["callee"]]

    def indirect_call_at(self, vaddr: int) -> dict:
        """Validate and describe one model-selected redirectable call site."""
        if type(vaddr) is not int or vaddr <= 0 or vaddr % 4:
            raise ValueError("patch site must be a positive 4-byte-aligned address")
        word = self.read_word(vaddr)
        if word is not None and word >> 26 == OPCODE_JAL:
            return self.direct_call_at(vaddr)
        home = [segment for segment in self.executable_segments()
                if segment["vaddr"] <= vaddr
                and vaddr + CALL_SEQUENCE_SPAN <=
                segment["vaddr"] + segment["filesz"]]
        if not home:
            raise ValueError("patch site is not a 16-byte file-backed executable range")
        original = self.bytes_at(vaddr, CALL_SEQUENCE_SPAN)
        lw, gap, jalr, delay = struct.unpack(self.byte_order + "4I", original)
        if (lw >> 26) != OPCODE_LW \
                or ((lw >> 21) & 0x1F) != REG_GP \
                or ((lw >> 16) & 0x1F) != REG_T9:
            raise ValueError(
                "patch site must be the initial lw $t9,off($gp) instruction "
                "of the 16-byte sequence (use the function_calls entry vaddr; "
                "do not submit the jalr or delay slot)")
        matching = next((
            item for item in self.indirect_calls("")
            if item["vaddr"] == vaddr), None)
        if matching is not None and matching["sequence"] == "split_t9_jalr":
            jalr_vaddr = matching["jalr_vaddr"]
            if matching["gap_instruction_count"] in {0, 1}:
                # Zero gaps are lw/jalr.  One non-NOP gap is argument setup
                # before jalr; it stays in place and only jalr is redirected.
                delay_word = self.read_word(matching["jalr_vaddr"] + 4)
                blocker = self._one_word_redirect_blocker(
                    matching["jalr_vaddr"])
                if blocker is not None:
                    raise ValueError(
                        "one-word call delay slot is a direct branch target")
                if delay_word is None or not _is_safe_split_delay_word(
                        delay_word):
                    raise ValueError(
                        "split call delay slot is not safely preservable")
                record = dict(matching)
                record.update({
                    "redirectable": True,
                    "redirect_vaddr": matching["jalr_vaddr"],
                    "redirect_span": 4,
                    "replayed_gap_hex": "",
                    "replayed_delay_hex": "",
                    "preserved_delay_hex": word_to_bytes(
                        delay_word, self.byte_order).hex(),
                })
                return record
            blocker = self._split_redirect_blocker(jalr_vaddr)
            if blocker is not None:
                raise ValueError(
                    "split call redirect window contains a direct branch "
                    "target; this sequence is evidence only")
            if matching["gap_instruction_count"] < 2:
                raise ValueError(
                    "split call has fewer than two replayable gap words")
            tail_words = [self.read_word(jalr_vaddr - 8),
                          self.read_word(jalr_vaddr - 4)]
            if any(word is None or not _is_safe_split_tail_word(word)
                   for word in tail_words):
                raise ValueError(
                    "split call tail contains an unsafe control-flow or "
                    "call-register write")
            delay_word = self.read_word(matching["jalr_vaddr"] + 4)
            if delay_word is None or not _is_safe_split_delay_word(delay_word):
                raise ValueError(
                    "split call delay slot is not safely replayable by the "
                    "wrapper trampoline")
            record = dict(matching)
            record.update({
                "redirectable": True,
                "redirect_vaddr": jalr_vaddr - 8,
                "redirect_span": SPLIT_REDIRECT_SPAN,
                "replayed_gap_hex": b"".join(
                    word_to_bytes(word, self.byte_order)
                    for word in tail_words).hex(),
                    "replayed_delay_hex": "",
                    "preserved_delay_hex": word_to_bytes(
                        delay_word, self.byte_order).hex(),
            })
            return record
        if gap != NOP:
            raise ValueError("patch site has no nop between lw and jalr")
        if jalr != encode_jalr(REG_T9):
            raise ValueError("patch site does not contain canonical jalr $t9")

        gp = self._gp_value()
        got_vaddr = gp + _sign_extend16(lw & 0xFFFF)
        callee = self._relocation_got_map().get(got_vaddr)
        slot_value = self.read_word(got_vaddr)
        if callee is None and slot_value is not None:
            callee = self._dynsym_by_value().get(slot_value)
        blocker = self._split_redirect_blocker(vaddr + 8)
        if blocker is not None:
            raise ValueError(
                "canonical call redirect window contains a direct branch "
                "target after its first word")
        position_independent = self.elf.header["e_type"] == "ET_DYN"
        return {"vaddr": vaddr, "bytes_hex": original.hex(),
                "sequence": "canonical_16_byte",
                "redirectable": True,
                "redirect_vaddr": vaddr,
                "redirect_span": 8 if position_independent else CALL_SEQUENCE_SPAN,
                "got_vaddr": got_vaddr,
                "got_value": slot_value,
                "callee": callee,
                "delay_slot_hex": word_to_bytes(delay, self.byte_order).hex(),
                "position_independent": position_independent,
                "replayed_gap_hex": "",
                "replayed_delay_hex": (
                    word_to_bytes(delay, self.byte_order).hex()
                    if _is_safe_split_delay_word(delay) else ""),
                "preserved_delay_hex": word_to_bytes(
                    delay, self.byte_order).hex(),
                }


    def _scan_indirect_calls(self) -> list[dict]:
        """Index canonical and conservative split PLT call sequences."""
        gp = self._gp_value()
        reloc_map = self._relocation_got_map()
        value_map = self._dynsym_by_value()
        sites: list[dict] = []
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = segment["vaddr"] + segment["filesz"]
            for vaddr in range(start, end - 4, 4):
                lw = self.read_word(vaddr)
                if not _is_lw_t9_from_gp(lw):
                    continue
                got_vaddr = gp + _sign_extend16(lw & 0xFFFF)
                callee = reloc_map.get(got_vaddr)
                if callee is None:
                    slot_value = self.read_word(got_vaddr)
                    if slot_value is not None:
                        callee = value_map.get(slot_value)
                if callee is None:
                    continue
                got_value = self.read_word(got_vaddr)
                jalr_vaddr = None
                for cursor in range(
                        vaddr + 4,
                        min(end, vaddr + 4 * (MAX_SPLIT_CALL_DISTANCE + 1)),
                        4):
                    word = self.read_word(cursor)
                    if word == NOP:
                        continue
                    if _is_jalr_t9(word):
                        jalr_vaddr = cursor
                        break
                    if _writes_t9(word):
                        break
                if jalr_vaddr is None:
                    continue
                gap_words = (jalr_vaddr - vaddr - 4) // 4
                if gap_words == 1:
                    original = self.bytes_at(vaddr, CALL_SEQUENCE_SPAN)
                    lw2, gap, jalr, delay = struct.unpack(
                        self.byte_order + "4I", original)
                    if _is_lw_t9_from_gp(lw2) and gap == NOP \
                            and _is_jalr_t9(jalr):
                        blocker = self._split_redirect_blocker(vaddr + 8)
                        sites.append({
                            "vaddr": vaddr, "callee": callee,
                            "got_vaddr": got_vaddr,
                            "got_value": got_value,
                            "bytes_hex": original.hex(),
                            "delay_slot_hex": word_to_bytes(
                                delay, self.byte_order).hex(),
                            "sequence": "canonical_16_byte",
                            "redirectable": blocker is None,
                            **({"redirect_blocker": blocker}
                               if blocker is not None else {}),
                        })
                        continue
                delay = self.read_word(jalr_vaddr + 4)
                if gap_words in {0, 1}:
                    # A non-NOP one-word gap is argument setup before the
                    # call, not a replayable tail.  Preserve it in place and
                    # replace only jalr with a direct JAL to the wrapper.
                    tail_words = []
                    redirectable = delay is not None \
                        and _is_safe_split_delay_word(delay)
                    redirect_blocker = (
                        self._one_word_redirect_blocker(jalr_vaddr)
                        if redirectable else None)
                    redirect_vaddr = jalr_vaddr
                    redirect_span = 4
                else:
                    tail_words = [self.read_word(jalr_vaddr - 8),
                                  self.read_word(jalr_vaddr - 4)]
                    redirectable = bool(tail_words) and all(
                        word is not None and _is_safe_split_tail_word(word)
                        for word in tail_words)
                    redirect_blocker = (
                        self._split_redirect_blocker(jalr_vaddr)
                        if redirectable else None)
                    redirect_vaddr = jalr_vaddr - 8
                    redirect_span = SPLIT_REDIRECT_SPAN
                redirectable = redirectable and delay is not None \
                    and _is_safe_split_delay_word(delay)
                redirectable = redirectable and redirect_blocker is None
                sites.append({
                    "vaddr": vaddr, "callee": callee,
                    "got_vaddr": got_vaddr,
                    "got_value": got_value,
                    "bytes_hex": self.bytes_at(
                        vaddr, jalr_vaddr + 8 - vaddr).hex(),
                    "delay_slot_hex": (word_to_bytes(
                        delay, self.byte_order).hex()
                                       if delay is not None else None),
                    "sequence": "split_t9_jalr",
                    "redirectable": redirectable,
                    **({"redirect_vaddr": redirect_vaddr,
                        "redirect_span": redirect_span,
                        "replayed_gap_hex": b"".join(
                            word_to_bytes(word, self.byte_order)
                            for word in tail_words).hex(),
                        "replayed_delay_hex": "",
                        "preserved_delay_hex": word_to_bytes(
                            delay, self.byte_order).hex()}
                       if redirectable else {}),
                    **({"redirect_blocker": redirect_blocker}
                       if redirect_blocker is not None else {}),
                    "gap_instruction_count": gap_words,
                    "jalr_vaddr": jalr_vaddr,
                })
        return sorted(sites, key=lambda item: item["vaddr"])

    def _split_redirect_blocker(self, jalr_vaddr: int) -> dict | None:
        """Reject redirected windows that still receive a direct branch."""
        targets = self._branch_targets()
        for offset in (0, 4, -4):
            target = jalr_vaddr + offset
            if target in targets:
                return {
                    "kind": "branch_target_in_redirect_window",
                    "target": target,
                    "target_hex": f"0x{target:08x}",
                }
        return None

    def _one_word_redirect_blocker(self, jalr_vaddr: int) -> dict | None:
        """Only the replaced word is protected; its delay slot is preserved.

        A direct branch to the preserved delay slot follows the original
        bypass path and does not enter the redirected call.
        """
        if jalr_vaddr in self._branch_targets():
            return {
                "kind": "branch_target_in_redirect_window",
                "target": jalr_vaddr,
                "target_hex": f"0x{jalr_vaddr:08x}",
            }
        return None

    def _branch_targets(self) -> set[int]:
        if self._branch_targets_cache is not None:
            return self._branch_targets_cache
        targets: set[int] = set()
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = segment["vaddr"] + segment["filesz"]
            for vaddr in range(start, end - 3, 4):
                word = self.read_word(vaddr)
                if word is None:
                    continue
                opcode = word >> 26
                if opcode in {0x02, 0x03}:
                    targets.add(((vaddr + 4) & 0xF0000000)
                                | ((word & 0x03FFFFFF) << 2))
                elif opcode in {0x01, 0x04, 0x05, 0x06, 0x07}:
                    offset = _sign_extend16(word & 0xFFFF) << 2
                    targets.add((vaddr + 4 + offset) & 0xFFFFFFFF)
        self._branch_targets_cache = targets
        return targets

    def direct_callers(self, target: int) -> list[dict]:
        """Direct MIPS JAL sites targeting a model-provided address."""
        if type(target) is not int or target <= 0 or target % 4:
            raise ValueError("target must be a positive 4-byte-aligned address")
        callers = []
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = start + segment["filesz"]
            for site in range(start, end - 7, 4):
                word = self.read_word(site)
                if word is None or word >> 26 != 0x03:  # JAL
                    continue
                resolved = ((site + 4) & 0xF0000000) \
                    | ((word & 0x03FFFFFF) << 2)
                if resolved == target:
                    callers.append({
                        "vaddr": site, "target": target,
                        "bytes_hex": self.bytes_at(site, 8).hex(),
                    })
        return callers

    def _pic_gp_prologue(self, vaddr: int) -> tuple[int, int, int] | None:
        """Return ``(high, signed_low, addu_vaddr)`` for a PIC $gp setup."""
        first = self.read_word(vaddr)
        if first is None or (first >> 26) != OPCODE_LUI \
                or ((first >> 16) & 0x1F) != REG_GP:
            return None
        for low_vaddr in range(vaddr + 4, vaddr + 20, 4):
            low = self.read_word(low_vaddr)
            if low is None or (low >> 26) != OPCODE_ADDIU \
                    or ((low >> 21) & 0x1F) != REG_GP \
                    or ((low >> 16) & 0x1F) != REG_GP:
                continue
            for addu_vaddr in range(low_vaddr + 4, low_vaddr + 20, 4):
                addu = self.read_word(addu_vaddr)
                if addu is None or (addu >> 26) != OPCODE_SPECIAL \
                        or (addu & 0x3F) != FUNCT_ADDU \
                        or ((addu >> 21) & 0x1F) != REG_GP \
                        or ((addu >> 16) & 0x1F) != REG_T9 \
                        or ((addu >> 11) & 0x1F) != REG_GP:
                    continue
                return ((first & 0xFFFF) << 16, _sign_extend16(low & 0xFFFF),
                        addu_vaddr)
            return None
        return None

    def _gp_base_offset_references(self) -> dict[int, list[dict]]:
        """Index MIPS PIC references formed as a GOT base plus an addend.

		Stripped PIC firmware frequently omits exact function/string words.
		Instead, code loads a base such as ``0x410000`` from a local-$gp slot
		and materializes ``base + addend``.  Each PIC prologue defines its own
		$gp from the incoming $t9 address, so using the ELF-wide _gp value
		would miss these references.
		"""
        if self._gp_base_offset_references_cache is not None:
            return self._gp_base_offset_references_cache
        result: dict[int, list[dict]] = {}
        base_values: set[int] = set()
        relative_addends: list[dict] = []
        pic_regions: list[tuple[int, int, int]] = []

        def writes_register(word: int, register: int) -> bool:
            opcode = word >> 26
            if opcode in {OPCODE_LUI, OPCODE_ORI, OPCODE_ADDIU,
                          OPCODE_LW}:
                return ((word >> 16) & 0x1F) == register
            if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
                    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
                return ((word >> 11) & 0x1F) == register
            return False

        def control_flow(word: int) -> bool:
            opcode = word >> 26
            if opcode in {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                          0x10, 0x11, 0x12, 0x13, 0x1C}:
                return True
            return opcode == OPCODE_SPECIAL and (word & 0x3F) in {
                0x08, 0x09, 0x0C, 0x0D, 0x0F}

        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = segment["vaddr"] + segment["filesz"]
            starts = sorted(self._function_start_candidates())
            for prologue_vaddr, first_word in self._iter_words(start, end):
                if (first_word >> 26) != OPCODE_LUI \
                        or ((first_word >> 16) & 0x1F) != REG_GP:
                    continue
                prologue = self._pic_gp_prologue(prologue_vaddr)
                if prologue is None:
                    continue
                high, low, addu_vaddr = prologue
                local_gp = (high + low + prologue_vaddr) & 0xFFFFFFFF
                start_index = bisect.bisect_right(starts, prologue_vaddr)
                region_end = (starts[start_index]
                              if start_index < len(starts) else end)
                pic_regions.append((prologue_vaddr, addu_vaddr, region_end))
                for lw_vaddr in range(addu_vaddr + 4, region_end - 3, 4):
                    lw = self.read_word(lw_vaddr)
                    slot_value = None
                    slot_vaddr = None
                    if lw is not None and (lw >> 26) == OPCODE_LW \
                            and ((lw >> 21) & 0x1F) == REG_GP:
                        slot_vaddr = (local_gp +
                                      _sign_extend16(lw & 0xFFFF)) & 0xFFFFFFFF
                        slot_value = self.read_word(slot_vaddr)
                        if slot_value is not None:
                            # Second-level inference is only for page bases
                            # passed between PIC handlers.  Arbitrary GOT
                            # entries would turn every addiu into a weak
                            # reference and flood handler coverage.
                            if slot_value % 0x1000 == 0:
                                base_values.add(slot_value)
                    register = (lw >> 16) & 0x1F if lw is not None else 0
                    if register == 0:
                        continue
                    for offset_vaddr in range(
                            lw_vaddr + 4,
                            min(region_end,
                                lw_vaddr + 4 * (MAX_GP_BASE_OFFSET_DISTANCE + 1)),
                            4):
                        word = self.read_word(offset_vaddr)
                        if word is None or control_flow(word):
                            break
                        if writes_register(word, register):
                            if not ((word >> 26) == OPCODE_ADDIU
                                    and ((word >> 21) & 0x1F) == register
                                    and ((word >> 16) & 0x1F) == register):
                                break
                            addend = _sign_extend16(word & 0xFFFF)
                            target = (slot_value + addend) & 0xFFFFFFFF \
                                if slot_value is not None else None
                            if target is not None:
                                result.setdefault(target, []).append({
                                    "kind": "gp_base_offset",
                                    "vaddr": lw_vaddr,
                                    "offset_vaddr": offset_vaddr,
                                    "prologue_vaddr": prologue_vaddr,
                                    "register": register,
                                    "gp_vaddr": slot_vaddr,
                                    "base_value": slot_value,
                                    "addend": addend,
                                    "bytes_hex": self.bytes_at(
                                        lw_vaddr,
                                        offset_vaddr + 4 - lw_vaddr).hex(),
                                })
                            break

            for prologue_vaddr, addu_vaddr, region_end in pic_regions:
                for address, word in self._iter_words(
                        addu_vaddr + 4, region_end):
                    if (word >> 26) != OPCODE_ADDIU \
                            or ((word >> 21) & 0x1F) == 0 \
                            or ((word >> 16) & 0x1F) == 0:
                        continue
                    relative_addends.append({
                        "vaddr": address,
                        "prologue_vaddr": prologue_vaddr,
                        "register": (word >> 16) & 0x1F,
                        "source_register": (word >> 21) & 0x1F,
                        "addend": _sign_extend16(word & 0xFFFF),
                    })
        self._gp_base_offset_references_cache = result
        self._gp_slot_base_values_cache = base_values
        self._gp_relative_addends_cache = relative_addends
        return result

    def _gp_base_addend_references(self, address: int) -> list[dict]:
        """Resolve addresses formed from GP-observed bases plus local addends.

		Some PIC handlers receive a base pointer from their caller, preserve it
		in a saved register, and later add a page-relative offset.  The exact
		producer is not claimed here; the base must independently be a value
		loaded from some local-$gp slot.
		"""
        exact = self._gp_base_offset_references()
        exact_sites = {item.get("offset_vaddr")
                       for references in exact.values()
                       for item in references}
        bases = self._gp_slot_base_values_cache or set()
        references = []
        for item in self._gp_relative_addends_cache or []:
            base = (address - item["addend"]) & 0xFFFFFFFF
            if base not in bases or item["vaddr"] in exact_sites:
                continue
            references.append({
                "kind": "gp_base_addend",
                "vaddr": item["vaddr"],
                "offset_vaddr": item["vaddr"],
                "prologue_vaddr": item["prologue_vaddr"],
                "register": item["register"],
                "source_register": item["source_register"],
                "base_value": base,
                "addend": item["addend"],
                "base_provenance": "observed_local_gp_slot",
            })
        return references

    def data_references(self, address: int) -> list[dict]:
        """Find bounded static ways code can materialize an exact address.

        Firmware commonly builds a virtual address with ``lui`` plus either
        ``ori`` or ``addiu``.  Some firmware instead stores the address in a
        pointer table.  Stripped PIC code can also load a base from a local
        $gp slot and add a signed offset.  All are evidence references, not
        claims about how the value is used.
        """
        if type(address) is not int or address <= 0:
            raise ValueError("data reference target must be a positive address")
        references: list[dict] = []
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = start + segment["filesz"]
            words = [(vaddr, word) for vaddr, word in self._iter_words(start, end)
                     if (word >> 26) == OPCODE_LUI]
            for lui_vaddr, lui_word in words:
                register = (lui_word >> 16) & 0x1F
                high = lui_word & 0xFFFF
                cursor = lui_vaddr + 4
                for distance in range(1, MAX_LITERAL_PAIR_DISTANCE + 1):
                    low_word = self.read_word(cursor)
                    if low_word is None:
                        break
                    low_opcode = low_word >> 26
                    low_register = (low_word >> 16) & 0x1F
                    low_base = (low_word >> 21) & 0x1F
                    low_imm = low_word & 0xFFFF
                    if (low_opcode in (OPCODE_ORI, OPCODE_ADDIU)
                            and low_base == register
                            and low_register == register):
                        candidate = (high << 16) + (
                            low_imm if low_opcode == OPCODE_ORI
                            else _sign_extend16(low_imm))
                        if candidate == address:
                            references.append({
                                "kind": "literal_pair",
                                "vaddr": lui_vaddr,
                                "materialization_vaddr": cursor,
                                "register": register,
                                "low_instruction": (
                                    "ori" if low_opcode == OPCODE_ORI
                                    else "addiu"),
                                "distance_instructions": distance,
                                "bytes_hex": self.bytes_at(lui_vaddr, 8).hex(),
                            })
                            break
                    cursor += 4

        references.extend(self._gp_base_offset_references().get(address, []))
        references.extend(self._gp_base_addend_references(address))

        needle = self.word_struct.pack(address)
        for segment in self.load_segments():
            file_start = segment["offset"]
            file_end = min(file_start + segment["filesz"], len(self.data))
            cursor = file_start
            while True:
                found = self.data.find(needle, cursor, file_end)
                if found < 0:
                    break
                if found % 4 == (segment["offset"] % 4):
                    references.append({
                        "kind": "word",
                        "vaddr": segment["vaddr"] + found - segment["offset"],
                        "segment_flags": segment["flags"],
                        "bytes_hex": needle.hex(),
                    })
                cursor = found + 1
        return sorted(references, key=lambda item: (
            item["kind"], item["vaddr"]))

    def data_table_context(self, address: int) -> dict:
        """Decode a bounded word window around one file-backed address.

        Firmware URL/form dispatch tables commonly mix data pointers and
        executable function pointers.  This reports the neutral word layout;
        it does not score entries or assign vulnerability semantics.
        """
        if type(address) is not int or address <= 0 or address % 4:
            raise ValueError("data table context requires a positive "
                             "4-byte-aligned address")
        homes = [segment for segment in self.load_segments()
                 if segment["vaddr"] <= address <
                 segment["vaddr"] + segment["filesz"]]
        if not homes:
            raise ValueError("data table context address is not file-backed")
        segment = homes[0]
        segment_start = segment["vaddr"]
        segment_end = segment["vaddr"] + segment["filesz"]
        start = max(segment_start, address - DATA_TABLE_CONTEXT_RADIUS * 4)
        end = min(segment_end, address + (DATA_TABLE_CONTEXT_RADIUS + 1) * 4)
        executable = self.executable_segments()

        def executable_home(value: int) -> dict | None:
            return next((item for item in executable
                         if item["vaddr"] <= value <
                         item["vaddr"] + item["filesz"]), None)

        words = []
        for vaddr in range(start, end, 4):
            value = self.read_word(vaddr)
            if value is None:
                continue
            item = {"vaddr": vaddr, "value": value}
            ascii_value = self._ascii_at(value)
            if ascii_value is not None:
                item["classification"] = "ascii_pointer"
                item["ascii"] = ascii_value
                words.append(item)
                continue
            execution_home = executable_home(value) \
                if value % 4 == 0 and value > 0 else None
            if execution_home is not None:
                item["classification"] = "executable_pointer"
                item["target_segment_flags"] = execution_home["flags"]
                function = self.containing_function(value)
                if function is not None:
                    item["function"] = function
                symbols = [record for record in self.symbol_records
                           if record["type"] == "STT_FUNC"
                           and record["value"] == value]
                if symbols:
                    item["symbol"] = symbols[0]["name"]
            else:
                if any(seg["vaddr"] <= value < seg["vaddr"] + seg["filesz"]
                       for seg in self.load_segments()):
                    item["classification"] = "data_pointer"
                else:
                    item["classification"] = "scalar"
            words.append(item)
        return {
            "address": address,
            "segment": {
                "vaddr": segment["vaddr"],
                "filesz": segment["filesz"],
                "flags": segment["flags"],
            },
            "start": start,
            "end": end,
            "words": words,
        }

    def containing_function(self, address: int) -> dict | None:
        """Return a bounded function interval containing an address.

        FUNC symbols are preferred.  Stripped firmware gets a conservative
        return-boundary estimate; the result explicitly marks that method so
        downstream evidence cannot pretend symbols existed.
        """
        if type(address) is not int or address <= 0 or address % 4:
            raise ValueError("function address must be a positive "
                             "4-byte-aligned address")
        homes = [record for record in self.symbol_records
                 if record["type"] == "STT_FUNC"
                 and (record["value"] == address
                      or (record["size"] and record["value"] <= address
                          < record["value"] + record["size"]))]
        homes = [record for record in homes
                 if record["size"] or self._next_symbol_address(record["value"])]
        if homes:
            record = max(homes, key=lambda item: item["value"])
            start = record["value"]
            end = (start + record["size"] if record["size"]
                   else self._next_symbol_address(start) or start + 4)
            return {"start": start, "end": max(end, address + 4),
                    "name": record["name"], "method": "symbol"}

        home = [segment for segment in self.executable_segments()
                if segment["vaddr"] <= address <
                segment["vaddr"] + segment["filesz"]]
        if not home:
            return None
        segment = home[0]
        segment_start = segment["vaddr"]
        segment_end = segment["vaddr"] + segment["filesz"]
        starts = [candidate for candidate in self._function_start_candidates()
                  if segment_start <= candidate <= address]
        start = max(starts, default=segment_start)
        end = segment_end
        later_starts = [candidate for candidate in self._function_start_candidates()
                        if start < candidate < segment_end]
        if later_starts:
            end = min(end, min(later_starts))
        # A return boundary may narrow, but never broaden past an already
        # recovered function start.  Scanning to the segment end previously
        # merged several stripped functions in real firmware.
        scan_end = min(end, segment_end)
        for candidate in range(address, scan_end - 4, 4):
            if self._is_return_end(candidate):
                end = min(end, candidate + 8)
                break
        return {"start": start, "end": max(end, address + 4),
                "name": None,
                "method": ("start_candidate_heuristic" if starts else
                           "return_boundary_heuristic")}

    def function_calls(self, address: int) -> list[dict]:
        """List direct JAL and resolved indirect calls in a function."""
        function = self.containing_function(address)
        if function is None:
            return []
        start, end = function["start"], function["end"]
        calls: list[dict] = []
        value_names = self._dynsym_by_value()
        for site in range(start, end - 4, 4):
            word = self.read_word(site)
            if word is None or word >> 26 != OPCODE_JAL:
                continue
            target = ((site + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
            item = self.direct_call_at(site)
            item["callee"] = item.get("callee") or value_names.get(target)
            calls.append(item)
        for site in self.indirect_calls(""):
            if start <= site["vaddr"] < end:
                item = dict(site)
                item["kind"] = "indirect_jalr"
                if item.get("redirectable") is False:
                    item["patch_site_eligible"] = False
                    item["reason"] = (
                        "split lw/jalr tail is not safely replayable by the "
                        "redirect encoder")
                calls.append(item)
        return sorted(calls, key=lambda item: item["vaddr"])

    def _decoded_window(self, start: int, end: int) -> dict[int, tuple[str, str]]:
        """Decode one bounded file-backed instruction window with llvm-objdump."""
        environment = os.environ.copy()
        environment["DEBUGINFOD_URLS"] = ""
        result = subprocess.run(
            ["llvm-objdump", "-d", "--no-show-raw-insn",
             f"--start-address={start}", f"--stop-address={end}",
             str(self.path)],
            capture_output=True, text=True, timeout=15, env=environment)
        if result.returncode:
            raise ValueError("llvm-objdump inline window disassembly failed")
        decoded: dict[int, tuple[str, str]] = {}
        for line in result.stdout.splitlines():
            match = re.match(r"\s*([0-9a-fA-F]+):\s+(\S+)(?:\s+(.*))?$", line)
            if match:
                decoded[int(match.group(1), 16)] = (
                    match.group(2), match.group(3) or "")
        return decoded

    @staticmethod
    def _register_name(number: int) -> str:
        names = {
            0: "$zero", 1: "$at", 2: "$v0", 3: "$v1", 4: "$a0", 5: "$a1",
            6: "$a2", 7: "$a3", 8: "$t0", 9: "$t1", 10: "$t2", 11: "$t3",
            12: "$t4", 13: "$t5", 14: "$t6", 15: "$t7", 16: "$s0",
            17: "$s1", 18: "$s2", 19: "$s3", 20: "$s4", 21: "$s5",
            22: "$s6", 23: "$s7", 24: "$t8", 25: "$t9", 26: "$k0",
            27: "$k1", 28: "$gp", 29: "$sp", 30: "$fp", 31: "$ra",
        }
        return names.get(number, f"$r{number}")

    @staticmethod
    def _memory_operand(operands: str) -> tuple[str, str, int] | None:
        """Return ``(value_register, base_register, offset)`` for MIPS loads/stores."""
        match = re.fullmatch(
            r"(\$[a-z0-9]+),\s*(-?(?:0x[0-9a-fA-F]+|\d+))\((\$[a-z0-9]+)\)",
            operands.strip())
        if not match:
            return None
        value = int(match.group(2), 0)
        return match.group(1), match.group(3), value

    @staticmethod
    def _move_operand(operands: str) -> tuple[str, str] | None:
        match = re.fullmatch(r"(\$[a-z0-9]+),\s*(\$[a-z0-9]+)",
                             operands.strip())
        return (match.group(1), match.group(2)) if match else match

    @staticmethod
    def _alias_registers(operands: str) -> tuple[str, ...]:
        aliases = {
            "$v0": ("$2",), "$v1": ("$3",), "$a0": ("$4",), "$a1": ("$5",),
            "$a2": ("$6",), "$a3": ("$7",), "$t0": ("$8",), "$t1": ("$9",),
            "$t2": ("$10",), "$t3": ("$11",), "$t4": ("$12",),
            "$t5": ("$13",), "$t6": ("$14",), "$t7": ("$15",),
            "$s0": ("$16",), "$s1": ("$17",), "$s2": ("$18",),
            "$s3": ("$19",), "$s4": ("$20",), "$s5": ("$21",),
            "$s6": ("$22",), "$s7": ("$23",), "$t8": ("$24",),
            "$t9": ("$25",), "$gp": ("$28",), "$sp": ("$29",),
            "$fp": ("$30",), "$ra": ("$31",),
        }
        found: list[str] = []
        for match in re.findall(r"\$[a-zA-Z][a-zA-Z0-9]*|\$\d+", operands):
            found.append(match)
            found.extend(aliases.get(match, ()))
        return tuple(found)

    @classmethod
    def _canonical_register(cls, register: str) -> str:
        number = None
        if register.startswith("$") and register[1:].isdigit():
            number = int(register[1:])
        else:
            for canonical, value in enumerate(
                    "$zero,$at,$v0,$v1,$a0,$a1,$a2,$a3,$t0,$t1,$t2,$t3,"
                    "$t4,$t5,$t6,$t7,$s0,$s1,$s2,$s3,$s4,$s5,$s6,$s7,"
                    "$t8,$t9,$k0,$k1,$gp,$sp,$fp,$ra".split(",")):
                if register == value:
                    number = canonical
                    break
        if number is None or not 0 <= number <= 31:
            return register
        canonical_name = cls._register_name(number)
        return register if register == canonical_name else canonical_name

    @staticmethod
    def _branch_target(vaddr: int, word: int) -> int | None:
        opcode = word >> 26
        if opcode in {0x01, 0x04, 0x05, 0x06, 0x07}:
            offset = _sign_extend16(word & 0xFFFF) << 2
            return (vaddr + 4 + offset) & 0xFFFFFFFF
        if opcode in {0x02, 0x03}:
            return ((vaddr + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        return None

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

    def call_arguments(self, site: int) -> dict:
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
        else:
            word = self.read_word(site)
            if word is None or word >> 26 != OPCODE_JAL:
                raise ValueError("address is not a registered indirect or direct call")
            call_vaddr = site
            callee = self._dynsym_by_value().get(
                ((site + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2))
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
            if opcode in {OPCODE_LUI, OPCODE_ORI, OPCODE_ADDIU, OPCODE_LW}:
                return (word >> 16) & 0x1F
            if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
                    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
                return (word >> 11) & 0x1F
            return None

        def derive(word: int, vaddr: int) -> dict:
            opcode = word >> 26
            if opcode == OPCODE_LUI:
                return {"kind": "partial_address", "high": word & 0xFFFF,
                        "source_vaddr": vaddr}
            if opcode in {OPCODE_ORI, OPCODE_ADDIU}:
                rt = (word >> 16) & 0x1F
                rs = (word >> 21) & 0x1F
                imm = _sign_extend16(word & 0xFFFF)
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
                             if opcode == OPCODE_ADDIU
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
            if opcode == OPCODE_LW:
                rt = (word >> 16) & 0x1F
                rs = (word >> 21) & 0x1F
                offset = _sign_extend16(word & 0xFFFF)
                if rs == REG_GP:
                    address = self._gp_value() + offset
                    pointer = self.read_word(address)
                    return {"kind": "gp_pointer_slot", "slot_vaddr": address,
                            "slot_value": pointer,
                            "ascii": self._ascii_at(pointer) if pointer else None,
                            "symbol": self._relocation_got_map().get(address),
                            "source_vaddr": vaddr}
                base = bindings.get(rs)
                if isinstance(base, dict) and type(base.get("value")) is int:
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
                    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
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
            if _is_jalr_t9(word):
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

        def call_arguments_snapshot() -> list[dict]:
            return [
                {"register": register, **dict(binding)} for register in
                ARGUMENT_REGISTERS
                for binding in (bindings.get(register),)
                if isinstance(binding, dict)
            ]

        def record_binding(register: int, value: dict, vaddr: int) -> None:
            bindings[register] = value
            register_history[register].append((vaddr, dict(value)))

        def branch_target(vaddr: int, word: int) -> int | None:
            opcode = word >> 26
            if opcode not in {0x01, 0x04, 0x05, 0x06, 0x07}:
                return None
            offset = _sign_extend16(word & 0xFFFF) << 2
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
            target = destination(word)
            if target is not None:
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
            previous_word = word
            current_callee = call_callee(word)
            if current_callee is not None:
                pending_return = {
                    "kind": "callee_return",
                    "callee": current_callee,
                    "return_vaddr": vaddr,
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
        return result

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
                    _contains_request_field_literal(arguments, field)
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
                    candidate_origin = _request_source_class(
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
            function = item.get("function")
            key = ((function.get("start"), function.get("end"))
                   if isinstance(function, dict) else None)
            if key in seen_functions:
                continue
            candidates.insert(0, {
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
            origin, source_argument = _request_argument_source(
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

        if not isinstance(destination, dict) or destination.get("kind") != (
                "register_offset") or destination.get("base_register") != REG_SP:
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
                constants[rt] += _sign_extend16(word & 0xFFFF)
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
            immediate = _sign_extend16(word & 0xFFFF)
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
            saved_offset = _sign_extend16(saved_word & 0xFFFF)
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
        for segment in self.load_segments():
            file_end = min(segment["offset"] + segment["filesz"],
                           len(self.data))
            for offset in range(segment["offset"], file_end - 3, 4):
                value = self.word_struct.unpack_from(self.data, offset)[0]
                if is_executable_address(value):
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
            words = [bal, 0]
            if site["redirect_span"] == 4:
                preserved_delay = site["preserved_delay_hex"]
                if not isinstance(preserved_delay, str) or len(
                        preserved_delay) != 8:
                    raise ValueError(
                        "position-independent zero-gap redirect lacks a "
                        "preserved delay word")
                words[1] = int(preserved_delay, 16)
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
