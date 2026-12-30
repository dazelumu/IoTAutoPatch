"""MIPS32 (big/little-endian, o32) architecture backends.

Owns everything CPU-specific: ELF32 MIPS segment/symbol/GOT parsing, opcode
encoding (lw/jalr/lui/ori/nop), validation of a model-selected indirect call
site and the re-encoding used to redirect that call into implanted repair
code.
No device names, addresses or sizes appear here.

Encoding reference:
  lw  $t9, off($gp)  -> 0x8f99....  opcode 0x23, base 28, rt 25
  jalr $t9           -> 0x0320f809  SPECIAL (opcode 0) funct 0x09, rs 25, rd 31
  lui $t9, imm       -> 0x3c19....  opcode 0x0F, rs 0, rt 25
  ori $t9, $t9, imm  -> 0x3739....  opcode 0x0D, rs 25, rt 25
Call sequence at a site: [lw $t9,off($gp)][nop][jalr $t9][delay slot].
The delay slot executes before the jump and must be preserved by a redirect.
Split call sequences keep argument setup between the GOT load and jalr.  For
safely replayable tails, the final two gap words plus jalr are redirected.
Absolute JALR executes the inline delay before the wrapper replays the tail.
An early PIC BAL executes a NOP and the wrapper replays the tail then delay.
A one-word redirect leaves both the setup and the delay in place.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import subprocess
import os
import struct
from pathlib import Path

from .names import (ARCHITECTURE_CAPABILITY_SCHEMA, MIPS32BE, MIPS32LE, MIPS32BE_E_FLAGS_ABI_MASK,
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
REG_T1 = 9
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


def contains_request_field_literal(value: object, field: str, *,
                                    _direct_only: bool = True) -> bool:
    """Return whether a bounded argument tree cites an exact field literal.

    With ``_direct_only`` (the default, used for lookup recovery) only an
    ``address`` binding whose text is the field literal counts.  Historical
    or derived branches (``callee_return.arguments``, ``clobbered_by_call.
    previous``, ``base_binding``, ``alternatives``) describe where a register
    *used to* point, not what this call receives; recursing into them made
    ``system``/``fopen``/``lockf`` look like input lookups and
    starved the source-boundary probe of its real ``getenv`` candidate.
    """
    if isinstance(value, list):
        return any(contains_request_field_literal(item, field, _direct_only=_direct_only)
                   for item in value)
    if not isinstance(value, dict):
        return False
    if (value.get("kind") == "address"
            and value.get("ascii") in {
                field, f"?{field}=", f"&{field}=", f"{field}="}):
        return True
    if _direct_only:
        return False
    return any(contains_request_field_literal(item, field)
               for item in value.values())


def request_source_class(value: object, field: str) -> str | None:
    """Classify a static binding as direct or derived request storage.

    A direct class means the argument still points into the value returned by
    the confirmed input lookup (including a register offset into it).  Any
    intervening callee return, such as ``strrchr(getenv(...))``, is derived:
    truncating that derived buffer does not prove that later readers of the
    original environment value are protected.
    """
    if isinstance(value, list):
        classes = [request_source_class(item, field) for item in value]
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
        if (contains_request_field_literal(arguments, field)
                and callee not in REQUEST_SOURCE_LITERAL_CONSUMERS):
            return "direct"
        classes = [request_source_class(item, field)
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
    classes = [request_source_class(item, field)
               for item in containers if item is not None]
    return ("derived" if "derived" in classes else
            "direct" if "direct" in classes else None)


def request_argument_source(arguments: list[dict],
                             field: str) -> tuple[str | None, dict | None]:
    """MIPS32 instruction encoding/classification helper `request_argument_source`."""
    for argument in arguments:
        if not isinstance(argument, dict):
            continue
        origin = request_source_class(argument, field)
        if origin is not None:
            return origin, argument
    return None, None


def encode_lw(rt: int, base: int, offset: int) -> int:
    """Encode the LW instruction as a 32-bit word."""
    return (OPCODE_LW << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_ori(rs: int, rt: int, imm: int) -> int:
    """Encode the ORI instruction as a 32-bit word."""
    return (OPCODE_ORI << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def encode_lui(rt: int, imm: int) -> int:
    """Encode the LUI instruction as a 32-bit word."""
    return (OPCODE_LUI << 26) | (rt << 16) | (imm & 0xFFFF)


def encode_jalr(rs: int, rd: int = 31, shamt: int = 0) -> int:
    """Encode the JALR instruction as a 32-bit word."""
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


def encode_call_redirect(site: dict, target: int, *, byte_order: str) -> bytes:
    """Encode a registered redirect after checking the displaced instructions."""
    if not isinstance(site, dict) or not isinstance(site.get("bytes_hex"), str):
        raise ValueError("patch site must contain bytes_hex")
    original = bytes.fromhex(site["bytes_hex"])
    sequence = site.get("sequence", "canonical_16_byte")
    start = site.get("vaddr")
    redirect = site.get("redirect_vaddr", start)
    span = site.get("redirect_span")
    pic = site.get("position_independent", False)
    if (type(target) is not int or not 0 < target < 1 << 32 or target % 4
            or type(start) is not int or start % 4
            or type(redirect) is not int or redirect % 4):
        raise ValueError("redirect addresses must be word aligned")
    if sequence == "direct_jal":
        if len(original) != 8 or redirect != start or span != 4 or pic:
            raise ValueError("direct JAL patch site has invalid geometry")
        jal = struct.unpack_from(byte_order + "I", original)[0]
        decoded = ((start + 4) & 0xF0000000) | ((jal & 0x03FFFFFF) << 2)
        if jal >> 26 != OPCODE_JAL or site.get("target") != decoded:
            raise ValueError("direct JAL patch site target is stale")
    elif sequence == "canonical_16_byte":
        if (len(original) != CALL_SEQUENCE_SPAN or redirect != start
                or span != (8 if pic else CALL_SEQUENCE_SPAN)):
            raise ValueError("canonical patch site has invalid redirect geometry")
        lw, gap, jalr, _ = struct.unpack(byte_order + "4I", original)
        if not is_lw_t9_from_gp(lw) or gap != NOP or not is_jalr_t9(jalr):
            raise ValueError("patch site is not the supported MIPS32 call sequence")
    elif sequence == "split_t9_jalr":
        jalr = site.get("jalr_vaddr")
        if (type(jalr) is not int or span not in (4, SPLIT_REDIRECT_SPAN)
                or redirect <= start or redirect + span != jalr + 4
                or len(original) != jalr + 8 - start):
            raise ValueError("split patch site has invalid redirect geometry")
        lw = struct.unpack_from(byte_order + "I", original)[0]
        call = struct.unpack_from(byte_order + "I", original, jalr - start)[0]
        if lw_gp_target(lw) is None or not is_jalr_t9(call):
            raise ValueError("patch site is not the supported MIPS32 split call")
        if site.get("replayed_gap_hex", "") != original[redirect-start:jalr-start].hex():
            raise ValueError("split call replay does not match the displaced words")
    else:
        raise ValueError("unknown MIPS32 call sequence")

    if pic:
        delta = target - (redirect + 4)
        if not -131072 <= delta <= 131068:
            raise ValueError("position-independent redirect leaves branch range")
        bal = 0x04110000 | ((delta // 4) & 0xFFFF)
        return word_to_bytes(bal, byte_order) + bytes(span - 4)
    if span == 4:
        return word_to_bytes(encode_jal(redirect, target), byte_order)
    words = [encode_lui(REG_T9, target >> 16), encode_ori(REG_T9, REG_T9, target),
             encode_jalr(REG_T9)]
    # In both absolute forms the original delay word remains at JALR + 4.
    return struct.pack(byte_order + "3I", *words) + original[12:span]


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
                allowed_writes = {1, 2, 3, 4, 5, 6, 7, REG_T0, REG_T1, 25, 28, 29, 31}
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
        pic_passthrough = (
            operation == "redirect_passthrough"
            and bool(site.get("position_independent"))
        )
        if not pic_passthrough and (
                type(target) is not int or target <= 0 or target % 4):
            raise ValueError("indirect pass-through target is invalid")
        if type(target) is not int:
            target = 0
        structured_op = operation in {
            "bounded_normalization_gate", "capacity_guard_gate",
            "bounded_copy_gate", "allocation_expander_gate",
            "return_normalization_gate", "return_capacity_gate",
        }
        canonical_structured = (
            sequence == "canonical_16_byte"
            and structured_op
            and not site.get("position_independent")
        )
        if sequence == "split_t9_jalr" or canonical_structured:
            replay_hex = (
                site.get("replayed_gap_hex", "")
                if sequence == "split_t9_jalr" else ""
            )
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
            if structured_op:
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
            elif pic_passthrough:
                lw_t9 = _pic_gp_got_load_t9(site, byte_order)
                if (type(site.get("redirect_vaddr")) is int
                        and type(site.get("jalr_vaddr")) is int
                        and site["jalr_vaddr"] + 8 > site["redirect_vaddr"] + 8):
                    return_skip = (site["jalr_vaddr"] + 8) - (
                        site["redirect_vaddr"] + 8)
                elif (type(site.get("redirect_span")) is int
                      and site["redirect_span"] > 4):
                    return_skip = site["redirect_span"] - 4
                else:
                    return_skip = 0
                delay_words: list[int] = []
                if return_skip > 0:
                    delay_hex = (site.get("preserved_delay_hex")
                                 or site.get("replayed_delay_hex") or "")
                    if isinstance(delay_hex, str) and len(delay_hex) == 8:
                        delay_words = [int.from_bytes(
                            bytes.fromhex(delay_hex),
                            "big" if byte_order == ">" else "little")]
                        if _control_transfer(delay_words[0], 0) is not None:
                            raise ValueError(
                                "PIC redirect delay replay contains a control transfer")
                words = [
                    *replay_words,
                    *delay_words,
                    *([encode_addiu(REG_RA, REG_RA, return_skip)]
                      if return_skip else []),
                    lw_t9,
                    encode_jr(REG_T9),
                    NOP,
                ]
                allowed_writes = (
                    {REG_T9, *ARGUMENT_REGISTERS}
                    | replay_writes
                    | _split_replay_writes(delay_words)
                    | ({REG_RA} if return_skip else set())
                )
            else:
                high, low = target >> 16, target & 0xFFFF
                words = [encode_lui(REG_T9, high),
                         encode_ori(REG_T9, REG_T9, low), *replay_words,
                         encode_jr(REG_T9), NOP]
                allowed_writes = {REG_T9, *ARGUMENT_REGISTERS} | replay_writes
        elif pic_passthrough:
            lw_t9 = _pic_gp_got_load_t9(site, byte_order)
            words = [lw_t9, encode_jr(REG_RA), NOP]
        else:
            high, low = target >> 16, target & 0xFFFF
            if high & 0x8000:
                low |= 0x8000
            words = [encode_lui(REG_T9, high),
                     encode_ori(REG_T9, REG_T9, low),
                     encode_jr(REG_T9), NOP]
        if not (sequence == "split_t9_jalr" or canonical_structured):
            allowed_writes = {REG_T9}
        if sequence == "split_t9_jalr" or canonical_structured:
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
                "replay displaced gap; lw $t9, off($gp); jr $t9; nop"
                if pic_passthrough else
                 "replay displaced gap; lui $t9; ori $t9; jr $t9; nop")
            )
        elif pic_passthrough:
            policy = "lw $t9, off($gp); jr $ra; nop"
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
                              or canonical_structured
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
    # Reserve 0..15 for the callee's register homes and 16..23 for
    # stack arguments five and six. Restore the caller's state on allow.
    frame = 56
    state = [(REG_RA, 24), (REG_GP, 28), (REG_V0, 32), (REG_V1, 36),
             (4, 40), (5, 44), (6, 48), (7, 52)]
    words = [encode_addiu(REG_SP, REG_SP, -frame)]
    words.extend(encode_sw(reg, REG_SP, off) for reg, off in state)
    # Interleave loads across $t0/$t1 to satisfy MIPS-I load delay slots.
    words.extend([
        encode_lw(REG_T0, REG_SP, frame + 16),
        encode_lw(REG_T1, REG_SP, frame + 20),
        encode_sw(REG_T0, REG_SP, 16),
        encode_sw(REG_T1, REG_SP, 20),
    ])
    words.extend([encode_jal(base_vaddr + 4 * len(words), implant_entry_vaddr),
                  NOP, encode_or(1, REG_V0, 0)])
    words.extend(encode_lw(reg, REG_SP, off) for reg, off in state)
    words.extend([
        encode_bne(1, 0, 3),  # Skip both the tail jump and its delay slot.
        encode_addiu(REG_SP, REG_SP, frame),
        encode_j(base_vaddr + 4 * (len(words) + 2), target),
        NOP,
        encode_or(REG_V0, 0, 0),
        encode_or(REG_V1, 0, 0),
        encode_jr(REG_RA),
        NOP,
    ])
    return words


def _pic_gp_got_load_t9(site: dict, byte_order: str) -> int:
    """Extract a ``$gp``-relative ``lw $t9, off($gp)`` word from a PIC call site."""
    bytes_hex = site.get("bytes_hex")
    if not isinstance(bytes_hex, str) or len(bytes_hex) < 8:
        raise ValueError("PIC redirect pass-through requires a $gp GOT load")
    first_word = int.from_bytes(
        bytes.fromhex(bytes_hex[:8]),
        "big" if byte_order == ">" else "little",
    )
    if (first_word >> 26) != OPCODE_LW or ((first_word >> 21) & 0x1F) != REG_GP:
        raise ValueError("PIC redirect pass-through requires a $gp GOT load")
    return (first_word & ~(0x1F << 16)) | (REG_T9 << 16)


def encode_jr(rs: int) -> int:
    """Encode the JR instruction as a 32-bit word."""
    return (OPCODE_SPECIAL << 26) | (rs << 21) | FUNCT_JR


def encode_sw(rt: int, base: int, offset: int) -> int:
    """Encode the SW instruction as a 32-bit word."""
    return (0x2B << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_bne(rs: int, rt: int, offset: int) -> int:
    """Encode the BNE instruction as a 32-bit word."""
    return (0x05 << 26) | (rs << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_beq(rs: int, rt: int, offset: int) -> int:
    """Encode the BEQ instruction as a 32-bit word."""
    return (0x04 << 26) | (rs << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_or(rd: int, rs: int, rt: int) -> int:
    """Encode the OR instruction as a 32-bit word."""
    return (OPCODE_SPECIAL << 26) | (rs << 21) | (rt << 16) | (
        rd << 11) | 0x25


def encode_lbu(rt: int, base: int, offset: int) -> int:
    """Encode the LBU instruction as a 32-bit word."""
    return (0x24 << 26) | (base << 21) | (rt << 16) | (offset & 0xFFFF)


def encode_sb(rt: int, base: int, offset: int) -> int:
    """Encode the SB instruction as a 32-bit word."""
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
    """Encode the ADDIU instruction as a 32-bit word."""
    return (OPCODE_ADDIU << 26) | (rs << 21) | (rt << 16) | (
        immediate & 0xFFFF)


def is_lw_t9_from_gp(word: int) -> bool:
    """MIPS32 instruction encoding/classification helper `is_lw_t9_from_gp`."""
    return ((word >> 26) == OPCODE_LW
            and ((word >> 21) & 0x1F) == REG_GP
            and ((word >> 16) & 0x1F) == REG_T9)


def lw_gp_target(word: int | None) -> int | None:
    """Destination register of ``lw $rX, off($gp)`` or None."""
    if word is None or (word >> 26) != OPCODE_LW or ((word >> 21) & 0x1F) != REG_GP:
        return None
    return (word >> 16) & 0x1F


def is_move_t9_from(word: int, source: int) -> bool:
    """``move $t9, $rX`` as emitted by GCC (``addu``/``or`` with $zero)."""
    if (word >> 26) != OPCODE_SPECIAL:
        return False
    funct = word & 0x3F
    if funct not in {0x21, 0x25}:  # addu / or
        return False
    return (((word >> 11) & 0x1F) == REG_T9
            and ((word >> 21) & 0x1F) == source
            and ((word >> 16) & 0x1F) == 0)


def is_jalr_t9(word: int) -> bool:
    """MIPS32 instruction encoding/classification helper `is_jalr_t9`."""
    return (word >> 26) == OPCODE_SPECIAL and word == encode_jalr(REG_T9)


def writes_t9(word: int) -> bool:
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


def writes_register(word: int, register: int) -> bool:
    """MIPS32 instruction encoding/classification helper `writes_register`."""
    opcode = word >> 26
    if opcode in {OPCODE_ORI, OPCODE_ADDIU, OPCODE_LUI, OPCODE_LW}:
        return ((word >> 16) & 0x1F) == register
    if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
        return ((word >> 11) & 0x1F) == register
    return False


def is_safe_split_tail_word(word: int) -> bool:
    """Allow only non-control-flow words that preserve call control state.

    The two words immediately before jalr are overwritten by the redirect and
    replayed verbatim at wrapper entry.  Branches/jumps cannot be relocated,
    and clobbering $t9/$ra/$gp/$sp would invalidate the call/return contract.
    Other writes may be intentional argument or temporary setup and are
    declared by the generated trampoline proof.
    """
    if word == NOP:
        return True
    if (writes_t9(word) or _writes_ra(word) or _writes_gp(word)
            or _writes_sp(word) or writes_register(word, REG_V0)
            or writes_register(word, REG_V1)):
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


def is_safe_split_delay_word(word: int) -> bool:
    """Allow a relocated delay slot only when wrapper state remains valid.

    Unlike the two replayed gap words, the delay slot may intentionally set an
    argument register (for example, ``move $a1, $s0``).  It executes inline
    or during PIC replay before the wrapper prologue. The split planner
    separately checks dependencies when the tail moves past an inline slot.
    """
    if word == NOP:
        return True
    if (writes_t9(word) or _writes_ra(word) or _writes_gp(word)
            or _writes_sp(word)):
        return False
    return is_safe_split_tail_word(word)


def word_to_bytes(word: int, byte_order: str = ">") -> bytes:
    """Pack the low 32 bits of a word in the requested byte order."""
    return struct.pack(byte_order + "I", word & 0xFFFFFFFF)


def bytes_to_word(data: bytes) -> int:
    """Decode exactly four bytes as an unsigned big-endian word."""
    return struct.unpack(">I", data)[0]




def sign_extend16(value: int) -> int:
    """Sign-extend a 16-bit unsigned integer to a Python int."""
    return value - 0x10000 if value >= 0x8000 else value


_sign_extend16 = sign_extend16
_contains_request_field_literal = contains_request_field_literal
_is_jalr_t9 = is_jalr_t9
_is_lw_t9_from_gp = is_lw_t9_from_gp
_is_move_t9_from = is_move_t9_from
_is_safe_split_delay_word = is_safe_split_delay_word
_is_safe_split_tail_word = is_safe_split_tail_word
_lw_gp_target = lw_gp_target
_request_argument_source = request_argument_source
_request_source_class = request_source_class
_writes_register = writes_register
_writes_t9 = writes_t9
