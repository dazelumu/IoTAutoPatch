"""ARM32/AAPCS static dataflow, call-argument, and source provenance mixin."""
from __future__ import annotations

import os
import re

from .arm32_encoding import (
    REGISTER_NAMES,
    decode_branch_target,
    decode_data_proc,
    decode_ldr_str,
    decode_movw_movt,
    decode_pc_relative_ldr,
    decode_sp_adjust,
    decode_sp_buffer_ref,
    is_bl,
    is_blx_imm,
    is_push_lr,
    sign_extend,
)

# Callees that consume a literal string without producing request input.
_REQUEST_LITERAL_CONSUMERS = frozenset({
    "strcmp", "strncmp", "strcasecmp", "strncasecmp", "strcasestr", "strstr",
    "strchr", "strrchr", "strcpy", "strncpy", "strcat", "strncat", "sprintf",
    "snprintf", "fprintf", "printf", "sscanf", "strlen", "memcpy", "memmove",
    "memset", "memcmp", "strtok", "strtok_r", "puts", "fputs", "lua_pushstring",
})

_MAX_SLICE_INSNS = 128
_MAX_STACK_ARGS = 4
_MAX_SOURCE_MATCHES = 8
_MAX_SOURCE_REFS = 32


def _contains_literal(value: object, terms: set[str]) -> bool:
    if not isinstance(value, dict):
        return False
    if value.get("kind") == "constant_string":
        text = value.get("text")
        return isinstance(text, str) and any(term in text for term in terms)
    if value.get("kind") == "callee_return":
        return any(_contains_literal(arg, terms) for arg in value.get("arguments", []))
    if value.get("kind") == "clobbered_by_call":
        return _contains_literal(value.get("previous"), terms)
    return False


def _request_origin(arguments: list[dict], field: str) -> tuple[str, dict | None]:
    terms = {field, f"?{field}=", f"&{field}=", f"{field}="}
    for arg in arguments:
        if not isinstance(arg, dict):
            continue
        if arg.get("kind") == "callee_return" and _contains_literal(arg, terms):
            callee = str(arg.get("callee") or "").lower()
            if callee not in _REQUEST_LITERAL_CONSUMERS:
                return "direct", arg
        if arg.get("kind") == "callee_return":
            for inner in arg.get("arguments", []):
                if _contains_literal(inner, terms):
                    return "derived", arg
    return "not_proven", None


class Arm32DataflowMixin:
    """Mixin implementing ARM32/AAPCS dataflow queries on ``Arm32ElfAnalysis``."""

    def _frame_stack_size(self, func: dict | None, site: int) -> int | None:
        """Infer frame allocation in bytes from function prologue ``sub sp, sp, #N``."""
        if not func:
            return None
        start = int(func["start"])
        scan_end = min(int(func["end"]), site, start + 64)
        total = 0
        for addr in range(start, scan_end, 4):
            word = self.read_word(addr)
            if word is None:
                continue
            adj = decode_sp_adjust(word)
            if adj is not None:
                total += adj
        return total if total > 0 else None

    def _c_string_at(self, vaddr: int, *, max_len: int = 256) -> str | None:
        """Read a NUL-terminated printable ASCII string at ``vaddr``, or None."""
        raw = self.bytes_at(vaddr, max_len) if self.vaddr_to_offset(vaddr) is not None else b""
        if not raw:
            return None
        nul = raw.find(b"\x00")
        if nul <= 0:
            return None
        chunk = raw[:nul]
        if any(b < 0x20 or b >= 0x7F for b in chunk):
            return None
        return chunk.decode("ascii", errors="ignore")

    def _resolve_constant_value(self, value: int) -> dict:
        """Classify an integer or pointer literal as constant string or immediate."""
        if value > 0 and self.vaddr_to_offset(value) is not None:
            text = self._c_string_at(value)
            if text is not None:
                return {"kind": "constant_string", "text": text, "vaddr": value,
                        "vaddr_hex": f"0x{value:08x}"}
        return {"kind": "immediate", "value": value, "value_hex": f"0x{value:x}"}

    def _analyze_call_window(
        self, start: int, site: int, *, depth: int = 0,
    ) -> tuple[dict[int, dict], dict[int, dict], dict[int, int], set[int]]:
        """Forward abstract execution over ``[start, site)`` tracking ``r0-r12`` and stack."""
        regs: dict[int, dict] = {
            i: {"kind": "caller_argument", "argument": REGISTER_NAMES[i]}
            for i in range(4)
        }
        # Track numeric constants separately when we can resolve them deterministically.
        consts: dict[int, int] = {}
        movw_parts: dict[int, int] = {}
        stack_slots: dict[int, dict] = {}
        memset_bounds: dict[int, int] = {}
        observed_sp_offsets: set[int] = set()
        plt_map = self._plt_stub_map()
        dynsym = self._dynsym_by_value()

        window_start = max(start, site - _MAX_SLICE_INSNS * 4)
        for addr in range(window_start, site, 4):
            if addr in self._literal_pool_vaddrs():
                continue
            word = self.read_word(addr)
            if word is None:
                continue

            # BL call clobbers r0-r3, r12 and sets r0 to callee_return.
            if is_bl(word) or is_blx_imm(word):
                target = decode_branch_target(word, addr)
                callee = None
                if target is not None:
                    callee = plt_map.get(target) or dynsym.get(target)
                callee_lower = str(callee or "").lower()
                if callee_lower in {"memset", "bzero"} and isinstance(regs.get(0), dict):
                    dst = regs[0]
                    size_reg = 2 if callee_lower == "memset" else 1
                    n_bytes = consts.get(size_reg)
                    if (dst.get("kind") == "stack_buffer"
                            and isinstance(dst.get("sp_offset"), int)
                            and isinstance(n_bytes, int)
                            and n_bytes > 0):
                        off = dst["sp_offset"]
                        memset_bounds[off] = min(memset_bounds.get(off, n_bytes), n_bytes)
                        if off >= 0:
                            observed_sp_offsets.add(off)
                captured_args = [
                    {**dict(regs.get(i, {"kind": "unknown"})),
                     "register": REGISTER_NAMES[i]}
                    for i in range(4)
                ]
                regs[0] = {
                    "kind": "callee_return",
                    "callee": callee or (f"sub_{target:x}" if target is not None else None),
                    "call_vaddr": addr,
                    "call_vaddr_hex": f"0x{addr:08x}",
                    "arguments": captured_args,
                }
                for clobber in (1, 2, 3, 12):
                    regs[clobber] = {"kind": "unknown"}
                    consts.pop(clobber, None)
                consts.pop(0, None)
                continue

            # MOVW / MOVT pair
            mw = decode_movw_movt(word)
            if mw is not None:
                op, rd, imm16 = mw
                if op == "movw":
                    movw_parts[rd] = imm16
                    consts[rd] = imm16
                    regs[rd] = self._resolve_constant_value(imm16)
                else:
                    val = ((imm16 & 0xFFFF) << 16) | (movw_parts.get(rd, consts.get(rd, 0)) & 0xFFFF)
                    consts[rd] = val
                    regs[rd] = self._resolve_constant_value(val)
                continue

            # PC-relative LDR (literal pool)
            pc_ldr = decode_pc_relative_ldr(word, addr)
            if pc_ldr is not None:
                rd, lit_vaddr = pc_ldr
                val = self.read_word(lit_vaddr)
                if val is not None:
                    consts[rd] = val
                    regs[rd] = self._resolve_constant_value(val)
                else:
                    consts.pop(rd, None)
                    regs[rd] = {"kind": "unknown"}
                continue

            # Stack buffer ref (add rd, sp, #imm / mov rd, sp)
            sp_ref = decode_sp_buffer_ref(word)
            if sp_ref is not None:
                rd, off = sp_ref
                consts.pop(rd, None)
                if off >= 0:
                    observed_sp_offsets.add(off)
                regs[rd] = {
                    "kind": "stack_buffer",
                    "register": REGISTER_NAMES[rd],
                    "sp_offset": off,
                }
                continue

            # LDR / STR
            mem = decode_ldr_str(word)
            if mem is not None:
                rd, rn, off = mem["rd"], mem["rn"], mem["offset"]
                if not mem["load"]:
                    if rn == 13 and off is not None and off >= 0:
                        stack_slots[off] = dict(regs.get(rd, {"kind": "unknown"}))
                    elif rn == 13 and off is not None and mem["writeback"]:
                        pass
                else:
                    if rn == 13 and off is not None and off in stack_slots:
                        regs[rd] = dict(stack_slots[off])
                    else:
                        regs[rd] = {"kind": "unknown"}
                    consts.pop(rd, None)
                continue

            # Data-processing (mov, mvn, add, sub)
            dp = decode_data_proc(word)
            if dp is not None:
                op, rd, rn = dp["op"], dp["rd"], dp["rn"]
                if rd == 13 or rd == 15:
                    continue
                imm, rm = dp["imm"], dp["rm"]
                if op == "mov":
                    if imm is not None:
                        consts[rd] = imm
                        regs[rd] = self._resolve_constant_value(imm)
                    elif rm is not None and dp["shift_imm"] == 0:
                        regs[rd] = dict(regs.get(rm, {"kind": "unknown"}))
                        if rm in consts:
                            consts[rd] = consts[rm]
                        else:
                            consts.pop(rd, None)
                    else:
                        consts.pop(rd, None)
                        regs[rd] = {"kind": "unknown"}
                elif op == "mvn" and imm is not None:
                    val = (~imm) & 0xFFFFFFFF
                    consts[rd] = val
                    regs[rd] = self._resolve_constant_value(val)
                elif op in ("add", "sub"):
                    if imm is not None and rn in consts:
                        val = (consts[rn] + imm if op == "add" else consts[rn] - imm) & 0xFFFFFFFF
                        consts[rd] = val
                        regs[rd] = self._resolve_constant_value(val)
                    elif (
                        imm is not None
                        and isinstance(regs.get(rn), dict)
                        and regs[rn].get("kind") == "stack_buffer"
                        and isinstance(regs[rn].get("sp_offset"), int)
                    ):
                        new_offset = regs[rn]["sp_offset"] + (
                            imm if op == "add" else -imm
                        )
                        consts.pop(rd, None)
                        if new_offset >= 0:
                            regs[rd] = {
                                "kind": "stack_buffer",
                                "register": REGISTER_NAMES[rd],
                                "sp_offset": new_offset,
                            }
                        else:
                            regs[rd] = {"kind": "unknown"}
                    elif op == "add" and rm is not None:
                        # Handle PIC string arithmetic: add rd, pc, rd  or add rd, rn, pc
                        if rn == 15 and rm in consts:
                            val = (addr + 8 + sign_extend(consts[rm], 32)) & 0xFFFFFFFF
                            consts[rd] = val
                            regs[rd] = self._resolve_constant_value(val)
                        elif rm == 15 and rn in consts:
                            val = (addr + 8 + sign_extend(consts[rn], 32)) & 0xFFFFFFFF
                            consts[rd] = val
                            regs[rd] = self._resolve_constant_value(val)
                        elif rn in consts and rm in consts:
                            val = (consts[rn] + consts[rm]) & 0xFFFFFFFF
                            consts[rd] = val
                            regs[rd] = self._resolve_constant_value(val)
                        else:
                            consts.pop(rd, None)
                            regs[rd] = {"kind": "unknown"}
                    else:
                        consts.pop(rd, None)
                        regs[rd] = {"kind": "unknown"}
        return regs, stack_slots, memset_bounds, observed_sp_offsets

    def _stack_destination_capacity(
        self,
        func: dict | None,
        site: int,
        arguments: list[dict],
        *,
        memset_bounds: dict[int, int] | None = None,
        observed_sp_offsets: set[int] | None = None,
    ) -> dict | None:
        if not arguments:
            return None
        dest = arguments[0]
        if dest.get("kind") != "stack_buffer":
            return None
        sp_offset = dest.get("sp_offset")
        if not isinstance(sp_offset, int):
            return None
        frame_bytes = self._frame_stack_size(func, site)
        if frame_bytes is None or sp_offset >= frame_bytes:
            return None
        bound = frame_bytes - sp_offset
        memset_size = (memset_bounds or {}).get(sp_offset)
        if isinstance(memset_size, int) and 0 < memset_size < bound:
            bound = memset_size
        if observed_sp_offsets:
            higher = [off for off in observed_sp_offsets if off > sp_offset]
            if higher:
                sibling_gap = min(higher) - sp_offset
                if 0 < sibling_gap < bound:
                    bound = sibling_gap
        result = {
            "decision": "stack_frame_bound",
            "bytes": bound,
            "sp_offset": sp_offset,
            "frame_bytes": frame_bytes,
        }
        if isinstance(memset_size, int) and memset_size > 0:
            result["memset_bytes"] = memset_size
        return result

    def call_arguments(self, site: int, *, _include_callee_buffers: bool = True) -> dict:
        """Recover bounded static AAPCS argument origins at one ARM32 call site."""
        del _include_callee_buffers
        record = self.indirect_call_at(site)
        func = self.containing_function(site)
        start = int(func["start"]) if func else max(
            seg["vaddr"] for seg in self.executable_segments()
            if seg["vaddr"] <= site < seg["vaddr"] + seg["filesz"]
        )
        regs, stack_slots, memset_bounds, observed_sp_offsets = self._analyze_call_window(
            start, site,
        )
        arguments: list[dict] = []
        for idx in range(4):
            arg_info = dict(regs.get(idx, {"kind": "unknown"}))
            arg_info["register"] = REGISTER_NAMES[idx]
            arguments.append({
                "stack_offset": None,
                "name": f"arg{idx}",
                **arg_info,
            })
        for slot_index in range(_MAX_STACK_ARGS):
            stack_off = slot_index * 4
            binding = stack_slots.get(stack_off)
            if binding is not None or slot_index < 2:
                arguments.append({
                    "register": None,
                    "stack_offset": stack_off,
                    "name": f"arg{4 + slot_index}",
                    **(dict(binding) if isinstance(binding, dict)
                       else {"kind": "unknown"}),
                })
        result = {
            "site": site,
            "site_hex": f"0x{site:08x}",
            "call_vaddr": record.get("redirect_vaddr", site),
            "call_vaddr_hex": f"0x{record.get('redirect_vaddr', site):08x}",
            "callee": record.get("callee"),
            "sequence": record.get("sequence", "direct_bl"),
            "function": func,
            "arguments": arguments,
            "analysis": "bounded_static_backward_slice",
        }
        capacity = self._stack_destination_capacity(
            func, site, arguments,
            memset_bounds=memset_bounds,
            observed_sp_offsets=observed_sp_offsets,
        )
        if capacity is not None:
            result["capacity"] = capacity
        return result

    def inline_copy_sequence(self, address: int, *, max_instructions: int = 120) -> dict:
        """Bounded linear instruction summary for ARM32 around ``address``."""
        func = self.containing_function(address)
        if func is None:
            raise ValueError("address is not inside a recoverable executable function")
        start = int(func["start"])
        end = min(int(func["end"]), start + max_instructions * 4)
        loads: list[dict] = []
        stores: list[dict] = []
        direct_calls: list[dict] = []
        backedges: list[dict] = []
        plt_map = self._plt_stub_map()
        dynsym = self._dynsym_by_value()
        for addr in range(start, end, 4):
            if addr in self._literal_pool_vaddrs():
                continue
            word = self.read_word(addr)
            if word is None:
                continue
            if is_bl(word) or is_blx_imm(word):
                target = decode_branch_target(word, addr)
                if target is not None:
                    direct_calls.append({
                        "vaddr": addr,
                        "vaddr_hex": f"0x{addr:08x}",
                        "target": target,
                        "target_hex": f"0x{target:08x}",
                        "callee": plt_map.get(target) or dynsym.get(target),
                    })
            else:
                target = decode_branch_target(word, addr)
                if target is not None and start <= target <= addr:
                    backedges.append({"vaddr": addr, "target": target})
            mem = decode_ldr_str(word)
            if mem is not None:
                item = {
                    "vaddr": addr,
                    "base": REGISTER_NAMES[mem["rn"]],
                    "reg": REGISTER_NAMES[mem["rd"]],
                    "offset": mem["offset"],
                    "byte": mem["byte"],
                }
                (loads if mem["load"] else stores).append(item)
        return {
            "function": func,
            "window": {"start": start, "end": end},
            "loads": loads,
            "stores": stores,
            "direct_calls": direct_calls,
            "loop_backedges": backedges,
        }

    def request_source_dataflow(self, field: str) -> dict:
        """Resolve bounded static provenance for one confirmed request field."""
        if (not isinstance(field, str) or not field or len(field) > 128
                or not field.isascii() or any(ch.isspace() for ch in field)):
            raise ValueError("request field must be bounded non-space ASCII text")
        literals = list(dict.fromkeys((f"?{field}=", f"&{field}=", f"{field}=", field)))
        selected: dict | None = None
        for literal in literals:
            if not self.ascii_matches(literal):
                continue
            selected = self._arm_request_source_literal(literal, field)
            selected["literal"] = literal
            if (selected.get("functions") or selected.get("input_lookups")
                    or selected.get("direct_source_consumers")
                    or selected.get("derived_source_consumers")):
                return selected
        if selected is not None:
            return selected
        result = self._arm_request_source_literal(field, field)
        result["literal"] = field
        return result

    def _arm_request_source_literal(self, literal: str, field: str) -> dict:
        matches: list[dict] = []
        functions: dict[tuple[int, int], dict] = {}
        for address in self.ascii_matches(literal)[:_MAX_SOURCE_MATCHES]:
            matches.append({"address": address, "address_hex": f"0x{address:08x}",
                            "aligned": address % 4 == 0})
            try:
                refs = self.data_references(address)
            except ValueError:
                refs = []
            for ref in refs[:_MAX_SOURCE_REFS]:
                ref_addr = ref.get("vaddr")
                if not isinstance(ref_addr, int):
                    continue
                func = self.containing_function(ref_addr)
                if func is not None:
                    functions[(func["start"], func["end"])] = func

        input_lookups: list[dict] = []
        direct_consumers: list[dict] = []
        derived_consumers: list[dict] = []
        for key in sorted(functions):
            func = functions[key]
            for call in self.function_calls(func["start"]):
                site = call.get("vaddr")
                if not isinstance(site, int):
                    continue
                try:
                    args = self.call_arguments(site).get("arguments", [])
                except ValueError:
                    continue
                callee = str(call.get("callee") or "").lower()
                record = {
                    "site": site,
                    "site_hex": f"0x{site:08x}",
                    "callee": call.get("callee"),
                    "function": func,
                    "redirectable": call.get("redirectable") is True,
                }
                if _contains_literal(
                        {"kind": "callee_return", "arguments": args},
                        {field, f"?{field}=", f"&{field}=", f"{field}="}
                ) and callee not in _REQUEST_LITERAL_CONSUMERS:
                    record["arguments"] = args
                    input_lookups.append(record)
                    continue
                origin, arg = _request_origin(args, field)
                if origin == "direct":
                    record["argument"] = arg
                    direct_consumers.append(record)
                elif origin == "derived":
                    record["argument"] = arg
                    derived_consumers.append(record)
        decision = (
            "direct_source_available" if (input_lookups or direct_consumers)
            else ("derived_source_only" if derived_consumers else "direct_source_not_proven")
        )
        return {
            "field": field,
            "matches": matches,
            "functions": list(functions.values()),
            "input_lookups": input_lookups,
            "direct_source_consumers": direct_consumers,
            "derived_source_consumers": derived_consumers,
            "warnings": [],
            "decision": decision,
        }

    def argument_flow(self, site: int, field: str, *, max_instructions: int = 120) -> dict:
        """Combine one selected ARM32 call's arguments with request-source facts."""
        arguments_answer = self.call_arguments(site)
        source_answer = self.request_source_dataflow(field)
        function = arguments_answer["function"]
        inline = self.inline_copy_sequence(
            function["start"] if function else site, max_instructions=max_instructions)
        arg_summaries = []
        for argument in arguments_answer["arguments"]:
            summary = dict(argument)
            origin, src_arg = _request_origin([argument], field)
            summary["request_source_class"] = origin
            if src_arg is not None:
                summary["request_source_argument"] = src_arg
            arg_summaries.append(summary)
        capacity = arguments_answer.get("capacity") or self._stack_destination_capacity(
            function, site, arguments_answer["arguments"],
        )
        lookup_sites = sorted({
            item["site"] for item in source_answer["input_lookups"]
            if isinstance(item, dict) and isinstance(item.get("site"), int)
        })
        return {
            "site": site,
            "site_hex": f"0x{site:08x}",
            "field": field,
            "call_sequence": arguments_answer["sequence"],
            "callee": arguments_answer["callee"],
            "function": function,
            "arguments": arg_summaries,
            "request_source_decision": source_answer["decision"],
            "request_source_warnings": source_answer["warnings"],
            "input_lookup_sites": lookup_sites,
            "input_lookup_sites_hex": [f"0x{item:08x}" for item in lookup_sites],
            "helper_reads": inline["loads"],
            "helper_stores": inline["stores"],
            "helper_direct_calls": inline["direct_calls"],
            "helper_backedges": inline["loop_backedges"],
            "helper_window": inline["window"],
            "propagation": {
                "call_has_direct_helpers": bool(inline["direct_calls"]),
                "original_input_lookup_return_observed": bool(lookup_sites),
                "later_copy_proof": "not_established",
            },
            "capacity": (capacity or {
                "decision": "not_established",
                "reason": "static evidence has no bounded allocation or observed destination capacity",
            }),
            "normalization": {
                "ownership": ("request_owned_pointer_candidate"
                              if any(a.get("request_source_class") == "direct"
                                     for a in arg_summaries)
                              else "not_proven"),
                "capacity": "not_established",
                "safe_to_write": False,
            },
            "analysis": "bounded_argument_flow_slice",
        }

    def call_sites(self, callee_names: tuple[str, ...] = ("strcat", "strcpy",
                                                          "sprintf", "vsprintf")) -> list[dict]:
        """List ARM32 ``bl`` sites whose resolved PLT/dynsym target matches ``callee_names``."""
        names = set(callee_names)
        return [site for site in self.indirect_calls("") if site.get("callee") in names]

    def redirect_words(self, site_vaddr: int, target_vaddr: int, *,
                       position_independent: bool = False) -> bytes:
        """Encode 4-byte PC-relative ``bl target_vaddr`` at ``site_vaddr``."""
        del position_independent
        from .arm32_encoding import encode_bl
        site = self.indirect_call_at(site_vaddr)
        return encode_bl(int(site["redirect_vaddr"]), target_vaddr)

    def redirect_region(self, site_vaddr: int) -> dict:
        """Return exact 4-byte window replaced at ``site_vaddr``."""
        site = self.indirect_call_at(site_vaddr)
        return {
            "site": site_vaddr,
            "vaddr": site["redirect_vaddr"],
            "span": site["redirect_span"],
            "original_hex": self.bytes_at(site["redirect_vaddr"], site["redirect_span"]).hex(),
        }

    def padding_region(self, min_size: int) -> dict:
        """Return first executable alignment padding block with at least ``min_size`` bytes."""
        for region in self.executable_padding_regions():
            if min_size <= region["capacity"]:
                return region
        raise ValueError(f"No executable padding region >= {min_size} bytes")

    def executable_padding_regions(self, *, alignment: int = 8,
                                   page: int = 0x1000) -> list[dict]:
        """Safe, aligned file padding after executable LOAD segments."""
        if alignment <= 0 or alignment & (alignment - 1):
            raise ValueError("alignment must be a positive power of two")
        loads = self.load_segments()
        executable = sorted(self.executable_segments(), key=lambda item: item["vaddr"])
        section_ranges: list[tuple[int, int]] = []
        for section in self.elf.iter_sections():
            header = section.header
            if header["sh_type"] == "SHT_NOBITS" or not header["sh_size"]:
                continue
            start = int(header["sh_offset"])
            section_ranges.append((start, start + int(header["sh_size"])))
        shoff = int(self.elf.header["e_shoff"])
        shsize = int(self.elf.header["e_shentsize"]) * int(self.elf.header["e_shnum"])
        if shoff and shsize:
            section_ranges.append((shoff, shoff + shsize))

        regions: list[dict] = []
        for segment_index, segment in enumerate(executable):
            if segment["memsz"] != segment["filesz"]:
                continue
            data_end = segment["offset"] + segment["filesz"]
            memory_end = segment["vaddr"] + segment["memsz"]
            file_limit = min(len(self.data), ((data_end + page - 1) // page) * page)
            memory_limit = segment["vaddr"] + (file_limit - segment["offset"])
            for other in loads:
                if other["offset"] == segment["offset"] and other["vaddr"] == segment["vaddr"]:
                    continue
                start = other["offset"]
                end = start + other["filesz"]
                if end > data_end:
                    file_limit = min(file_limit, data_end if start <= data_end else start)
                vstart = other["vaddr"]
                vend = vstart + other["memsz"]
                if vend > memory_end:
                    memory_limit = min(memory_limit, memory_end if vstart <= memory_end else vstart)
            for start, end in section_ranges:
                if end > data_end:
                    file_limit = min(file_limit, data_end if start <= data_end else start)
            padding = (-memory_end) & (alignment - 1)
            start_vaddr = memory_end + padding
            start_offset = data_end + padding
            mapped_file_limit = segment["vaddr"] + file_limit - segment["offset"]
            limit_vaddr = min(memory_limit, mapped_file_limit)
            capacity = min(file_limit - start_offset, limit_vaddr - start_vaddr)
            if capacity > 0:
                regions.append({
                    "vaddr": start_vaddr,
                    "offset": start_offset,
                    "capacity": capacity,
                    "limit_vaddr": start_vaddr + capacity,
                    "segment_index": segment_index,
                })
        return regions
