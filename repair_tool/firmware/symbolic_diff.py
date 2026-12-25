"""Patch-scoped differential symbolic verifier (Design-3 Security).

Implements a 3-tier verification engine with full engine transparency:
1. ``angr+z3``          - loads the REAL compiled ``candidate_elf`` (implanted
                          ``repair_entry`` / trampoline machine code) into angr,
                          symbolically executes argument buffers with claripy/Z3,
                          and extracts concrete byte counterexamples on SAT.
2. ``z3-smt``           - encodes C AST / primitive transfer predicates (signed
                          vs unsigned BitVec comparisons, prefix additions, NUL
                          termination, metacharacter tokens) directly into
                          ``z3.Solver()`` BitVec SMT constraints.
3. ``constraint-fallback`` - minimal pure-Python fallback used only when neither
                          ``angr`` nor ``z3-solver`` is installed.

All three tiers verify:
- ``vuln_unreachability``
- ``benign_equivalence``
- ``fail_safe_soundness``
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from .patch_primitives import compile_patch_primitive

SYMBOLIC_DIFF_SCHEMA = "patch-symbolic-diff-v1"
_SPATIAL_CWES = frozenset({"CWE-119", "CWE-120", "CWE-121", "CWE-787", "CWE-125", "CWE-129"})
_HAZARD_TOKENS_BY_CWE: dict[str, tuple[str, ...]] = {
    "CWE-78": (";", "|", "`", "$", "&", "\n", ">", "<"),
    "CWE-77": (";", "|", "`", "$", "&", "\n"),
    "CWE-79": ("<", ">", "\"", "'"),
    "CWE-22": ("..", "%2e"),
    "CWE-23": ("..", "%2e"),
    "CWE-134": ("%n", "%s", "%x"),
}


def _try_import_z3() -> Any | None:
    try:
        import z3  # type: ignore[import-not-found]
        return z3
    except ImportError:
        return None


def _try_import_angr() -> tuple[Any, Any] | None:
    try:
        import angr  # type: ignore[import-not-found]
    except ImportError:
        return None
    claripy_mod = getattr(angr, "claripy", None)
    if claripy_mod is None:
        try:
            import claripy as claripy_mod  # type: ignore[import-not-found]
        except ImportError:
            return None
    return angr, claripy_mod


def _try_tree_sitter_ast(source: str) -> Any | None:
    try:
        import tree_sitter
        import tree_sitter_c
    except ImportError:
        return None
    lang = tree_sitter.Language(tree_sitter_c.language())
    parser = tree_sitter.Parser(lang)
    return parser.parse(source.encode("utf-8", errors="replace")).root_node


def _extract_c_char_literals(source: str) -> set[str]:
    found: set[str] = set()
    for hex_m in re.finditer(r"==\s*0x([0-9a-fA-F]{2})\b", source):
        byte = int(hex_m.group(1), 16)
        if 0 <= byte < 128:
            found.add(chr(byte))
    for chr_m in re.finditer(r"==\s*'(\\[nrt\\'\"0]|[^\\'])'", source):
        raw = chr_m.group(1)
        escapes = {"\\n": "\n", "\\r": "\r", "\\t": "\t", "\\\\": "\\", "\\'": "'", '\\"': '"', "\\0": "\0"}
        found.add(escapes.get(raw, raw))
    return found


def _extract_c_token_checks(source: str) -> set[str]:
    tokens: set[str] = set()
    for block in re.finditer(r"if\s*\(([^)]*s\[i\s*\+\s*\d+\][^)]*)\)\s*return\s+1", source):
        expr = block.group(1)
        pairs = re.findall(r"s\[i\s*\+\s*(\d+)\]\s*==\s*0x([0-9a-fA-F]{2})", expr)
        if pairs:
            chars = [chr(int(val, 16)) for _, val in sorted(pairs, key=lambda p: int(p[0]))]
            tokens.add("".join(chars).lower())
    return tokens


def extract_c_guard_constraints(source: str) -> dict[str, Any]:
    """Extract length bounds, signedness casts, blocked chars/tokens, and NUL writes from C."""
    ast_root = _try_tree_sitter_ast(source)
    parser_mode = "tree_sitter_c" if ast_root is not None else "regex_fallback"
    bound_checks: list[dict[str, Any]] = []
    for match in re.finditer(r"\b(len|i|n|count|size|used|total)\s*(<=|<|>=|>|==)\s*(\d+)\b", source):
        bound_checks.append({
            "var": match.group(1),
            "op": match.group(2),
            "limit": int(match.group(3)),
        })
    signed_compare = bool(re.search(r"\(\s*int\s*\)\s*(?:len|n|count|size)\s*(?:<|<=|>|>=)", source))
    has_allowlist = bool(re.search(r"if\s*\(\s*!\s*\([^)]*==\s*'", source))
    allowed_chars = _extract_c_char_literals(source) if has_allowlist else set()
    blocked_chars = set() if has_allowlist else _extract_c_char_literals(source)
    blocked_tokens = _extract_c_token_checks(source)
    nul_terminated = bool(re.search(r"\[\s*[^\]]+\s*\]\s*=\s*(?:0|'\\0')", source))
    returns = sorted({int(val) for val in re.findall(r"\breturn\s+(-?\d+)\s*;", source)})
    return {
        "parser": parser_mode,
        "bound_checks": bound_checks,
        "signed_compare": signed_compare,
        "has_allowlist": has_allowlist,
        "allowed_chars": sorted(allowed_chars),
        "blocked_chars": sorted(blocked_chars),
        "blocked_tokens": sorted(blocked_tokens),
        "nul_terminated": nul_terminated,
        "returns": returns,
    }


def _check_spatial_with_z3(
    z3: Any,
    site: int,
    prim: dict[str, Any] | None,
    c_info: dict[str, Any],
    contract: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    vuln_ce: list[dict[str, Any]] = []
    benign_ce: list[dict[str, Any]] = []
    cap = contract.get("destination_capacity")
    prefix = int(contract.get("format_prefix_bytes") or 0)
    if not isinstance(cap, int) or cap <= 0:
        return vuln_ce, benign_ce

    kind = prim.get("kind") if isinstance(prim, dict) else None
    if kind == "const_return":
        benign_ce.append({
            "site": site,
            "reason": "unconditional_const_return_blocks_benign",
            "sample_payload": "safe_value",
        })
        return vuln_ce, benign_ce

    # Signed-integer cast bypass check (e.g. if ((int)len < 64) allow).
    if c_info.get("signed_compare"):
        s = z3.Solver()
        len_bv = z3.BitVec("len", 32)
        s.add(len_bv < z3.BitVecVal(cap, 32))  # signed SLT
        s.add(z3.UGT(len_bv, z3.BitVecVal(cap, 32)))  # unsigned > cap
        if s.check() == z3.sat:
            witness = s.model()[len_bv].as_long()
            vuln_ce.append({
                "site": site,
                "reason": "signedness_integer_bypass",
                "witness_len_u32": witness,
                "witness_len_s32": witness - (1 << 32) if witness >= (1 << 31) else witness,
                "destination_capacity": cap,
            })

    max_len = prim.get("max_len") if isinstance(prim, dict) else None
    eff_prefix = int(prim.get("prefix_bytes", prefix)) if isinstance(prim, dict) and kind == "formatted_bounds_guard" else prefix
    if max_len is None and c_info.get("bound_checks"):
        strict_limits = [
            (b["limit"] - 1 if b["op"] == "<" else b["limit"])
            for b in c_info["bound_checks"]
            if b["op"] in {">=", ">", "<=", "<"}
        ]
        max_len = max(strict_limits) if strict_limits else None

    if not isinstance(max_len, int):
        vuln_ce.append({
            "site": site,
            "reason": "missing_spatial_bound_predicate",
            "input_length": cap + 16,
            "sample_payload": "A" * min(cap + 16, 1024),
        })
        return vuln_ce, benign_ce

    # Exact BitVec32 SMT check for overflow / off-by-one / prefix expansion.
    solver = z3.Solver()
    src_len = z3.BitVec("src_len", 32)
    cap_bv = z3.BitVecVal(cap, 32)
    prefix_bv = z3.BitVecVal(eff_prefix, 32)
    max_bv = z3.BitVecVal(max_len, 32)
    one_bv = z3.BitVecVal(1, 32)

    if kind in {"bounded_copy", "bounded_append"}:
        # In-place copy/append writes min(src_len, max_len - 1) + 1 <= max_len.
        written = z3.If(z3.ULT(src_len, max_bv), src_len + one_bv, max_bv)
        total = written + prefix_bv
    elif kind == "formatted_bounds_guard":
        # formatted_bounds_guard checks prefix_bytes + src_len + 1 <= max_len.
        solver.add(z3.ULE(src_len + prefix_bv + one_bv, max_bv))
        total = src_len + prefix_bv + one_bv
    elif kind in {"bounds_guard", "allowlist_charset_guard"}:
        # bounds_guard scans while (n < max_len) { if (s[n] == 0) return 0; n++; }
        # allowing strlen(s) < max_len, i.e., strlen(s) + 1 <= max_len.
        solver.add(z3.ULT(src_len, max_bv))
        total = src_len + prefix_bv + one_bv
    else:
        # Custom C source guard allows src_len <= max_len, writing src_len + prefix + 1.
        solver.add(z3.ULE(src_len, max_bv))
        total = src_len + prefix_bv + one_bv

    solver.add(z3.ULT(src_len, z3.BitVecVal(0x10000, 32)))
    solver.add(z3.UGT(total, cap_bv))
    if solver.check() == z3.sat:
        witness = solver.model()[src_len].as_long()
        vuln_ce.append({
            "site": site,
            "reason": "off_by_one_or_prefix_overflow",
            "declared_max_len": max_len,
            "destination_capacity": cap,
            "format_prefix_bytes": eff_prefix,
            "overflow_bytes": max(1, (max_len + eff_prefix + (0 if kind in {"bounds_guard", "allowlist_charset_guard", "bounded_copy", "bounded_append", "formatted_bounds_guard"} else 1)) - cap),
            "input_length": witness,
            "sample_payload": "A" * min(witness, 1024),
        })

    # Benign equivalence: safe short input (len == 1) must be accepted when cap > prefix + 1.
    if max_len < 1 and cap > eff_prefix + 1:
        benign_ce.append({
            "site": site,
            "reason": "benign_input_over_clamped",
            "declared_max_len": max_len,
            "sample_payload": "a",
        })
    return vuln_ce, benign_ce


def _check_spatial_fallback(
    site: int,
    prim: dict[str, Any] | None,
    c_info: dict[str, Any],
    contract: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    vuln_ce: list[dict[str, Any]] = []
    benign_ce: list[dict[str, Any]] = []
    cap = contract.get("destination_capacity")
    prefix = int(contract.get("format_prefix_bytes") or 0)
    if not isinstance(cap, int) or cap <= 0:
        return vuln_ce, benign_ce
    kind = prim.get("kind") if isinstance(prim, dict) else None
    if kind == "const_return":
        benign_ce.append({"site": site, "reason": "unconditional_const_return_blocks_benign", "sample_payload": "safe_value"})
        return vuln_ce, benign_ce
    if c_info.get("signed_compare"):
        vuln_ce.append({"site": site, "reason": "signedness_integer_bypass", "destination_capacity": cap})
    max_len = prim.get("max_len") if isinstance(prim, dict) else None
    if max_len is None and c_info.get("bound_checks"):
        strict = [(b["limit"] - 1 if b["op"] == "<" else b["limit"]) for b in c_info["bound_checks"]]
        max_len = max(strict) if strict else None
    if not isinstance(max_len, int):
        vuln_ce.append({"site": site, "reason": "missing_spatial_bound_predicate", "input_length": cap + 16})
        return vuln_ce, benign_ce
    effective = max_len + prefix + (0 if kind in {"bounds_guard", "allowlist_charset_guard", "bounded_copy", "bounded_append", "formatted_bounds_guard"} else 1)
    if effective > cap:
        wlen = max(0, cap - prefix)
        vuln_ce.append({
            "site": site,
            "reason": "off_by_one_or_prefix_overflow",
            "declared_max_len": max_len,
            "destination_capacity": cap,
            "format_prefix_bytes": prefix,
            "overflow_bytes": effective - cap,
            "input_length": wlen,
            "sample_payload": "A" * min(wlen, 1024),
        })
    return vuln_ce, benign_ce


def _check_token_edit(
    site: int,
    cwe_id: str,
    prim: dict[str, Any] | None,
    c_info: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    vuln_ce: list[dict[str, Any]] = []
    benign_ce: list[dict[str, Any]] = []
    required = _HAZARD_TOKENS_BY_CWE.get(cwe_id, ())
    if not required:
        return vuln_ce, benign_ce
    kind = prim.get("kind") if isinstance(prim, dict) else None
    if kind == "const_return":
        benign_ce.append({"site": site, "reason": "unconditional_const_return_blocks_benign", "sample_payload": "normal123"})
        return vuln_ce, benign_ce

    if kind == "allowlist_charset_guard" or c_info.get("has_allowlist"):
        allowed = set(
            prim.get("allowed_chars", "") if isinstance(prim, dict) and kind == "allowlist_charset_guard"
            else "".join(c_info.get("allowed_chars") or ())
        )
        for token in required:
            if len(token) == 1 and token in allowed:
                vuln_ce.append({
                    "site": site,
                    "reason": "hazard_token_allowed_by_allowlist",
                    "missing_token": token,
                    "sample_payload": f"ok{token}probe",
                })
                break
        if not any(ch in allowed for ch in "abc123"):
            benign_ce.append({
                "site": site,
                "reason": "allowlist_overkills_alphanumeric",
                "sample_payload": "abc123",
            })
        return vuln_ce, benign_ce

    blocked_chars = set(c_info.get("blocked_chars") or ())
    blocked_tokens = {t.lower() for t in (c_info.get("blocked_tokens") or ())}
    if isinstance(prim, dict):
        if isinstance(prim.get("blocked_chars"), str):
            blocked_chars.update(prim["blocked_chars"])
        if isinstance(prim.get("blocked_tokens"), list):
            blocked_tokens.update(str(tok).lower() for tok in prim["blocked_tokens"])
        if kind == "path_traversal_guard":
            blocked_tokens.update({"..", "%2e"})

    safe_probe = "normalValue123"
    if any(ch in blocked_chars for ch in safe_probe):
        benign_ce.append({
            "site": site,
            "reason": "blocked_charset_overkills_alphanumeric",
            "sample_payload": safe_probe,
        })
    for token in required:
        is_blocked = (token in blocked_chars or token.lower() in blocked_tokens) if len(token) == 1 else (token.lower() in blocked_tokens)
        if not is_blocked:
            vuln_ce.append({
                "site": site,
                "reason": "hazard_token_not_blocked",
                "missing_token": token,
                "sample_payload": f"ok{token}probe",
            })
            break
    return vuln_ce, benign_ce


def _read_elf_word_at_vaddr(elf_path: Path, vaddr: int) -> bytes | None:
    """Read 4 file-backed bytes at ``vaddr`` from an ELF via ``PT_LOAD`` segments."""
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return None
    try:
        raw = elf_path.read_bytes()
        with elf_path.open("rb") as fh:
            ef = ELFFile(fh)
            for seg in ef.iter_segments():
                if seg.header["p_type"] != "PT_LOAD":
                    continue
                start = int(seg.header["p_vaddr"])
                filesz = int(seg.header["p_filesz"])
                if start <= vaddr and vaddr + 4 <= start + filesz:
                    off = int(seg.header["p_offset"]) + (vaddr - start)
                    return raw[off:off + 4]
    except Exception:
        return None
    return None


def _verify_binary_interposition_diff(
    baseline_elf: Path | None,
    candidate_elf: Path | None,
    implants_by_site: dict[int, dict[str, Any]],
    *,
    edits_by_site: dict[int, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare baseline vs candidate call-site bytes to verify actual patch interposition."""
    if not (
        baseline_elf is not None
        and candidate_elf is not None
        and Path(baseline_elf).is_file()
        and Path(candidate_elf).is_file()
        and implants_by_site
    ):
        return [], []
    diff_rows: list[dict[str, Any]] = []
    vuln_ce: list[dict[str, Any]] = []
    for site in sorted(implants_by_site):
        imp = implants_by_site[site]
        edit_rec = (edits_by_site or {}).get(site) or {}
        check_vaddr = imp.get("redirect_vaddr") or edit_rec.get("redirect_vaddr") or site
        b_word = _read_elf_word_at_vaddr(Path(baseline_elf), int(check_vaddr))
        c_word = _read_elf_word_at_vaddr(Path(candidate_elf), int(check_vaddr))
        if b_word is None or c_word is None:
            continue
        changed = b_word != c_word
        diff_rows.append({
            "site": site,
            "redirect_vaddr": int(check_vaddr),
            "baseline_hex": b_word.hex(),
            "candidate_hex": c_word.hex(),
            "interposed": changed,
        })
        if not changed:
            vuln_ce.append({
                "site": site,
                "redirect_vaddr": int(check_vaddr),
                "reason": "candidate_call_site_unmodified_vs_baseline",
                "baseline_hex": b_word.hex(),
            })
    return diff_rows, vuln_ce


def _verify_implanted_binary_with_angr(
    *,
    angr_mod: Any,
    claripy: Any,
    candidate_elf: Path,
    entry_vaddr: int,
    arg_indices: tuple[int, ...] = (1,),
    cap: int | None,
    cwe_id: str,
    prefix: int = 0,
    callee_name: str = "",
    has_primitive: bool = True,
    prim_kind: str | None = None,
    required_prefix: str | None = None,
    max_steps: int = 240,
) -> dict[str, Any]:
    """Symbolically execute a real implanted ``repair_entry`` function in ``candidate_elf``."""
    try:
        proj = angr_mod.Project(str(candidate_elf), auto_load_libs=False)
        main_obj = proj.loader.main_object
        eff_entry = entry_vaddr
        if not (main_obj.min_addr <= eff_entry <= main_obj.max_addr):
            eff_entry = entry_vaddr + (main_obj.mapped_base - main_obj.linked_base)

        arch_name = proj.arch.name.lower()
        is_mips = "mips" in arch_name
        is_arm64 = "aarch64" in arch_name
        is_arm32 = "arm" in arch_name and not is_arm64
        word_bits = proj.arch.bits

        dst_addr = 0x7F000000
        src_base_addr = 0x7F010000
        fmt_addr = 0x7F020000
        ret_sentinel = 0x7FFF0000
        sp_val = 0x7FFF8000
        sym_bytes_len = min(max((cap or 32) + 4, 16), 64)
        overflow_len = max(1, (cap or 32) - prefix)
        is_replacement = prim_kind in {"bounded_copy", "bounded_append"}
        step_budget = min(max_steps, 48) if (
            cwe_id in _SPATIAL_CWES
            and not is_replacement
            and isinstance(cap, int)
            and overflow_len >= sym_bytes_len
        ) else max_steps

        valid_indices = tuple(dict.fromkeys(max(0, min(int(i), 5)) for i in arg_indices if 0 <= int(i) <= 5)) or (1,)
        arg_vals = [dst_addr, dst_addr, dst_addr, dst_addr, 0, 0]
        if callee_name.lower() in {"sprintf", "snprintf"} and not has_primitive:
            valid_indices = tuple(i for i in valid_indices if i != 1) or (2,)
            arg_vals[1] = fmt_addr

        state = proj.factory.blank_state(
            addr=eff_entry,
            add_options={angr_mod.options.ZERO_FILL_UNCONSTRAINED_MEMORY, angr_mod.options.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        # Empty NUL-terminated dst followed by 0xAA canary bytes detects OOB writes past cap.
        state.memory.store(dst_addr, b"\x00" + (b"\xaa" * 127))
        if callee_name.lower() in {"sprintf", "snprintf"} and not has_primitive:
            state.memory.store(fmt_addr, b"%s\x00")
        sym_srcs: list[tuple[int, Any]] = []
        for slot, idx in enumerate(valid_indices[:4]):
            buf_addr = src_base_addr + slot * 0x1000
            sym_buf = claripy.BVS(f"sym_src_{idx}", sym_bytes_len * 8)
            state.memory.store(buf_addr, sym_buf)
            arg_vals[idx] = buf_addr
            sym_srcs.append((idx, sym_buf))

        if is_mips:
            state.regs.a0, state.regs.a1, state.regs.a2, state.regs.a3 = [
                claripy.BVV(v, word_bits) for v in arg_vals[:4]
            ]
            state.regs.t9 = claripy.BVV(eff_entry, word_bits)
            state.regs.sp = claripy.BVV(sp_val, word_bits)
            state.regs.ra = claripy.BVV(ret_sentinel, word_bits)
        elif is_arm64:
            for i in range(4):
                setattr(state.regs, f"x{i}", claripy.BVV(arg_vals[i], word_bits))
            state.regs.sp = claripy.BVV(sp_val, word_bits)
            state.regs.x30 = claripy.BVV(ret_sentinel, word_bits)
        elif is_arm32:
            for i in range(4):
                setattr(state.regs, f"r{i}", claripy.BVV(arg_vals[i], word_bits))
            state.regs.sp = claripy.BVV(sp_val, word_bits)
            state.regs.lr = claripy.BVV(ret_sentinel, word_bits)
        elif "amd64" in arch_name or "x86_64" in arch_name:
            state.regs.rdi = claripy.BVV(arg_vals[0], word_bits)
            state.regs.rsi = claripy.BVV(arg_vals[1], word_bits)
            state.regs.rdx = claripy.BVV(arg_vals[2], word_bits)
            state.regs.rcx = claripy.BVV(arg_vals[3], word_bits)
            state.regs.rsp = claripy.BVV(sp_val, word_bits)
            state.memory.store(sp_val, claripy.BVV(ret_sentinel, word_bits), endness=proj.arch.memory_endness)

        simgr = proj.factory.simulation_manager(state)
        finished = []
        steps = 0
        while simgr.active and steps < step_budget:
            steps += 1
            simgr.step()
            still_active = []
            for st in simgr.active:
                if st.addr == ret_sentinel:
                    finished.append(st)
                elif len(still_active) < 24:
                    still_active.append(st)
            simgr.stashes["active"] = still_active

        vuln_witness = None
        benign_witness = None
        ret_reg = "v0" if is_mips else ("x0" if is_arm64 else ("rax" if ("amd64" in arch_name or "x86_64" in arch_name) else "r0"))
        if finished and cwe_id in _SPATIAL_CWES and isinstance(cap, int) and cap > 1:
            overflow_len = max(1, cap - prefix)
            if is_replacement:
                # Replacement primitives (bounded_copy/bounded_append) intentionally return 1 to skip
                # the original sink; verify dst memory safety, NUL termination, and benign copy fidelity.
                for st in finished:
                    rv = getattr(st.regs, ret_reg)
                    if overflow_len < sym_bytes_len:
                        for arg_idx, sym_src in sym_srcs:
                            probe = st.copy()
                            probe.add_constraints(rv == 0)
                            for idx in range(overflow_len):
                                probe.add_constraints(sym_src.get_byte(idx) != 0)
                            if probe.satisfiable():
                                vuln_witness = {
                                    "reason": "binary_angr_replacement_falls_through",
                                    "arg_index": arg_idx,
                                    "overflow_len": overflow_len,
                                }
                                break
                    if vuln_witness:
                        break
                    if cap < 128:
                        probe_oob = st.copy()
                        probe_oob.add_constraints(st.memory.load(dst_addr + cap, 1) != 0xAA)
                        if probe_oob.satisfiable():
                            vuln_witness = {
                                "reason": "binary_angr_replacement_oob_write",
                                "destination_capacity": cap,
                            }
                            break
                    scan_limit = min(cap, 64)
                    probe_nonul = st.copy()
                    for off in range(scan_limit):
                        probe_nonul.add_constraints(st.memory.load(dst_addr + off, 1) != 0)
                    if probe_nonul.satisfiable():
                        vuln_witness = {
                            "reason": "binary_angr_replacement_missing_nul",
                            "destination_capacity": cap,
                        }
                        break
                for st in finished:
                    probe = st.copy()
                    for _, sym_src in sym_srcs:
                        probe.add_constraints(sym_src.get_byte(0) == ord("a"))
                        probe.add_constraints(sym_src.get_byte(1) == 0)
                    probe.add_constraints(
                        claripy.Or(
                            st.memory.load(dst_addr, 1) != ord("a"),
                            st.memory.load(dst_addr + 1, 1) != 0,
                        )
                    )
                    if probe.satisfiable():
                        benign_witness = {
                            "reason": "binary_angr_corrupts_benign_copy",
                            "sample_payload": "a",
                        }
                        break
            elif overflow_len < sym_bytes_len:
                for st in finished:
                    rv = getattr(st.regs, ret_reg)
                    for arg_idx, sym_src in sym_srcs:
                        probe = st.copy()
                        probe.add_constraints(rv == 0)
                        for idx in range(overflow_len):
                            probe.add_constraints(sym_src.get_byte(idx) != 0)
                        if probe.satisfiable():
                            concrete = probe.solver.eval(sym_src, cast_to=bytes)
                            vuln_witness = {
                                "reason": "binary_angr_allows_overflow",
                                "arg_index": arg_idx,
                                "overflow_len": overflow_len,
                                "sample_payload": concrete[: min(overflow_len, 64)].hex(),
                            }
                            break
                    if vuln_witness:
                        break
                for st in finished:
                    rv = getattr(st.regs, ret_reg)
                    probe = st.copy()
                    probe.add_constraints(rv != 0)
                    for _, sym_src in sym_srcs:
                        probe.add_constraints(sym_src.get_byte(0) == ord("a"))
                        probe.add_constraints(sym_src.get_byte(1) == 0)
                    if probe.satisfiable():
                        benign_witness = {
                            "reason": "binary_angr_blocks_benign_input",
                            "sample_payload": "a",
                        }
                        break
        elif finished and cwe_id in _HAZARD_TOKENS_BY_CWE and sym_srcs:
            # Non-spatial CWE binary symbolic proof over compiled machine code.
            primary_arg_idx, primary_sym = sym_srcs[0]
            for tok in _HAZARD_TOKENS_BY_CWE[cwe_id]:
                payload_bytes = b"a" + tok.encode("ascii") + b"\x00"
                if len(payload_bytes) > sym_bytes_len:
                    continue
                for st in finished:
                    rv = getattr(st.regs, ret_reg)
                    probe = st.copy()
                    probe.add_constraints(rv == 0)
                    for idx, byte in enumerate(payload_bytes):
                        probe.add_constraints(primary_sym.get_byte(idx) == byte)
                    if probe.satisfiable():
                        vuln_witness = {
                            "reason": "binary_angr_allows_hazard_token",
                            "arg_index": primary_arg_idx,
                            "missing_token": tok,
                            "sample_payload": payload_bytes[:-1].decode("ascii", "ignore"),
                        }
                        break
                if vuln_witness:
                    break
            benign_prefix = (required_prefix or "") if prim_kind == "path_traversal_guard" else ""
            benign_bytes = (benign_prefix + "abc123").encode("ascii") + b"\x00"
            if len(benign_bytes) <= sym_bytes_len:
                for st in finished:
                    rv = getattr(st.regs, ret_reg)
                    probe = st.copy()
                    probe.add_constraints(rv != 0)
                    for _, sym_src in sym_srcs:
                        for idx, byte in enumerate(benign_bytes):
                            probe.add_constraints(sym_src.get_byte(idx) == byte)
                    if probe.satisfiable():
                        benign_witness = {
                            "reason": "binary_angr_blocks_benign_input",
                            "sample_payload": benign_bytes[:-1].decode("ascii", "ignore"),
                        }
                        break
        return {
            "angr_ran": True,
            "entry_vaddr": eff_entry,
            "arg_indices": list(valid_indices[:4]),
            "is_replacement": is_replacement,
            "states_finished": len(finished),
            "steps": steps,
            "arch": arch_name,
            "vuln_witness": vuln_witness,
            "benign_witness": benign_witness,
        }
    except Exception as exc:
        return {
            "angr_ran": False,
            "error": str(exc)[:200],
            "vuln_witness": None,
            "benign_witness": None,
        }


def verify_patch_symbolic_diff(
    *,
    edits: list[dict[str, Any]],
    site_contracts: dict[int, dict[str, Any]],
    attribution: dict[str, Any],
    cutset_plan: dict[str, Any] | None = None,
    baseline_elf: Path | None = None,
    candidate_elf: Path | None = None,
    patch_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify patched sites using ``angr+z3`` binary execution or ``z3-smt`` BitVec proofs."""
    cwe_id = str(attribution.get("cwe_id") or "CWE-787").upper()
    z3 = _try_import_z3()
    angr_pair = _try_import_angr()
    engine = "constraint-fallback"
    if angr_pair is not None and candidate_elf is not None and Path(candidate_elf).is_file():
        engine = "angr+z3"
    elif z3 is not None:
        engine = "z3-smt"

    vuln_ce: list[dict[str, Any]] = []
    benign_ce: list[dict[str, Any]] = []
    failsafe_ce: list[dict[str, Any]] = []
    parsers_used: set[str] = set()
    binary_traces: list[dict[str, Any]] = []
    edited_sites: set[int] = set()

    implants_by_site: dict[int, dict[str, Any]] = {}
    edits_by_site: dict[int, dict[str, Any]] = {}
    if isinstance(patch_record, dict):
        for imp in patch_record.get("implants") or []:
            if isinstance(imp, dict) and isinstance(imp.get("site"), int):
                implants_by_site[imp["site"]] = imp
        for rec_edit in patch_record.get("edits") or []:
            if isinstance(rec_edit, dict) and isinstance(rec_edit.get("site"), int):
                edits_by_site[rec_edit["site"]] = rec_edit

    differential_sites, diff_ce = _verify_binary_interposition_diff(
        baseline_elf, candidate_elf, implants_by_site, edits_by_site=edits_by_site,
    )
    vuln_ce.extend(diff_ce)

    for edit in edits:
        site = edit.get("site")
        if not isinstance(site, int):
            continue
        edited_sites.add(site)
        prim = edit.get("primitive") if isinstance(edit.get("primitive"), dict) else None
        source = str(edit.get("source") or "")
        if prim is not None and not source:
            try:
                source = compile_patch_primitive(prim)["source"]
            except Exception:
                source = ""
        c_info = extract_c_guard_constraints(source)
        parsers_used.add(c_info["parser"])
        contract = site_contracts.get(site) or {}

        # Tier 1: Real compiled binary slice execution in angr + Z3 when available.
        angr_finished_ok = False
        imp = implants_by_site.get(site)
        entry_vaddr = (
            imp.get("repair_entry_vaddr")
            or imp.get("vaddr")
            or imp.get("entry_vaddr")
        ) if isinstance(imp, dict) else None
        if (
            angr_pair is not None
            and candidate_elf is not None
            and Path(candidate_elf).is_file()
            and isinstance(entry_vaddr, int)
            and entry_vaddr > 0
        ):
            angr_mod, claripy = angr_pair
            if isinstance(prim, dict) and isinstance(prim.get("arg_indices"), list) and prim["arg_indices"]:
                arg_indices = tuple(int(i) for i in prim["arg_indices"] if isinstance(i, int))
            elif isinstance(prim, dict) and isinstance(prim.get("arg_index"), int):
                arg_indices = (int(prim["arg_index"]),)
            elif isinstance(contract.get("tainted_arg_indices"), list) and contract["tainted_arg_indices"]:
                arg_indices = tuple(int(i) for i in contract["tainted_arg_indices"] if isinstance(i, int))
            else:
                arg_indices = (1, 2, 3)
            trace = _verify_implanted_binary_with_angr(
                angr_mod=angr_mod,
                claripy=claripy,
                candidate_elf=Path(candidate_elf),
                entry_vaddr=entry_vaddr,
                arg_indices=arg_indices,
                cap=contract.get("destination_capacity"),
                cwe_id=cwe_id,
                prefix=int(contract.get("format_prefix_bytes") or 0),
                callee_name=str(contract.get("callee") or ""),
                has_primitive=prim is not None,
                prim_kind=str(prim.get("kind")) if isinstance(prim, dict) and prim.get("kind") else None,
                required_prefix=str(prim.get("required_prefix")) if isinstance(prim, dict) and prim.get("required_prefix") else None,
            )
            binary_traces.append({"site": site, **trace})
            angr_finished_ok = bool(trace.get("angr_ran") and int(trace.get("states_finished") or 0) > 0)
            if trace.get("vuln_witness"):
                vuln_ce.append({"site": site, **trace["vuln_witness"]})
            if trace.get("benign_witness"):
                benign_ce.append({"site": site, **trace["benign_witness"]})

        # Tier 2: Z3 BitVec SMT (or pure fallback if z3 missing).
        # For non-spatial custom freestanding C, defer to angr binary verdict when angr completed.
        if cwe_id in _SPATIAL_CWES:
            if z3 is not None:
                v_ce, b_ce = _check_spatial_with_z3(z3, site, prim, c_info, contract)
            else:
                v_ce, b_ce = _check_spatial_fallback(site, prim, c_info, contract)
            vuln_ce.extend(v_ce)
            benign_ce.extend(b_ce)
        elif cwe_id in _HAZARD_TOKENS_BY_CWE and (prim is not None or not angr_finished_ok):
            v_ce, b_ce = _check_token_edit(site, cwe_id, prim, c_info)
            vuln_ce.extend(v_ce)
            benign_ce.extend(b_ce)

        ret_usage = contract.get("return_value_usage") or {}
        skip_ret = prim.get("return_value", 0) if prim else 0
        if skip_ret == 0 and ret_usage.get("dereferenced_without_null_check"):
            failsafe_ce.append({
                "site": site,
                "reason": "blocked_return_null_dereference",
                "skip_return_value": skip_ret,
            })

    if isinstance(cutset_plan, dict):
        dominators = {
            int(item["site"]) for item in cutset_plan.get("common_dominator_candidates", [])
            if isinstance(item, dict) and isinstance(item.get("site"), int)
        }
        if not (edited_sites & dominators):
            for sink in cutset_plan.get("multi_sink_cutset", []):
                if not isinstance(sink, dict) or not isinstance(sink.get("site"), int):
                    continue
                sink_site = int(sink["site"])
                if sink_site not in edited_sites:
                    vuln_ce.append({
                        "site": sink_site,
                        "reason": "unpatched_reachable_sink",
                        "callee": sink.get("callee"),
                        "destination_capacity": sink.get("destination_capacity"),
                    })

    obligations = {
        "vuln_unreachability": {"verdict": "UNSAT" if not vuln_ce else "SAT", "counterexamples": vuln_ce},
        "benign_equivalence": {"verdict": "UNSAT" if not benign_ce else "SAT", "counterexamples": benign_ce},
        "fail_safe_soundness": {"verdict": "UNSAT" if not failsafe_ce else "SAT", "counterexamples": failsafe_ce},
    }
    all_ce = vuln_ce + benign_ce + failsafe_ce
    passed = not all_ce
    return {
        "schema": SYMBOLIC_DIFF_SCHEMA,
        "engine": engine,
        "cwe_id": cwe_id,
        "parsers": sorted(parsers_used),
        "binary_traces": binary_traces,
        "differential_sites": differential_sites,
        "baseline_checked": bool(differential_sites),
        "candidate_checked": bool(candidate_elf and Path(candidate_elf).is_file()),
        "passed": passed,
        "verdict": "UNSAT" if passed else "SAT",
        "obligations": obligations,
        "counterexamples": all_ce,
    }
