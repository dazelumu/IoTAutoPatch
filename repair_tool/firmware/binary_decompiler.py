"""Universal cross-architecture binary decompilation, CFG, and ESIL extraction.

Uses ``angr`` Decompiler first (with cached project loading and ``ET_DYN``
rebasing) enriched with ``radare2`` stack variables (``afvj``), falling back
cleanly to ``radare2`` (``pdc``) for pseudo-C and providing basic-block CFGs
(``agfj``) and instruction-level ESIL read/write semantics.  Falls back to
EvidenceSession summaries when neither engine is available.
"""
from __future__ import annotations

from functools import lru_cache
import json
import logging
from pathlib import Path
import re
import shutil
import subprocess
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .query import EvidenceSession

_R2_WRITE_RE = re.compile(r"=\[|\b=[0-9]*\b")
_R2_REG_TOKEN_RE = re.compile(r"\b(?:[rwx]\d{1,2}|sp|fp|lr|ra|gp|pc|v[01]|a[0-3]|t[0-9]|s[0-7]|eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")
_R2_IMM_RE = re.compile(r"\b(?:0x[0-9a-fA-F]+|\d+)\b")


def r2_available() -> bool:
    """Return whether ``radare2`` (``r2``) is installed in the current environment."""
    return shutil.which("r2") is not None


def _run_r2_command(elf_path: Path, commands: str, *, timeout: float = 20.0) -> str | None:
    """Execute a bounded headless ``r2`` script against ``elf_path``."""
    r2_bin = shutil.which("r2")
    if not r2_bin or not elf_path.is_file():
        return None
    try:
        proc = subprocess.run(
            [r2_bin, "-q", "-2", "-e", "bin.cache=true", "-e", "scr.color=0", "-c", commands, str(elf_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def parse_esil_effects(esil: str) -> dict[str, Any]:
    """Extract conservative written/read registers, memory ops, and immediates from one ESIL string."""
    if not isinstance(esil, str) or not esil.strip():
        return {"written_regs": [], "read_regs": [], "mem_write": False, "mem_read": False, "immediates": []}
    tokens = [tok.strip() for tok in esil.split(",") if tok.strip()]
    written: set[str] = set()
    read: set[str] = set()
    immediates: set[int] = set()
    mem_write = False
    mem_read = False
    for idx, tok in enumerate(tokens):
        if tok.startswith("=[") or tok == "=[":
            mem_write = True
        elif tok.startswith("[") and tok.endswith("]"):
            mem_read = True
        elif tok == "=" and idx > 0 and _R2_REG_TOKEN_RE.fullmatch(tokens[idx - 1]):
            written.add(tokens[idx - 1])
        elif _R2_REG_TOKEN_RE.fullmatch(tok):
            read.add(tok)
        elif _R2_IMM_RE.fullmatch(tok):
            try:
                val = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
                if 0 < val <= 0x10000:
                    immediates.add(val)
            except ValueError:
                pass
    return {
        "written_regs": sorted(written),
        "read_regs": sorted(read - written),
        "mem_write": mem_write,
        "mem_read": mem_read,
        "immediates": sorted(immediates),
    }


@lru_cache(maxsize=4)
def _load_angr_project_cached(elf_path_str: str, mtime_ns: int, size: int) -> Any | None:
    del mtime_ns, size
    try:
        import angr  # type: ignore[import-not-found]
    except ImportError:
        return None
    for logger_name in ("angr", "cle", "pyvex", "claripy"):
        logging.getLogger(logger_name).setLevel(logging.ERROR)
    return angr.Project(elf_path_str, auto_load_libs=False)


def _decompile_with_angr(
    elf_path: Path,
    address: int,
    *,
    func_start_hint: int | None = None,
) -> dict[str, Any] | None:
    try:
        st = elf_path.stat()
        proj = _load_angr_project_cached(str(elf_path.resolve()), st.st_mtime_ns, st.st_size)
        if proj is None:
            return None
        main_obj = proj.loader.main_object
        delta = main_obj.mapped_base - main_obj.linked_base

        def _rebase(addr: int) -> int:
            return addr if main_obj.min_addr <= addr <= main_obj.max_addr else addr + delta

        eff_target = _rebase(func_start_hint or address)
        eff_addr = _rebase(address)
        reg_lo = max(main_obj.min_addr, eff_target - 0x40)
        reg_hi = min(main_obj.max_addr, eff_target + 0x1000)
        if reg_hi <= reg_lo:
            return None
        cfg = proj.analyses.CFGFast(normalize=True, regions=[(reg_lo, reg_hi)])
        fn = cfg.kb.functions.get(eff_target)
        if fn is None:
            for cand in cfg.kb.functions.values():
                for blk_addr in cand.block_addrs:
                    blk = cand.get_block(blk_addr)
                    if blk is not None and blk.addr <= eff_addr < blk.addr + blk.size:
                        fn = cand
                        break
                if fn is not None:
                    break
        if fn is None:
            return None
        dec = proj.analyses.Decompiler(fn, cfg=cfg.model)
        text = dec.codegen.text if getattr(dec, "codegen", None) is not None else ""
        if not isinstance(text, str) or not text.strip():
            return None
        lines = text.strip().splitlines()
        return {
            "engine": "angr-decompiler",
            "address": address,
            "address_hex": f"{address:#x}",
            "function_name": fn.name,
            "stack_vars": [],
            "pseudo_c": "\n".join(lines[:180]),
            "truncated": len(lines) > 180,
        }
    except Exception:
        return None


def _r2_stack_vars(elf_path: Path, address: int, *, timeout: float) -> list[dict[str, Any]]:
    vars_raw = _run_r2_command(elf_path, f"s {address:#x}; af; afvj", timeout=timeout)
    stack_vars: list[dict[str, Any]] = []
    if vars_raw:
        try:
            parsed = json.loads(vars_raw.strip())
            if isinstance(parsed, dict):
                for bucket in ("stack", "reg", "sp", "bp"):
                    for item in parsed.get(bucket) or []:
                        if isinstance(item, dict):
                            stack_vars.append({
                                "name": item.get("name"),
                                "kind": bucket,
                                "type": item.get("type"),
                                "ref": item.get("ref"),
                            })
        except ValueError:
            stack_vars = []
    return stack_vars[:40]


def decompile_function_elf(
    elf_path: Path | None,
    address: int,
    *,
    session: EvidenceSession | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Decompile a function using ``angr`` Decompiler first, falling back to ``radare2`` (``pdc``)."""
    if elf_path is not None and elf_path.is_file():
        func_start_hint: int | None = None
        if session is not None:
            try:
                fn_fn = getattr(session, "handle", None) or getattr(session, "execute", None)
                if callable(fn_fn):
                    info = fn_fn({"op": "containing_function", "address": address})
                    if isinstance(info, dict):
                        func_obj = info.get("function") if isinstance(info.get("function"), dict) else {}
                        start = (
                            func_obj.get("start")
                            or func_obj.get("address")
                            or info.get("start")
                            or info.get("function_start")
                        )
                        if isinstance(start, int) and start > 0:
                            func_start_hint = start
            except Exception:
                func_start_hint = None
        angr_res = _decompile_with_angr(elf_path, address, func_start_hint=func_start_hint)
        if angr_res is not None:
            if r2_available():
                angr_res["stack_vars"] = _r2_stack_vars(elf_path, func_start_hint or address, timeout=timeout)
            return angr_res
        if r2_available():
            cmd = f"s {address:#x}; af; pdc"
            pseudo = _run_r2_command(elf_path, cmd, timeout=timeout)
            stack_vars = _r2_stack_vars(elf_path, address, timeout=timeout)
            if pseudo and pseudo.strip():
                lines = pseudo.strip().splitlines()
                return {
                    "engine": "radare2-pdc",
                    "address": address,
                    "address_hex": f"{address:#x}",
                    "stack_vars": stack_vars,
                    "pseudo_c": "\n".join(lines[:180]),
                    "truncated": len(lines) > 180,
                }
    return {
        "engine": "unavailable",
        "address": address,
        "address_hex": f"{address:#x}",
        "stack_vars": [],
        "pseudo_c": "",
        "truncated": False,
        "note": "angr decompiler and radare2 unavailable or function could not be analyzed",
    }


def extract_cfg_and_esil(
    elf_path: Path | None,
    address: int,
    *,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Extract basic-block CFG edges and ESIL read/write effects for ``address``."""
    if elf_path is None or not elf_path.is_file() or not r2_available():
        return {
            "engine": "unavailable",
            "address": address,
            "blocks": [],
            "edges": [],
            "branch_count": 0,
            "written_regs": [],
            "read_regs": [],
            "mem_writes": 0,
            "mem_reads": 0,
            "immediates": [],
        }
    raw = _run_r2_command(elf_path, f"s {address:#x}; af; agfj", timeout=timeout)
    if not raw or not raw.strip():
        return {
            "engine": "radare2-agfj",
            "address": address,
            "blocks": [],
            "edges": [],
            "branch_count": 0,
            "written_regs": [],
            "read_regs": [],
            "mem_writes": 0,
            "mem_reads": 0,
            "immediates": [],
        }
    try:
        graphs = json.loads(raw.strip())
    except ValueError:
        return {
            "engine": "radare2-agfj",
            "address": address,
            "blocks": [],
            "edges": [],
            "branch_count": 0,
            "written_regs": [],
            "read_regs": [],
            "mem_writes": 0,
            "mem_reads": 0,
            "immediates": [],
        }
    if not isinstance(graphs, list) or not graphs:
        return {
            "engine": "radare2-agfj",
            "address": address,
            "blocks": [],
            "edges": [],
            "branch_count": 0,
            "written_regs": [],
            "read_regs": [],
            "mem_writes": 0,
            "mem_reads": 0,
            "immediates": [],
        }
    fn_graph = graphs[0] if isinstance(graphs[0], dict) else {}
    blocks_out: list[dict[str, Any]] = []
    edges_out: list[dict[str, Any]] = []
    written_regs: set[str] = set()
    read_regs: set[str] = set()
    immediates: set[int] = set()
    mem_writes = 0
    mem_reads = 0
    branch_count = 0

    for blk in fn_graph.get("blocks") or []:
        if not isinstance(blk, dict):
            continue
        offset = blk.get("offset")
        ops = blk.get("ops") or []
        blk_ops_summary: list[dict[str, Any]] = []
        for op in ops[:32]:
            if not isinstance(op, dict):
                continue
            esil = str(op.get("esil") or "")
            eff = parse_esil_effects(esil)
            written_regs.update(eff["written_regs"])
            read_regs.update(eff["read_regs"])
            immediates.update(eff["immediates"])
            if eff["mem_write"]:
                mem_writes += 1
            if eff["mem_read"]:
                mem_reads += 1
            blk_ops_summary.append({
                "offset": op.get("offset"),
                "disasm": op.get("opcode") or op.get("disasm") or "",
                "type": op.get("type") or "",
                "esil": esil,
            })
        blocks_out.append({
            "offset": offset,
            "offset_hex": f"{offset:#x}" if isinstance(offset, int) else None,
            "size": blk.get("size"),
            "jump": blk.get("jump"),
            "fail": blk.get("fail"),
            "ops": blk_ops_summary,
        })
        if isinstance(blk.get("jump"), int):
            edges_out.append({"from": offset, "to": blk["jump"], "kind": "jump"})
        if isinstance(blk.get("fail"), int):
            edges_out.append({"from": offset, "to": blk["fail"], "kind": "fail"})
            branch_count += 1

    return {
        "engine": "radare2-agfj",
        "address": address,
        "name": fn_graph.get("name"),
        "blocks": blocks_out[:64],
        "edges": edges_out[:128],
        "branch_count": branch_count,
        "written_regs": sorted(written_regs),
        "read_regs": sorted(read_regs),
        "mem_writes": mem_writes,
        "mem_reads": mem_reads,
        "immediates": sorted(immediates),
    }


def extract_instruction_window_esil(
    elf_path: Path | None,
    address: int,
    *,
    num_instructions: int = 24,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Disassemble a bounded instruction window with ESIL effects via ``radare2``."""
    if elf_path is None or not elf_path.is_file() or not r2_available():
        return []
    raw = _run_r2_command(
        elf_path,
        f"s {address:#x}; pdj {max(1, min(int(num_instructions), 128))}",
        timeout=timeout,
    )
    if not raw or not raw.strip():
        return []
    try:
        items = json.loads(raw.strip())
    except ValueError:
        return []
    out: list[dict[str, Any]] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        esil = str(item.get("esil") or "")
        out.append({
            "offset": item.get("offset"),
            "opcode": item.get("opcode") or item.get("disasm") or "",
            "type": item.get("type") or "",
            "esil": esil,
            "effects": parse_esil_effects(esil),
        })
    return out
