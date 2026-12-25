"""Endpoint-level impact scope, Xref/pseudo-C views, and cutset planner (Design-2).

Supports both real ``mips32_dataflow`` / ``EvidenceSession`` payloads
(``input_lookups``, ``direct_source_consumers``, ``derived_source_consumers``,
dict ``function``, ``ascii``, ``stack_buffer``, ``callee_internal_stack_buffer``)
and simplified synthetic payloads.  Follows direct internal callees up to
``max_hops`` hops, accepts agent-discovered ``custom_sources`` / ``custom_sinks``
and ``confirmed_runtime_sites`` (removing hard dependence on vendor API names),
and filters out clearly local-only constant calls from mandatory cutsets.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable

from ..errors import RepairError
from .binary_decompiler import extract_cfg_and_esil

if TYPE_CHECKING:
    from .query import EvidenceSession

IMPACT_SCOPE_SCHEMA = "endpoint-impact-scope-v1"
COPY_FORMAT_SINKS = frozenset({
    "sprintf", "snprintf", "vsprintf", "strcpy", "strncpy",
    "strcat", "strncat", "memcpy", "memmove", "gets", "sscanf",
})
COMMAND_SINKS = frozenset({
    "system", "popen", "_system", "execl", "execlp", "execle",
    "execv", "execvp", "execve",
})
OUTPUT_REFLECTION_SINKS = frozenset({
    "printf", "fprintf", "dprintf", "fputs", "puts", "fwrite", "send", "write",
})
PATH_SINKS = frozenset({
    "open", "openat", "fopen", "freopen", "stat", "lstat", "access", "unlink", "rename",
})
INPUT_LOOKUP_CALLEES = frozenset({
    "getenv", "fgets", "gets", "read", "recv",
})
_INPUT_GETTER_STEMS = ("getvar", "get_param", "get_cgi", "tolstring", "nvram_get", "nvram_safe_get", "xmldbc_get", "sobj_get")
_COMMAND_EXEC_STEMS = ("dosystem", "twsystem", "systemcmd", "exec_cmd", "runcmd")
_OUTPUT_WRITER_STEMS = ("webswrite", "sobj_add_string", "xmldbc_set")
_EXTERNAL_STUBS = (
    COPY_FORMAT_SINKS | COMMAND_SINKS | OUTPUT_REFLECTION_SINKS | PATH_SINKS | INPUT_LOOKUP_CALLEES
    | frozenset({"strlen", "strcmp", "strncmp", "strchr", "strrchr", "memset", "malloc", "free", "atoi"})
)
_FMT_SPEC_RE = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[hlLqjzt]*[sScCdDiIuUxXoOpfFeEgG%]")
_STRING_FMT_RE = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[sS]")


def _matches_callee_category(callee: str, category: str) -> bool:
    low = callee.lower()
    if category == "copy_format":
        return low in COPY_FORMAT_SINKS
    if category == "command":
        return low in COMMAND_SINKS or any(stem in low for stem in _COMMAND_EXEC_STEMS)
    if category == "output":
        return low in OUTPUT_REFLECTION_SINKS or any(stem in low for stem in _OUTPUT_WRITER_STEMS)
    if category == "path":
        return low in PATH_SINKS
    return any(_matches_callee_category(low, cat) for cat in ("copy_format", "command", "output", "path"))


def _looks_like_input_getter(callee: str) -> bool:
    low = callee.lower()
    return low in INPUT_LOOKUP_CALLEES or any(stem in low for stem in _INPUT_GETTER_STEMS)


def normalize_func_meta(
    entry: dict[str, Any],
    *,
    fallback_addr: int | None = None,
) -> tuple[int | None, str | None]:
    """Extract normalized ``(function_start, function_name)`` from nested or flat metadata."""
    func = entry.get("function")
    if isinstance(func, dict):
        start = func.get("start") or func.get("address") or entry.get("function_start") or fallback_addr
        valid_start = start if isinstance(start, int) and start > 0 else None
        raw_name = func.get("name") or entry.get("name")
        name = (
            str(raw_name)
            if isinstance(raw_name, str) and raw_name
            else (f"func_{valid_start:#x}" if valid_start is not None else None)
        )
        return valid_start, name
    start = entry.get("function_start") or entry.get("function_address") or entry.get("start") or fallback_addr
    valid_start = start if isinstance(start, int) and start > 0 else None
    raw_name = func if isinstance(func, str) and func else entry.get("name")
    name = (
        str(raw_name)
        if isinstance(raw_name, str) and raw_name
        else (f"func_{valid_start:#x}" if valid_start is not None else None)
    )
    return valid_start, name


_normalize_func_meta = normalize_func_meta


def _call_site_address(call: dict[str, Any]) -> int | None:
    for key in ("entry_vaddr", "vaddr", "redirect_vaddr", "site", "address"):
        val = call.get(key)
        if isinstance(val, int) and val > 0:
            return val
    return None


def _estimate_format_prefix_bytes(call_args: dict[str, Any]) -> tuple[int, str | None]:
    """Return ``(static_prefix_bytes, format_string_or_None)`` from call_arguments."""
    arguments = call_args.get("arguments")
    if not isinstance(arguments, list):
        return 0, None
    for arg in arguments:
        if not isinstance(arg, dict):
            continue
        text = arg.get("resolved_string") or arg.get("string") or arg.get("ascii")
        if isinstance(text, str) and "%" in text:
            stripped = _FMT_SPEC_RE.sub("", text)
            return len(stripped.encode("utf-8", errors="replace")), text
    return 0, None


def extract_capacity_bytes(arg_flow: dict[str, Any], call_args: dict[str, Any]) -> int | None:
    """Extract conservative destination buffer capacity across real and synthetic schemas."""
    for source in (arg_flow, call_args):
        if not isinstance(source, dict):
            continue
        for key in (
            "destination_capacity",
            "buffer_capacity",
            "capacity_bytes",
            "max_bytes",
            "safe_max_offset",
        ):
            val = source.get(key)
            if isinstance(val, int) and val > 0:
                return val
        for obj_key in (
            "capacity",
            "stack_buffer",
            "callee_internal_stack_buffer",
            "downstream_callee_stack_buffer",
        ):
            cap_obj = source.get(obj_key)
            if isinstance(cap_obj, dict):
                for key in ("bytes", "capacity", "size", "max_bytes", "estimated_bytes", "buffer_size"):
                    val = cap_obj.get(key)
                    if isinstance(val, int) and val > 0:
                        return val
        args_list = source.get("arguments")
        if isinstance(args_list, list):
            for arg in args_list:
                if not isinstance(arg, dict):
                    continue
                for obj_key in ("capacity", "stack_buffer", "callee_internal_stack_buffer"):
                    cap_obj = arg.get(obj_key)
                    if isinstance(cap_obj, dict):
                        for key in ("bytes", "capacity", "size", "max_bytes", "estimated_bytes", "buffer_size"):
                            val = cap_obj.get(key)
                            if isinstance(val, int) and val > 0:
                                return val
    return None


_extract_capacity_bytes = extract_capacity_bytes


def _classify_taint_confidence(
    *,
    site: int,
    callee: str,
    fmt_string: str | None,
    call_args: dict[str, Any],
    preceding_sources: list[int],
    direct_sites: set[int],
    derived_sites: set[int],
    runtime_sites: set[int],
    custom_sink_names: set[str],
    custom_sink_sites: set[int],
    hop_depth: int,
) -> str:
    """Separate tainted sinks from obviously innocent local-only constant calls."""
    if site in direct_sites or site in runtime_sites or site in custom_sink_sites or callee in custom_sink_names:
        return "confirmed"
    if site in derived_sites:
        return "derived"
    # Filter clearly innocent local formatting (e.g. sprintf(buf, "%d", 80)) with no %s.
    if callee in {"sprintf", "snprintf"} and isinstance(fmt_string, str) and not _STRING_FMT_RE.search(fmt_string):
        args = call_args.get("arguments")
        if isinstance(args, list) and args:
            non_fmt_args = [
                a for a in args[1:]
                if isinstance(a, dict) and str(a.get("ascii") or "") != fmt_string
            ]
            if all(a.get("kind") in {"immediate", "constant_string", "literal"} for a in non_fmt_args):
                return "unlikely_local_only"
        elif not _STRING_FMT_RE.search(fmt_string):
            return "unlikely_local_only"
    # Filter any copy/format or command sink whose source arguments are purely constant/literal.
    args = call_args.get("arguments")
    if isinstance(args, list) and args:
        if callee in COPY_FORMAT_SINKS:
            src_slice = args[1:]
        elif _matches_callee_category(callee, "command"):
            src_slice = args[:1]
        else:
            src_slice = []
        if src_slice and all(
            isinstance(a, dict) and a.get("kind") in {"immediate", "constant_string", "literal", "address"}
            for a in src_slice
        ):
            return "unlikely_local_only"
    if preceding_sources or hop_depth > 0:
        return "derived"
    return "derived"


def _safe_query(session: EvidenceSession, query: dict[str, Any]) -> dict[str, Any] | None:
    try:
        fn = getattr(session, "handle", None) or getattr(session, "execute")
        return fn(query)
    except RepairError:
        return None


def _collect_function_calls(session: EvidenceSession, func_addr: int, *, limit: int = 200) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    offset = 0
    while len(calls) < limit:
        page = _safe_query(
            session,
            {"op": "function_calls", "address": func_addr, "offset": offset, "limit": min(100, limit - len(calls))},
        )
        if not page:
            break
        batch = page.get("calls") or []
        if not isinstance(batch, list) or not batch:
            break
        calls.extend(item for item in batch if isinstance(item, dict))
        if not page.get("truncated"):
            break
        next_offset = page.get("next_offset")
        if not isinstance(next_offset, int) or next_offset <= offset:
            break
        offset = next_offset
    return calls


def _split_custom_refs(items: Iterable[int | str]) -> tuple[set[int], set[str]]:
    sites: set[int] = set()
    names: set[str] = set()
    for item in items:
        if isinstance(item, int) and item > 0:
            sites.add(item)
        elif isinstance(item, str) and item.strip():
            raw = item.strip()
            if raw.lower().startswith("0x"):
                try:
                    sites.add(int(raw, 16))
                    continue
                except ValueError:
                    pass
            names.add(raw.lower())
    return sites, names


def analyze_endpoint_impact_scope(
    session: EvidenceSession,
    *,
    source_fields: Iterable[str],
    anchor_addresses: Iterable[int] = (),
    sink_category: str = "all",
    max_functions: int = 8,
    max_hops: int = 2,
    custom_sources: Iterable[int | str] = (),
    custom_sinks: Iterable[int | str] = (),
    confirmed_runtime_sites: Iterable[int] = (),
    elf_path: Path | None = None,
) -> dict[str, Any]:
    """Enumerate impacted functions, trigger paths, CFG branches, and tainted sinks."""
    fields = [str(f).strip() for f in source_fields if isinstance(f, str) and str(f).strip()]
    custom_src_sites, custom_src_names = _split_custom_refs(custom_sources)
    custom_sink_sites, custom_sink_names = _split_custom_refs(custom_sinks)
    runtime_sites = {int(s) for s in confirmed_runtime_sites if isinstance(s, int) and s > 0}

    func_map: dict[int, dict[str, Any]] = {}
    hop_depth_map: dict[int, int] = {}
    upstream_sources: list[dict[str, Any]] = []
    direct_sites: set[int] = set()
    derived_sites: set[int] = set()

    def _enqueue_func(start: int, name: str, discovery: str, depth: int) -> None:
        if start <= 0 or start in func_map:
            return
        func_map[start] = {"start": start, "name": name, "discovery": discovery, "hop_depth": depth}
        hop_depth_map[start] = depth

    for field in fields:
        flow = _safe_query(session, {"op": "request_source_dataflow", "field": field})
        if not isinstance(flow, dict):
            continue
        for key in ("input_lookups", "matches", "calls"):
            for entry in flow.get(key) or []:
                if not isinstance(entry, dict):
                    continue
                func_start, func_name = _normalize_func_meta(entry)
                site = _call_site_address(entry)
                if site is not None and not any(s["site"] == site for s in upstream_sources):
                    upstream_sources.append({
                        "field": field,
                        "site": site,
                        "site_hex": f"{site:#x}",
                        "function": func_name,
                        "function_start": func_start,
                        "callee": entry.get("callee") or entry.get("target_name"),
                        "redirectable": bool(entry.get("redirectable", True)),
                    })
                if func_start is not None:
                    _enqueue_func(func_start, func_name or f"func_{func_start:#x}", f"source_field:{field}", 0)
        for key, bucket in (
            ("direct_source_consumers", direct_sites),
            ("derived_source_consumers", derived_sites),
        ):
            for consumer in flow.get(key) or []:
                if not isinstance(consumer, dict):
                    continue
                site = _call_site_address(consumer)
                if site is not None:
                    bucket.add(site)
                func_start, func_name = _normalize_func_meta(consumer)
                if func_start is not None:
                    _enqueue_func(func_start, func_name or f"func_{func_start:#x}", f"{key}:{field}", 0)

    for addr in list(anchor_addresses) + sorted(custom_src_sites) + sorted(custom_sink_sites) + sorted(runtime_sites):
        if not isinstance(addr, int) or addr <= 0:
            continue
        info = _safe_query(session, {"op": "containing_function", "address": addr})
        if isinstance(info, dict):
            start, name = normalize_func_meta(info, fallback_addr=addr)
            if start is not None:
                _enqueue_func(start, name or f"func_{start:#x}", f"anchor:{addr:#x}", 0)

    # Multi-hop BFS expansion across internal helper callees.
    queue = list(func_map.values())
    discovered_sinks: list[dict[str, Any]] = []
    seen_sinks: set[int] = set()
    visited_funcs: set[int] = set()
    primary_field = fields[0] if fields else ""

    while queue and len(visited_funcs) < max_functions:
        func = queue.pop(0)
        func_start = func["start"]
        if func_start in visited_funcs:
            continue
        visited_funcs.add(func_start)
        depth = hop_depth_map.get(func_start, 0)
        calls = _collect_function_calls(session, func_start)
        func_sources: list[int] = []

        for call in calls:
            callee = str(call.get("callee") or call.get("target_name") or "").lower()
            site = _call_site_address(call)
            if site is None:
                continue
            target = call.get("target")
            if (
                depth < max_hops
                and isinstance(target, int)
                and target > 0
                and target not in func_map
                and len(func_map) < max_functions
                and callee not in _EXTERNAL_STUBS
            ):
                callee_info = _safe_query(session, {"op": "containing_function", "address": target})
                if isinstance(callee_info, dict):
                    c_start, c_name = normalize_func_meta(callee_info, fallback_addr=target)
                    if c_start is not None and c_start not in func_map:
                        has_real_name = bool(c_name and not c_name.startswith("func_0x"))
                        resolved_name = c_name if has_real_name else (callee or c_name or f"func_{c_start:#x}")
                        _enqueue_func(c_start, str(resolved_name), f"callee_hop:{depth + 1}:from:{func_start:#x}", depth + 1)
                        queue.append(func_map[c_start])

            if _looks_like_input_getter(callee) or callee in custom_src_names or site in custom_src_sites:
                func_sources.append(site)
                if not any(src["site"] == site for src in upstream_sources):
                    upstream_sources.append({
                        "field": primary_field or callee,
                        "site": site,
                        "site_hex": f"{site:#x}",
                        "function": func["name"],
                        "function_start": func_start,
                        "callee": callee,
                        "redirectable": bool(call.get("redirectable", True)),
                    })

            is_hazard = (
                _matches_callee_category(callee, sink_category)
                or callee in custom_sink_names
                or site in custom_sink_sites
                or site in direct_sites
                or site in runtime_sites
            )
            if not is_hazard or site in seen_sinks:
                continue
            seen_sinks.add(site)
            call_args = _safe_query(session, {"op": "call_arguments", "address": site}) or {}
            arg_flow = (
                _safe_query(session, {"op": "argument_flow", "address": site, "field": primary_field}) or {}
                if primary_field
                else {}
            )
            capacity = _extract_capacity_bytes(arg_flow, call_args)
            prefix_bytes, fmt_string = _estimate_format_prefix_bytes(call_args)
            confidence = _classify_taint_confidence(
                site=site,
                callee=callee,
                fmt_string=fmt_string,
                call_args=call_args,
                preceding_sources=func_sources,
                direct_sites=direct_sites,
                derived_sites=derived_sites,
                runtime_sites=runtime_sites,
                custom_sink_names=custom_sink_names,
                custom_sink_sites=custom_sink_sites,
                hop_depth=depth,
            )
            discovered_sinks.append({
                "site": site,
                "site_hex": f"{site:#x}",
                "function": func["name"],
                "function_start": func_start,
                "callee": callee or "custom_sink",
                "hop_depth": depth,
                "taint_confidence": confidence,
                "redirectable": bool(call.get("redirectable", True)),
                "destination_capacity": capacity,
                "format_prefix_bytes": prefix_bytes,
                "return_value_usage": call_args.get("return_value_usage") or arg_flow.get("return_value_usage") or {},
                "bytes_hex": call.get("bytes_hex") or call_args.get("bytes_hex"),
                "preceding_sources": list(func_sources),
            })

    discovered_sinks.sort(key=lambda item: (item["function_start"], item["site"]))
    impacted_functions = list(func_map.values())

    # Enrich functions with CFG branch counts via radare2 when an ELF path is available.
    cfg_summary_by_func: dict[int, dict[str, Any]] = {}
    if elf_path is not None and elf_path.is_file():
        for func in impacted_functions:
            cfg = extract_cfg_and_esil(elf_path, func["start"])
            cfg_summary_by_func[func["start"]] = {
                "engine": cfg["engine"],
                "branch_count": cfg["branch_count"],
                "block_count": len(cfg["blocks"]),
            }

    # Build explicit Endpoint -> Sink trigger paths (including NVRAM relay annotation).
    nvram_relays = sorted({
        str(src.get("field")) for src in upstream_sources
        if any(stem in str(src.get("callee") or "").lower() for stem in ("nvram_get", "nvram_safe_get", "xmldbc_get", "sobj_get"))
        and src.get("field")
    })
    active_sinks = [s for s in discovered_sinks if s.get("taint_confidence") != "unlikely_local_only"]
    trigger_paths: list[dict[str, Any]] = []
    for idx, sink in enumerate(active_sinks, start=1):
        cfg_meta = cfg_summary_by_func.get(sink["function_start"], {})
        trigger_paths.append({
            "path_id": f"path-{idx:02d}",
            "entry_function": sink["function"],
            "function_start": sink["function_start"],
            "sink_site": sink["site"],
            "sink_site_hex": sink["site_hex"],
            "callee": sink["callee"],
            "hop_depth": sink["hop_depth"],
            "taint_confidence": sink["taint_confidence"],
            "cfg_branch_count": cfg_meta.get("branch_count", 0),
            "cfg_engine": cfg_meta.get("engine", "static-callgraph"),
            "destination_capacity": sink["destination_capacity"],
            "format_prefix_bytes": sink["format_prefix_bytes"],
            "nvram_relays": nvram_relays,
        })

    cutset = compute_repair_cutset({
        "schema": IMPACT_SCOPE_SCHEMA,
        "source_fields": fields,
        "impacted_functions": impacted_functions,
        "upstream_sources": upstream_sources,
        "discovered_sinks": active_sinks,
    })
    return {
        "schema": IMPACT_SCOPE_SCHEMA,
        "source_fields": fields,
        "sink_category": sink_category,
        "impacted_functions": impacted_functions,
        "upstream_sources": upstream_sources,
        "discovered_sinks": discovered_sinks,
        "trigger_paths": trigger_paths,
        "nvram_relays": nvram_relays,
        "filtered_innocent_sinks": len(discovered_sinks) - len(active_sinks),
        "sink_count": len(active_sinks),
        "function_count": len(impacted_functions),
        "multi_sink_detected": len(active_sinks) > 1,
        "cutset_plan": cutset,
    }


analyze_endpoint_trigger_paths = analyze_endpoint_impact_scope


def compute_repair_cutset(
    impact_scope: dict[str, Any],
    *,
    max_edits: int = 4,
    excluded_sites: Iterable[int] = (),
) -> dict[str, Any]:
    """Compute common-dominator and complete multi-sink repair cutset options."""
    excluded_set = {int(s) for s in excluded_sites if isinstance(s, int) and s > 0}
    sinks = [
        item for item in impact_scope.get("discovered_sinks", [])
        if isinstance(item, dict)
        and isinstance(item.get("site"), int)
        and item["site"] not in excluded_set
        and item.get("redirectable", True)
        and item.get("taint_confidence", "derived") != "unlikely_local_only"
    ]
    sources = [
        item for item in impact_scope.get("upstream_sources", [])
        if isinstance(item, dict) and isinstance(item.get("site"), int) and item.get("redirectable", True)
    ]
    known_safe_lengths = [
        int(s["destination_capacity"]) - int(s.get("format_prefix_bytes", 0)) - 1
        for s in sinks
        if isinstance(s.get("destination_capacity"), int) and int(s["destination_capacity"]) > 1
    ]
    min_safe_len = max(1, min(known_safe_lengths)) if known_safe_lengths else None

    dominators: list[dict[str, Any]] = []
    if len(sinks) > 1 and sources:
        for src in sources:
            src_site = src["site"]
            dominated = [
                s["site"] for s in sinks
                if s.get("function_start") == src.get("function_start")
                and src_site in (s.get("preceding_sources") or [])
            ]
            if len(dominated) == len(sinks):
                dominators.append({
                    "site": src_site,
                    "site_hex": f"{src_site:#x}",
                    "function": src.get("function"),
                    "callee": src.get("callee"),
                    "dominated_sinks": dominated,
                    "recommended_max_len": min_safe_len,
                })

    sinks.sort(key=lambda item: (
        0 if item.get("taint_confidence") == "confirmed" else 1,
        int(item.get("hop_depth", 0)),
        int(item.get("function_start") or 0),
        int(item["site"]),
    ))
    multi_sink: list[dict[str, Any]] = []
    for sink in sinks[:max_edits]:
        cap = sink.get("destination_capacity")
        prefix = int(sink.get("format_prefix_bytes", 0))
        rec_len = max(1, int(cap) - prefix - 1) if isinstance(cap, int) and int(cap) > 1 else None
        multi_sink.append({
            "site": sink["site"],
            "site_hex": f"{sink['site']:#x}",
            "function": sink.get("function"),
            "callee": sink.get("callee"),
            "destination_capacity": cap,
            "format_prefix_bytes": prefix,
            "recommended_max_len": rec_len,
        })

    completeness = "complete" if len(sinks) <= max_edits else "truncated_to_max_edits"
    recommended = "common_dominator" if dominators else "multi_sink_cutset"
    return {
        "recommended_strategy": recommended,
        "common_dominator_candidates": dominators,
        "multi_sink_cutset": multi_sink,
        "total_redirectable_sinks": len(sinks),
        "excluded_sites": sorted(excluded_set),
        "completeness": completeness,
    }


def render_function_pseudocode(
    session: EvidenceSession,
    address: int,
    *,
    max_instructions: int = 64,
) -> dict[str, Any]:
    """Render a compact whitelist-free pseudo-C summary for a function."""
    func_info = _safe_query(session, {"op": "containing_function", "address": address}) or {}
    f_start, f_name = normalize_func_meta(func_info, fallback_addr=address)
    start = f_start or address
    name = f_name or f"func_{start:#x}"
    calls = _collect_function_calls(session, int(start), limit=60)
    inline = _safe_query(
        session, {"op": "inline_copy_sequence", "address": int(start), "max_instructions": min(256, max_instructions * 2)}
    ) or {}
    pseudo_lines = [f"// function {name} @ {int(start):#x}", f"void {name}(...) {{"]
    calls_summary: list[dict[str, Any]] = []
    for call in calls[:24]:
        site = _call_site_address(call)
        callee = str(call.get("callee") or call.get("target_name") or f"sub_{call.get('target', 0):#x}")
        cargs = _safe_query(session, {"op": "call_arguments", "address": site}) if site else None
        arg_tokens: list[str] = []
        if isinstance(cargs, dict):
            for arg in (cargs.get("arguments") or [])[:4]:
                if not isinstance(arg, dict):
                    continue
                if arg.get("ascii") or arg.get("resolved_string"):
                    arg_tokens.append(repr(arg.get("ascii") or arg.get("resolved_string")))
                elif arg.get("kind"):
                    arg_tokens.append(str(arg["kind"]))
        site_label = f"{site:#x}" if isinstance(site, int) else "unknown"
        pseudo_lines.append(f"  /* {site_label} */ {callee}({', '.join(arg_tokens)});")
        calls_summary.append({"site": site, "callee": callee, "args": arg_tokens})
    if inline.get("store_count"):
        pseudo_lines.append(
            f"  // inline stores={inline.get('store_count')} loop_backedges={inline.get('loop_backedge_count', 0)}"
        )
    pseudo_lines.append("}")
    return {
        "function": name,
        "start": int(start),
        "start_hex": f"{int(start):#x}",
        "calls_with_args": calls_summary,
        "inline_copy_summary": {
            "store_count": inline.get("store_count", 0),
            "loop_backedge_count": inline.get("loop_backedge_count", 0),
        },
        "pseudo_lines": pseudo_lines,
    }


def find_xrefs_and_callgraph(
    session: EvidenceSession,
    *,
    text: str | None = None,
    address: int | None = None,
    hops: int = 2,
) -> dict[str, Any]:
    """Resolve string/address Xrefs and bounded caller/callee neighborhoods."""
    data_addrs: list[int] = []
    referencing_funcs: dict[int, dict[str, Any]] = {}
    if isinstance(text, str) and text:
        found = _safe_query(session, {"op": "ascii_search", "text": text, "limit": 20}) or {}
        for item in found.get("matches") or found.get("addresses") or []:
            addr = item.get("address") if isinstance(item, dict) else item
            if isinstance(addr, int) and addr > 0:
                data_addrs.append(addr)
    if isinstance(address, int) and address > 0:
        data_addrs.append(address)

    for d_addr in data_addrs[:10]:
        refs = _safe_query(session, {"op": "data_references", "address": d_addr, "limit": 20}) or {}
        for ref in refs.get("references") or []:
            if not isinstance(ref, dict):
                continue
            r_addr = ref.get("vaddr") or ref.get("address")
            if isinstance(r_addr, int) and r_addr > 0:
                info = _safe_query(session, {"op": "containing_function", "address": r_addr}) or {}
                f_start, f_name = normalize_func_meta(info, fallback_addr=r_addr)
                if f_start is not None:
                    referencing_funcs[f_start] = {
                        "start": f_start,
                        "name": f_name or f"func_{f_start:#x}",
                        "ref_site": r_addr,
                    }
        if isinstance(address, int) and d_addr == address and not refs.get("references"):
            info = _safe_query(session, {"op": "containing_function", "address": d_addr}) or {}
            f_start, f_name = normalize_func_meta(info, fallback_addr=d_addr)
            if f_start is not None:
                referencing_funcs[f_start] = {
                    "start": f_start,
                    "name": f_name or f"func_{f_start:#x}",
                    "ref_site": d_addr,
                }

    edges: list[dict[str, Any]] = []
    frontier = list(referencing_funcs.keys())
    seen: set[int] = set(frontier)
    for hop in range(1, max(1, min(hops, 3)) + 1):
        next_frontier: list[int] = []
        for fn_addr in frontier[:8]:
            callers_res = _safe_query(session, {"op": "callers", "address": fn_addr, "limit": 20}) or {}
            for caller in callers_res.get("callers") or []:
                if not isinstance(caller, dict):
                    continue
                c_addr = caller.get("vaddr")
                if isinstance(c_addr, int) and c_addr > 0:
                    edges.append({"kind": "caller", "from": c_addr, "to": fn_addr, "hop": hop})
                    if c_addr not in seen:
                        seen.add(c_addr)
                        next_frontier.append(c_addr)
            calls = _collect_function_calls(session, fn_addr, limit=40)
            for call in calls:
                t_addr = call.get("target")
                if isinstance(t_addr, int) and t_addr > 0:
                    edges.append({
                        "kind": "callee",
                        "from": fn_addr,
                        "to": t_addr,
                        "callee": call.get("callee"),
                        "hop": hop,
                    })
                    if t_addr not in seen:
                        seen.add(t_addr)
                        next_frontier.append(t_addr)
        frontier = next_frontier

    return {
        "query_text": text,
        "seed_addresses": data_addrs,
        "referencing_functions": list(referencing_funcs.values()),
        "callgraph_edges": edges[:80],
    }
