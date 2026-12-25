"""Four-level static and dynamic affected-version assessment engine.

Evaluates whether candidate firmware versions or sibling models are affected by
a vulnerability captured in a ``vuln-signature-v1`` descriptor:
  L0: Asset, symlink/CGI routing, SHA256 fast path, and scope boundary triage
  L1: Cross-version / cross-architecture ELF homology via ``AnalysisView``
  L2: Static patch-presence detection (bounded sinks, pre-sink guards, capacity)
  L3: Optional hybrid rehosted reproduction and hit-marker disambiguation
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable

import yaml

from ..errors import RepairError
from ..paths import contains_or_equals
from ..storage import save_json, sha
from .text_patcher import evaluate_text_policy
from .vuln_signature import load_or_extract_signature, validate_vuln_signature

VERSION_IMPACT_REPORT_SCHEMA = "version-impact-report-v1"

IMPACT_VERDICTS = frozenset({
    "confirmed_exact_baseline",
    "confirmed_exact_patched",
    "confirmed_affected",
    "confirmed_patched",
    "static_likely_affected",
    "static_likely_patched",
    "confirmed_absent",
    "not_affected_refactored",
    "inconclusive_boundary",
    "inconclusive_route_or_env",
})

_BOUNDED_COUNTERPARTS: dict[str, tuple[str, ...]] = {
    "strcpy": ("strncpy", "strlcpy", "snprintf"),
    "strcat": ("strncat", "strlcat", "snprintf"),
    "sprintf": ("snprintf", "vsnprintf"),
    "vsprintf": ("vsnprintf", "snprintf"),
    "gets": ("fgets",),
}
_GUARD_CALLEE_EXACT = frozenset({
    "strlen", "strnlen", "strchr", "strrchr", "strspn", "strcspn", "strstr",
    "strcasestr",
})
_GUARD_CALLEE_RE = re.compile(
    r"(?:check|valid|sanitize|filter|escape|verify|whitelist|allowlist)",
    re.IGNORECASE,
)
_FALLBACK_DANGEROUS_SINKS = frozenset({
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "system", "popen",
    "printf", "fprintf", "fputs",
})
_SERVICE_SEARCH_DIRS = (
    "sbin", "bin", "usr/sbin", "usr/bin", "htdocs", "www", "web", "pfrm2.0",
)


def _fail(message: str, **details: Any) -> RepairError:
    error = RepairError("preparation_failed", message)
    error.details = details or None
    return error


def _resolve_in_rootfs(rootfs: Path, rel_path: str) -> tuple[Path | None, str | None]:
    """Resolve *rel_path* inside *rootfs* safely, following in-rootfs symlinks or aliases."""
    root_res = rootfs.resolve()
    parts = [p for p in rel_path.replace("\\", "/").lstrip("/").split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return None, None

    direct = rootfs.joinpath(*parts)
    if direct.exists() or direct.is_symlink():
        resolved = direct.resolve()
        if resolved.is_file() and contains_or_equals(root_res, resolved):
            return resolved, resolved.relative_to(root_res).as_posix()

    # Check CGI / lighttpd boot-plan aliases and unique basename hits in service dirs.
    basename = parts[-1]
    try:
        from .profiles.boot_plan import infer_boot_plan
        plan = infer_boot_plan(rootfs)
        for cand in plan.get("candidates") or []:
            if not isinstance(cand, dict):
                continue
            sup_cfg = cand.get("supervisor_config") or {}
            aliases = sup_cfg.get("cgi_aliases") or {}
            for alias_rel, target_rel in aliases.items():
                alias_clean = str(alias_rel).lstrip("/")
                target_clean = str(target_rel).lstrip("/")
                if alias_clean == "/".join(parts) or Path(alias_clean).name == basename:
                    cand_path = (rootfs / target_clean).resolve()
                    if cand_path.is_file() and contains_or_equals(root_res, cand_path):
                        return cand_path, cand_path.relative_to(root_res).as_posix()
    except (ImportError, OSError, ValueError, RepairError):
        pass

    hits: list[Path] = []
    for base_rel in _SERVICE_SEARCH_DIRS:
        base_dir = rootfs / base_rel
        if not base_dir.is_dir():
            continue
        for hit in sorted(base_dir.rglob(basename)):
            if hit.is_symlink():
                resolved = hit.resolve()
                if resolved.is_file() and contains_or_equals(root_res, resolved):
                    hits.append(resolved)
            elif hit.is_file():
                resolved = hit.resolve()
                if contains_or_equals(root_res, resolved):
                    hits.append(resolved)
    unique = list(dict.fromkeys(hits))
    if len(unique) == 1:
        return unique[0], unique[0].relative_to(root_res).as_posix()
    return None, None


def _looks_like_delta_rootfs(rootfs: Path) -> bool:
    has_bin = (rootfs / "bin").is_dir() or (rootfs / "sbin").is_dir() or (rootfs / "usr" / "bin").is_dir()
    has_lib = (rootfs / "lib").is_dir() or (rootfs / "usr" / "lib").is_dir()
    return not (has_bin and has_lib)


def _extract_firmware_to_rootfs(firmware_path: Path, work_dir: Path, brand: str) -> tuple[Path | None, str]:
    """Extract a `.bin` or `.zip` firmware image into a read-only private rootfs."""
    from .triage_adapters.container_fs import extract_container_partitions, has_container_partition
    from .triage_adapters.shrs import ShrsAdapter
    from .triage_adapters.squashfs import SquashfsAdapter

    if not firmware_path.is_file():
        return None, f"firmware_missing:{firmware_path}"

    payload_path = firmware_path
    if firmware_path.suffix.lower() == ".zip":
        with zipfile.ZipFile(firmware_path) as zf:
            members = [
                info for info in zf.infolist()
                if not info.is_dir() and not info.filename.lower().endswith((".pdf", ".txt", ".doc", ".html", ".md"))
            ]
            if not members:
                return None, "empty_firmware_zip"
            best = max(members, key=lambda info: info.file_size)
            payload_path = work_dir / Path(best.filename).name
            payload_path.write_bytes(zf.read(best.filename))

    for adapter_name, adapter_cls in (("shrs", ShrsAdapter), ("squashfs", SquashfsAdapter)):
        out_dir = work_dir / f"{adapter_name}-out"
        work_root = work_dir / f"{adapter_name}-work"
        out_dir.mkdir(parents=True, exist_ok=True)
        work_root.mkdir(parents=True, exist_ok=True)
        try:
            adapter = adapter_cls(work_root=work_root)
            rep = adapter.execute(payload_path, output=out_dir, run_id=f"impact-{uuid.uuid4().hex[:6]}", brand=brand)
            fs_path = (rep.get(adapter_name) or {}).get("rootfs")
            if fs_path and Path(fs_path).is_dir():
                return Path(fs_path), f"extracted:{adapter_name}"
        except (RepairError, OSError, ValueError):
            continue

    raw_bytes = payload_path.read_bytes()
    if has_container_partition(raw_bytes):
        stage = work_dir / "container-stage"
        stage.mkdir(parents=True, exist_ok=True)
        try:
            parts = extract_container_partitions(raw_bytes, stage)
            if parts and parts[0][1].is_dir():
                return parts[0][1], f"extracted:{parts[0][2]}"
        except (RepairError, OSError, ValueError) as exc:
            return None, f"container_extract_failed:{exc}"

    return None, "unsupported_firmware_format"


def _ascii_hits_for_analysis(analysis: Any, literal: str) -> list[int]:
    fn = getattr(analysis, "ascii_matches", None)
    if callable(fn):
        try:
            return list(fn(literal))
        except (ValueError, TypeError):
            return []
    needle = literal.encode("ascii", errors="ignore")
    if len(needle) < 2:
        return []
    hits: list[int] = []
    for seg in analysis.load_segments():
        chunk = analysis.bytes_at(seg["vaddr"], seg["filesz"])
        start = 0
        while len(hits) < 16:
            idx = chunk.find(needle, start)
            if idx < 0:
                break
            hits.append(seg["vaddr"] + idx)
            start = idx + 1
    return hits


def _safe_containing_function(analysis: Any, addr: int) -> dict | None:
    try:
        fn = analysis.containing_function(addr)
        return fn if isinstance(fn, dict) and type(fn.get("start")) is int else None
    except (ValueError, TypeError):
        return None


def _analyze_elf_homology(
    target_path: Path,
    arch: str,
    signature: dict[str, Any],
) -> dict[str, Any]:
    """L1: Locate homologous functions, Source->Sink paths, and capacity bounds."""
    from ..arch.registry import architecture_backend

    oracle = signature["oracle"]
    elf_anchors = signature["elf_anchors"]
    anchor_funcs = [f for f in elf_anchors["functions"] if f]
    anchor_callees = {c.lower() for c in elf_anchors["callees"] if c}
    anchor_producers = {c.lower() for c in elf_anchors["producer_callees"] if c}
    search_sinks = anchor_callees or set(_FALLBACK_DANGEROUS_SINKS)
    bounded_targets: set[str] = set()
    for callee in search_sinks:
        bounded_targets.update(_BOUNDED_COUNTERPARTS.get(callee, ()))

    literals = list(dict.fromkeys([*oracle["source_literals"], *oracle["trigger_fields"]]))
    primary_field = oracle["trigger_fields"][0] if oracle["trigger_fields"] else None

    backend = architecture_backend(arch)
    candidate_funcs: dict[int, dict[str, Any]] = {}

    with backend.analyze_elf(target_path) as analysis:
        for fn_name in anchor_funcs:
            for sym in analysis.matching_symbols(fn_name):
                if sym.get("name") != fn_name or not sym.get("value"):
                    continue
                fn = _safe_containing_function(analysis, int(sym["value"]))
                if fn is not None:
                    entry = candidate_funcs.setdefault(fn["start"], {
                        "func": fn, "symbol_match": False, "matched_literals": set(),
                        "lookup_match": False,
                    })
                    entry["symbol_match"] = True

        enclosing_fn = getattr(analysis, "enclosing_ascii_string", None)
        for lit in literals[:24]:
            if len(lit) < 2 or len(lit) > 128:
                continue
            for str_addr in _ascii_hits_for_analysis(analysis, lit)[:8]:
                refs = analysis.data_references(str_addr)
                if not refs and callable(enclosing_fn):
                    enc = enclosing_fn(str_addr)
                    if isinstance(enc, dict) and type(enc.get("string_start")) is int:
                        refs = analysis.data_references(enc["string_start"])
                for ref in refs[:16]:
                    ref_vaddr = ref.get("vaddr")
                    if type(ref_vaddr) is not int:
                        continue
                    fn = _safe_containing_function(analysis, ref_vaddr)
                    if fn is not None:
                        entry = candidate_funcs.setdefault(fn["start"], {
                            "func": fn, "symbol_match": False, "matched_literals": set(),
                            "lookup_match": False,
                        })
                        entry["matched_literals"].add(lit)

        if primary_field and hasattr(analysis, "request_source_dataflow"):
            try:
                src_df = analysis.request_source_dataflow(primary_field)
                for lookup in src_df.get("input_lookups") or []:
                    if isinstance(lookup, dict) and type(lookup.get("site")) is int:
                        fn = _safe_containing_function(analysis, lookup["site"])
                        if fn is not None:
                            entry = candidate_funcs.setdefault(fn["start"], {
                                "func": fn, "symbol_match": False, "matched_literals": set(),
                                "lookup_match": False,
                            })
                            entry["lookup_match"] = True
            except (ValueError, KeyError, TypeError, RepairError):
                pass

        scored: list[dict[str, Any]] = []
        for start, meta in candidate_funcs.items():
            fn = meta["func"]
            try:
                calls = analysis.function_calls(start)
            except (ValueError, TypeError):
                calls = []
            unbounded_hits: list[dict[str, Any]] = []
            bounded_hits: list[dict[str, Any]] = []
            producer_hits: list[dict[str, Any]] = []
            guard_hits: list[dict[str, Any]] = []

            for call in calls:
                cname = str(call.get("callee") or "").lower()
                if not cname:
                    continue
                if cname in search_sinks:
                    call_detail = {
                        "vaddr": call.get("vaddr"),
                        "vaddr_hex": call.get("vaddr_hex") or (
                            f"0x{call['vaddr']:08x}" if type(call.get("vaddr")) is int else None
                        ),
                        "callee": call.get("callee"),
                        "sequence": call.get("sequence"),
                        "redirectable": call.get("redirectable", True),
                        "capacity_bytes": None,
                        "arg_kinds": [],
                    }
                    vaddr = call.get("vaddr")
                    if type(vaddr) is int:
                        try:
                            carg = analysis.call_arguments(vaddr)
                            for arg in carg.get("arguments") or []:
                                if isinstance(arg, dict):
                                    call_detail["arg_kinds"].append(arg.get("kind"))
                            cap = carg.get("capacity")
                            if isinstance(cap, dict) and type(cap.get("bytes")) is int:
                                call_detail["capacity_bytes"] = int(cap["bytes"])
                        except (ValueError, KeyError, TypeError, RepairError):
                            pass
                        if call_detail["capacity_bytes"] is None and primary_field and hasattr(analysis, "argument_flow"):
                            try:
                                aflow = analysis.argument_flow(vaddr, primary_field)
                                cap = aflow.get("capacity")
                                if isinstance(cap, dict) and type(cap.get("bytes")) is int:
                                    call_detail["capacity_bytes"] = int(cap["bytes"])
                            except (ValueError, KeyError, TypeError, RepairError):
                                pass
                    unbounded_hits.append(call_detail)
                elif cname in bounded_targets:
                    bounded_hits.append({"vaddr": call.get("vaddr"), "callee": call.get("callee")})
                if cname in anchor_producers:
                    producer_hits.append({"vaddr": call.get("vaddr"), "callee": call.get("callee")})
                if (cname in _GUARD_CALLEE_EXACT or _GUARD_CALLEE_RE.search(cname)) and cname not in anchor_callees and cname not in anchor_producers:
                    guard_hits.append({"vaddr": call.get("vaddr"), "callee": call.get("callee")})

            relevant_call = bool(unbounded_hits or bounded_hits)
            has_homology = (
                (meta["symbol_match"] and (relevant_call or bool(meta["matched_literals"]) or bool(guard_hits)))
                or (bool(meta["matched_literals"]) and relevant_call)
                or (meta["lookup_match"] and relevant_call)
            )
            if not has_homology:
                continue
            score = (
                (100 if meta["symbol_match"] else 0)
                + 20 * len(meta["matched_literals"])
                + (15 if unbounded_hits else 0)
                + (15 if bounded_hits else 0)
                + (10 if producer_hits else 0)
                + (10 if meta["lookup_match"] else 0)
            )
            scored.append({
                "function": fn.get("name") or f"sub_{start:x}",
                "start": start,
                "end": fn.get("end"),
                "score": score,
                "symbol_match": meta["symbol_match"],
                "matched_literals": sorted(meta["matched_literals"]),
                "lookup_match": meta["lookup_match"],
                "unbounded_sinks": unbounded_hits,
                "bounded_sinks": bounded_hits,
                "producer_calls": producer_hits,
                "guard_calls": guard_hits,
            })

    scored.sort(key=lambda item: (-item["score"], item["start"]))
    return {
        "homologous_found": bool(scored),
        "candidates": scored[:8],
        "best_candidate": scored[0] if scored else None,
    }


def _detect_static_patch_presence(
    homology: dict[str, Any],
    signature: dict[str, Any],
) -> dict[str, Any]:
    """L2: Inspect homologous candidates for concrete vendor fix signals."""
    best = homology.get("best_candidate")
    if not isinstance(best, dict):
        return {"patched": False, "signals": [], "reasons": []}

    anchor_callees = {c.lower() for c in signature["elf_anchors"]["callees"] if c}
    anchor_unbounded = [c for c in anchor_callees if c in _BOUNDED_COUNTERPARTS]
    anchor_caps = [
        s["capacity_bytes"] for s in signature["elf_anchors"]["sites"]
        if type(s.get("capacity_bytes")) is int and s["capacity_bytes"] > 0
    ]
    guard_bounds = signature["patch_guards"]["max_lengths"]

    signals: list[str] = []
    reasons: list[str] = []

    unbounded_sinks = best.get("unbounded_sinks") or []
    bounded_sinks = best.get("bounded_sinks") or []
    guard_calls = best.get("guard_calls") or []

    # Signal 1: All anchor unbounded sinks replaced by bounded counterparts in the homologous function.
    if anchor_unbounded and not unbounded_sinks and bounded_sinks:
        signals.append("bounded_callee_replacement")
        reasons.append(
            f"Unbounded sink(s) {anchor_unbounded} absent; bounded counterpart(s) "
            f"{[b['callee'] for b in bounded_sinks]} present"
        )

    # Signal 2: A new validation/length guard call precedes the earliest homologous sink.
    sink_addrs = [s["vaddr"] for s in unbounded_sinks if type(s.get("vaddr")) is int]
    earliest_sink = min(sink_addrs) if sink_addrs else None
    pre_guards = [
        g for g in guard_calls
        if earliest_sink is None or (type(g.get("vaddr")) is int and g["vaddr"] < earliest_sink)
    ]
    if pre_guards:
        signals.append("pre_sink_guard_call")
        reasons.append(
            f"Pre-sink validation call(s) detected: {[g['callee'] for g in pre_guards]}"
        )

    # Signal 3: Destination stack buffer expanded well past anchor capacity with a bounded/guarded sink.
    if anchor_caps and (bounded_sinks or pre_guards):
        min_safe = max(max(anchor_caps) * 2, max(guard_bounds, default=0) + 1)
        for sink in unbounded_sinks:
            cap = sink.get("capacity_bytes")
            if type(cap) is int and cap >= min_safe:
                signals.append("capacity_expanded_beyond_trigger")
                reasons.append(f"Target stack capacity {cap}B >= safe threshold {min_safe}B")
                break

    return {
        "patched": bool(signals),
        "signals": signals,
        "reasons": reasons,
    }


def _assess_text_target(
    resolved_path: Path,
    signature: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Evaluate L1/L2 impact for a ``text_file`` target."""
    text = resolved_path.read_text(encoding="utf-8", errors="replace")
    anchors = signature["text_anchors"]
    policy = anchors.get("text_policy")
    edits = anchors.get("edits") or []
    detail: dict[str, Any] = {"policy_checked": False, "edit_matches": []}

    if isinstance(policy, dict):
        res = evaluate_text_policy(text, policy)
        detail["policy_checked"] = True
        detail["policy_result"] = res
        return ("static_likely_patched" if res["passed"] else "static_likely_affected"), detail

    if edits:
        old_hits = [e["old"] for e in edits if e["old"] in text]
        new_hits = [e["new"] for e in edits if e["new"] in text]
        detail["old_hits"] = len(old_hits)
        detail["new_hits"] = len(new_hits)
        if old_hits:
            return "static_likely_affected", detail
        if len(new_hits) == len(edits):
            return "static_likely_patched", detail
        return "not_affected_refactored", detail

    literals = [lit for lit in signature["oracle"]["source_literals"] if len(lit) >= 3]
    if any(lit in text for lit in literals):
        detail["matched_literals"] = [lit for lit in literals if lit in text][:8]
        return "static_likely_affected", detail
    return "not_affected_refactored", detail


def _default_reproduce(case_config: dict | str | Path, poc_plan: dict, work_dir: Path) -> dict[str, Any]:
    """Run controlled SessionSupervisor reproduction on Linux for L3 verification."""
    from ..config import load_config
    from .protocol import HTTP_ASCII_GET_HEAD_PORT80
    from .rehost import SessionControl, SessionSupervisor
    from .reproduce import reproduce_and_report
    from .session.filesystem import remove_session_tree

    cfg = load_config(case_config) if isinstance(case_config, (str, Path)) else case_config
    fw = cfg["firmware"]
    session_dir = work_dir / f"session-{uuid.uuid4().hex[:6]}"
    session_dir.mkdir(parents=True, exist_ok=True)
    qemu_user_dir = cfg.get("repair", {}).get("firmware_qemu_user_dir")
    launcher = SessionSupervisor(
        Path(fw["rootfs"]),
        session_dir,
        adapter=fw["adapter"],
        qemu_user_dir=qemu_user_dir,
        **({"base_rootfs": fw["base_rootfs"]} if fw.get("base_rootfs") else {}),
    )
    try:
        launcher.start(deadline=None)
        control = SessionControl(session_dir)
        return reproduce_and_report(
            control,
            poc_plan,
            work_dir / "reproduce",
            exit_timeout=float(fw.get("poc_request_timeout", 10)),
            default_protocol=fw.get("protocol", HTTP_ASCII_GET_HEAD_PORT80),
        )
    finally:
        launcher.stop()
        remove_session_tree(session_dir)


def _pick_probe_site(
    verdict: str,
    homology: dict[str, Any],
    signature: dict[str, Any],
) -> int | None:
    best = homology.get("best_candidate") if isinstance(homology, dict) else None
    if isinstance(best, dict):
        for sink in best.get("unbounded_sinks") or []:
            if type(sink.get("vaddr")) is int and sink.get("redirectable", True):
                return int(sink["vaddr"])
        for guard in best.get("guard_calls") or []:
            if type(guard.get("vaddr")) is int:
                return int(guard["vaddr"])
    if verdict == "confirmed_exact_baseline":
        for item in signature["elf_anchors"]["sites"]:
            if type(item.get("site")) is int:
                return int(item["site"])
    return None


def assess_single_target(
    signature: dict[str, Any],
    *,
    target_id: str = "target",
    rootfs: str | Path | None = None,
    firmware_image: str | Path | None = None,
    brand: str = "generic",
    mode: str = "static",
    case_config: dict | str | Path | None = None,
    base_rootfs: str | Path | None = None,
    reproduce_fn: Callable[[Any, dict, Path], dict[str, Any]] | None = None,
    site_hit_probe_fn: Callable[[Any, int, Path, dict], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assess whether one firmware rootfs or image is affected by *signature*."""
    sig = validate_vuln_signature(signature)
    if mode not in {"static", "hybrid"}:
        raise _fail(f"Unsupported impact assessment mode: {mode!r}")

    scratch = Path(tempfile.mkdtemp(prefix="repair-impact-"))
    try:
        extraction_info: str | None = None
        if rootfs is not None:
            rootfs_path = Path(rootfs)
            if not rootfs_path.is_dir():
                return {
                    "target_id": target_id,
                    "verdict": "inconclusive_boundary",
                    "reason": f"Rootfs directory not found: {rootfs_path}",
                    "layers": {"l0": {"status": "missing_rootfs"}},
                }
        elif firmware_image is not None:
            rootfs_path, extraction_info = _extract_firmware_to_rootfs(
                Path(firmware_image), scratch, brand
            )
            if rootfs_path is None:
                return {
                    "target_id": target_id,
                    "verdict": "inconclusive_boundary",
                    "reason": extraction_info,
                    "layers": {"l0": {"status": "extract_failed", "detail": extraction_info}},
                }
        else:
            raise _fail(f"Target {target_id!r} requires either rootfs or firmware_image")

        resolved_path, resolved_rel = _resolve_in_rootfs(rootfs_path, sig["target_rel"])
        if resolved_path is None or resolved_rel is None:
            is_delta = _looks_like_delta_rootfs(rootfs_path)
            verdict = "inconclusive_boundary" if is_delta else "confirmed_absent"
            return {
                "target_id": target_id,
                "verdict": verdict,
                "reason": (
                    f"Sparse/delta rootfs missing {sig['target_rel']}"
                    if is_delta else f"Target and routing aliases absent: {sig['target_rel']}"
                ),
                "layers": {"l0": {"status": verdict, "extraction": extraction_info}},
            }

        target_sha = sha(resolved_path)
        l0_info: dict[str, Any] = {
            "resolved_rel": resolved_rel,
            "target_sha256": target_sha,
            "extraction": extraction_info,
        }

        if sig["baseline_sha256"] and target_sha == sig["baseline_sha256"]:
            verdict = "confirmed_exact_baseline"
            l1_info: dict[str, Any] = {"exact_match": "baseline"}
            l2_info: dict[str, Any] = {"patched": False, "signals": []}
            rehost_boundary = None
        elif sig["candidate_sha256"] and target_sha == sig["candidate_sha256"]:
            return {
                "target_id": target_id,
                "verdict": "confirmed_exact_patched",
                "reason": "Target SHA256 matches validated candidate patch artifact",
                "layers": {"l0": l0_info, "l1": {"exact_match": "candidate"}},
            }
        elif sig["target_kind"] == "text_file":
            verdict, text_detail = _assess_text_target(resolved_path, sig)
            return {
                "target_id": target_id,
                "verdict": verdict,
                "reason": f"Text target evaluated via {'text_policy' if text_detail.get('policy_checked') else 'text_anchors'}",
                "layers": {"l0": l0_info, "l1": text_detail, "l2": text_detail},
            }
        else:
            from ..arch.platforms import architecture_for_elf_bytes
            from .scope_diagnosis import diagnose_firmware_boundary

            head = resolved_path.read_bytes()[:4096]
            arch = architecture_for_elf_bytes(head, strict_abi=True)
            base_path = Path(base_rootfs) if base_rootfs else None
            scope = diagnose_firmware_boundary(
                rootfs_path, resolved_rel, target_kind="elf", base_rootfs=base_path
            )
            l0_info["architecture"] = arch
            l0_info["scope"] = scope

            if arch is None:
                return {
                    "target_id": target_id,
                    "verdict": "inconclusive_boundary",
                    "reason": scope.get("reason") or "Unregistered or non-ELF target binary",
                    "layers": {"l0": l0_info},
                }

            rehost_boundary = None if scope.get("supported") else scope.get("boundary")
            l1_info = _analyze_elf_homology(resolved_path, arch, sig)
            if not l1_info["homologous_found"]:
                return {
                    "target_id": target_id,
                    "verdict": "not_affected_refactored",
                    "reason": "Target binary lacks homologous source literals and sink functions",
                    "layers": {"l0": l0_info, "l1": l1_info},
                }
            l2_info = _detect_static_patch_presence(l1_info, sig)
            verdict = "static_likely_patched" if l2_info["patched"] else "static_likely_affected"

        # L3: Hybrid dynamic reproduction + hit-marker disambiguation when enabled.
        l3_info: dict[str, Any] = {"executed": False}
        if mode == "hybrid" and rehost_boundary is None and sig.get("poc_plan"):
            runner = reproduce_fn or (_default_reproduce if case_config is not None else None)
            if runner is not None:
                l3_info["executed"] = True
                try:
                    repro = runner(case_config, sig["poc_plan"], scratch / "l3")
                except (RepairError, OSError, ValueError) as exc:
                    l3_info["error"] = f"{type(exc).__name__}: {exc}"
                else:
                    l3_info["reproduction"] = repro
                    if repro.get("confirmed") is True:
                        verdict = "confirmed_affected"
                    else:
                        probe_site = _pick_probe_site(verdict, l1_info, sig)
                        l3_info["probe_site"] = probe_site
                        if probe_site is not None and site_hit_probe_fn is not None:
                            try:
                                probe = site_hit_probe_fn(
                                    case_config, probe_site, scratch / "l3-probe", sig["poc_plan"]
                                )
                            except (RepairError, OSError, ValueError) as exc:
                                l3_info["probe_error"] = f"{type(exc).__name__}: {exc}"
                                if verdict != "static_likely_patched":
                                    verdict = "inconclusive_route_or_env"
                            else:
                                l3_info["site_probe"] = probe
                                if probe.get("outcome") == "hit" or probe.get("marker_found") is True:
                                    verdict = "confirmed_patched"
                                else:
                                    verdict = "inconclusive_route_or_env"
                        elif verdict != "static_likely_patched":
                            verdict = "inconclusive_route_or_env"

        return {
            "target_id": target_id,
            "verdict": verdict,
            "reason": (
                "; ".join(l2_info.get("reasons") or [])
                if verdict in {"static_likely_patched", "confirmed_patched"} and l2_info.get("reasons")
                else f"Classified at {verdict}"
            ),
            "layers": {
                "l0": l0_info,
                "l1": l1_info,
                "l2": l2_info,
                **({"l3": l3_info} if l3_info["executed"] else {}),
            },
        }
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def load_impact_targets_manifest(manifest_path: str | Path) -> list[dict[str, Any]]:
    """Load a YAML/JSON list of candidate firmware targets, resolving relative paths."""
    path = Path(manifest_path).resolve()
    if not path.is_file():
        raise _fail(f"Impact targets manifest not found: {path}")
    raw_text = path.read_text(encoding="utf-8")
    loaded = (
        json.loads(raw_text)
        if path.suffix.lower() == ".json"
        else yaml.safe_load(raw_text)
    )
    if isinstance(loaded, dict):
        items = loaded.get("targets")
    elif isinstance(loaded, list):
        items = loaded
    else:
        items = None
    if not isinstance(items, list) or not items:
        raise _fail("Impact manifest must define a non-empty 'targets' list")

    base_dir = path.parent
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise _fail(f"Manifest target[{idx}] must be an object")
        entry: dict[str, Any] = {
            "id": str(item.get("id") or f"target-{idx + 1}"),
            "brand": str(item.get("brand") or "generic"),
        }
        for pkey in ("rootfs", "firmware", "case_config", "base_rootfs"):
            raw_val = item.get(pkey)
            if isinstance(raw_val, str) and raw_val.strip():
                p = Path(raw_val)
                entry[pkey] = str((p if p.is_absolute() else base_dir / p).resolve())
        if "rootfs" not in entry and "firmware" not in entry:
            raise _fail(f"Manifest target {entry['id']!r} must set 'rootfs' or 'firmware'")
        normalized.append(entry)
    return normalized


def assess_version_impact(
    signature_source: dict[str, Any] | str | Path,
    targets: list[dict[str, Any]],
    *,
    mode: str = "static",
    output_dir: str | Path | None = None,
    reproduce_fn: Callable[[Any, dict, Path], dict[str, Any]] | None = None,
    site_hit_probe_fn: Callable[[Any, int, Path, dict], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assess a list of firmware targets against *signature_source* and persist report."""
    signature = (
        validate_vuln_signature(signature_source)
        if isinstance(signature_source, dict)
        else load_or_extract_signature(signature_source)
    )
    if not targets:
        raise _fail("At least one target is required for version impact assessment")

    results: list[dict[str, Any]] = []
    for idx, target in enumerate(targets):
        res = assess_single_target(
            signature,
            target_id=str(target.get("id") or f"target-{idx + 1}"),
            rootfs=target.get("rootfs"),
            firmware_image=target.get("firmware"),
            brand=str(target.get("brand") or "generic"),
            mode=mode,
            case_config=target.get("case_config"),
            base_rootfs=target.get("base_rootfs"),
            reproduce_fn=reproduce_fn,
            site_hit_probe_fn=site_hit_probe_fn,
        )
        results.append(res)

    counts = Counter(item["verdict"] for item in results)
    summary = {
        "total": len(results),
        "by_verdict": dict(sorted(counts.items())),
        "affected_ids": [
            item["target_id"] for item in results
            if item["verdict"] in {"confirmed_exact_baseline", "confirmed_affected", "static_likely_affected"}
        ],
        "patched_ids": [
            item["target_id"] for item in results
            if item["verdict"] in {"confirmed_exact_patched", "confirmed_patched", "static_likely_patched"}
        ],
        "absent_or_refactored_ids": [
            item["target_id"] for item in results
            if item["verdict"] in {"confirmed_absent", "not_affected_refactored"}
        ],
        "inconclusive_ids": [
            item["target_id"] for item in results
            if item["verdict"] in {"inconclusive_boundary", "inconclusive_route_or_env"}
        ],
    }

    report = {
        "schema": VERSION_IMPACT_REPORT_SCHEMA,
        "mode": mode,
        "signature_id": signature["signature_id"],
        "target_rel": signature["target_rel"],
        "target_kind": signature["target_kind"],
        "summary": summary,
        "results": results,
    }
    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        save_json(out / "vuln-signature.json", signature)
        save_json(out / "impact-report.json", report)
    return report
