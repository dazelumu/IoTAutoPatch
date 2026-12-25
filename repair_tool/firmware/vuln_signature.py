"""Deterministic extraction and validation of vulnerability evidence signatures.

Exports a portable, address-independent ``vuln-signature-v1`` descriptor from a
completed ``repair run`` directory or an archived case card so downstream
affected-version assessment can locate homologous sites and verify patches
without re-running the LLM.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import yaml

from ..errors import RepairError
from ..storage import save_json

VULN_SIGNATURE_SCHEMA = "vuln-signature-v1"


def _json_canonical(value: object) -> bytes:
    """Serialize *value* into canonical UTF-8 JSON bytes for stable hashing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SIG_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")
_SOURCE_KINDS = frozenset({"repair_run", "case_archive", "manual"})
_TARGET_KINDS = frozenset({"elf", "text_file"})

_BOUND_PATTERNS = (
    re.compile(r"\b(?:n|i|len|idx|count)\s*\+\s*1u?\s*<\s*(\d+)u?\b"),
    re.compile(r"\b(?:n|i|len|idx|count)\s*<\s*(\d+)u?\b"),
    re.compile(r"\b(?:n|i|len|idx|count)\s*<=\s*(\d+)u?\b"),
    re.compile(r"\b(?:n|i|len|idx|count)\s*>=\s*(\d+)u?\b"),
)
_CHAR_EQ_RE = re.compile(r"==\s*'(\\[nrt\\'\"0]|[^\\'])'")
_HEX_EQ_RE = re.compile(r"==\s*0x([0-9a-fA-F]{1,2})\b")
_TOKEN_TERM_RE = re.compile(r"[a-zA-Z0-9_]+\[[^\]]*\+\s*(\d+)\]\s*==\s*0x([0-9a-fA-F]{2})")
_FILLER_RUN_RE = re.compile(r"^(.)\1{15,}$")

_CHAR_UNESCAPE = {
    "\\n": "\n",
    "\\r": "\r",
    "\\t": "\t",
    "\\\\": "\\",
    "\\'": "'",
    '\\"': '"',
    "\\0": "\x00",
}


def _fail(message: str, **details: Any) -> RepairError:
    error = RepairError("preparation_failed", message)
    error.details = details or None
    return error


def _normalize_target_rel(raw: object) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise _fail("Vulnerability signature target_rel must be a non-empty string")
    cleaned = raw.replace("\\", "/").strip()
    if cleaned.startswith("/"):
        cleaned = cleaned.lstrip("/")
    parts = [part for part in cleaned.split("/") if part and part != "."]
    if not parts or any(part == ".." for part in parts):
        raise _fail(f"Vulnerability signature target_rel escapes rootfs: {raw!r}")
    return "/".join(parts)


def _norm_sha(value: object, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value.lower()):
        raise _fail(f"Invalid {label} SHA256 in vulnerability signature")
    return value.lower()


def _dedup_texts(items: list[str], *, max_items: int = 64, max_len: int = 256) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if not cleaned or len(cleaned) > max_len or cleaned in seen:
            continue
        seen.add(cleaned)
        out.append(cleaned)
        if len(out) >= max_items:
            break
    return out


def _is_useful_literal(text: str) -> bool:
    if not text or len(text) < 2 or len(text) > 96:
        return False
    if _FILLER_RUN_RE.fullmatch(text):
        return False
    try:
        text.encode("ascii")
    except UnicodeEncodeError:
        return False
    return True


def _extract_guards_from_repair_c(c_source: str) -> dict[str, Any]:
    """Extract numeric bounds, blocked characters, and multi-byte tokens from C source."""
    if not isinstance(c_source, str) or not c_source.strip():
        return {
            "max_lengths": [],
            "blocked_chars": [],
            "blocked_tokens": [],
            "primitive_kinds": [],
        }
    bounds: set[int] = set()
    for pattern in _BOUND_PATTERNS:
        for match in pattern.finditer(c_source):
            val = int(match.group(1))
            if 2 <= val <= 65536:
                bounds.add(val)

    chars: list[str] = []
    for match in _CHAR_EQ_RE.finditer(c_source):
        token = match.group(1)
        ch = _CHAR_UNESCAPE.get(token, token)
        if ch != "\x00" and ch not in chars:
            chars.append(ch)
    for match in _HEX_EQ_RE.finditer(c_source):
        code = int(match.group(1), 16)
        if code == 0:
            continue
        ch = chr(code)
        if ch not in chars:
            chars.append(ch)

    tokens: list[str] = []
    for line in c_source.splitlines():
        hits = [(int(m.group(1)), int(m.group(2), 16)) for m in _TOKEN_TERM_RE.finditer(line)]
        if len(hits) >= 2:
            hits.sort(key=lambda item: item[0])
            if [idx for idx, _ in hits] == list(range(len(hits))):
                try:
                    decoded = bytes(val for _, val in hits).decode("ascii")
                except UnicodeDecodeError:
                    decoded = ""
                if decoded and decoded not in tokens:
                    tokens.append(decoded)

    primitives: list[str] = []
    if bounds:
        primitives.append("bounds_guard")
    if chars or tokens:
        primitives.append("charset_guard")
    return {
        "max_lengths": sorted(bounds),
        "blocked_chars": chars,
        "blocked_tokens": tokens,
        "primitive_kinds": primitives,
    }


def _extract_plan_literals_and_outcome(plan: dict | None) -> tuple[str | None, list[str], list[str]]:
    """Extract expected fault outcome, trigger fields, and source literals from a PoC plan."""
    if not isinstance(plan, dict):
        return None, [], []
    outcome = plan.get("outcome") if isinstance(plan.get("outcome"), str) else None
    fields: list[str] = []
    literals: list[str] = []

    def inspect_mapping(mapping: object) -> None:
        if not isinstance(mapping, dict):
            return
        for key, val in mapping.items():
            if isinstance(key, str) and _is_useful_literal(key):
                fields.append(key)
                literals.append(key)
            if isinstance(val, str):
                stripped = val.strip()
                if stripped.startswith("{") and stripped.endswith("}"):
                    try:
                        parsed = json.loads(stripped)
                    except ValueError:
                        parsed = None
                    if isinstance(parsed, dict):
                        inspect_mapping(parsed)
                        continue
                if len(stripped) <= 48 and _is_useful_literal(stripped) and " " not in stripped:
                    literals.append(stripped)

    items = []
    for key in ("requests", "steps"):
        raw = plan.get(key)
        if isinstance(raw, list):
            items.extend(raw)
    for item in items:
        if not isinstance(item, dict):
            continue
        expect = item.get("expect")
        if outcome is None and expect in {"fatal_exit", "violation_observed"}:
            outcome = (
                "semantic_response_violation"
                if expect == "violation_observed"
                else "fatal_exit"
            )
        if item.get("marker") and outcome is None:
            outcome = "command_injection_marker"
        for sub_key in ("form", "form_dict", "query", "headers"):
            inspect_mapping(item.get(sub_key))
        path = item.get("path")
        if isinstance(path, str) and "?" in path:
            _, qstr = path.split("?", 1)
            for pair in qstr.split("&"):
                if "=" in pair:
                    k = pair.split("=", 1)[0]
                    if _is_useful_literal(k):
                        fields.append(k)
                        literals.append(k)
        elif isinstance(path, str) and path.startswith("/") and len(path) <= 64 and _is_useful_literal(path):
            literals.append(path)
        for spec_key in ("soap_action", "xml_body", "st"):
            spec = item.get(spec_key)
            if isinstance(spec, dict) and isinstance(spec.get("prefix"), str):
                prefix = spec["prefix"].strip()
                if _is_useful_literal(prefix):
                    literals.append(prefix)
            elif isinstance(spec, str) and spec.strip().startswith("<"):
                for tag in re.findall(r"<([A-Za-z0-9_:-]{2,32})[\s>/]", spec):
                    if not tag.startswith(("soap:", "xmlns")) and _is_useful_literal(tag):
                        literals.append(tag)
        if isinstance(item.get("st"), (str, dict)):
            fields.append("ssdp_st")

    return outcome, _dedup_texts(fields), _dedup_texts(literals)


def _compute_signature_id(doc: dict[str, Any]) -> str:
    core = {
        "target_kind": doc.get("target_kind"),
        "target_rel": doc.get("target_rel"),
        "baseline_sha256": doc.get("baseline_sha256"),
        "candidate_sha256": doc.get("candidate_sha256"),
        "functions": (doc.get("elf_anchors") or {}).get("functions", []),
        "callees": (doc.get("elf_anchors") or {}).get("callees", []),
        "trigger_fields": (doc.get("oracle") or {}).get("trigger_fields", []),
        "text_anchors": doc.get("text_anchors"),
    }
    return hashlib.sha256(_json_canonical(core)).hexdigest()[:32]


def validate_vuln_signature(doc: object) -> dict[str, Any]:
    """Validate and normalize a ``vuln-signature-v1`` descriptor."""
    if not isinstance(doc, dict):
        raise _fail("Vulnerability signature must be a JSON object")
    if doc.get("schema") != VULN_SIGNATURE_SCHEMA:
        raise _fail(f"Unsupported vulnerability signature schema: {doc.get('schema')!r}")
    source_kind = doc.get("source_kind")
    if source_kind not in _SOURCE_KINDS:
        raise _fail(f"Invalid signature source_kind: {source_kind!r}")
    target_kind = doc.get("target_kind")
    if target_kind not in _TARGET_KINDS:
        raise _fail(f"Invalid signature target_kind: {target_kind!r}")
    target_rel = _normalize_target_rel(doc.get("target_rel"))
    baseline_sha = _norm_sha(doc.get("baseline_sha256"), "baseline_sha256")
    candidate_sha = _norm_sha(doc.get("candidate_sha256"), "candidate_sha256")

    oracle_raw = doc.get("oracle") if isinstance(doc.get("oracle"), dict) else {}
    oracle = {
        "outcome": oracle_raw.get("outcome") if isinstance(oracle_raw.get("outcome"), str) else None,
        "trigger_fields": _dedup_texts(list(oracle_raw.get("trigger_fields") or [])),
        "source_literals": _dedup_texts(list(oracle_raw.get("source_literals") or [])),
    }

    elf_raw = doc.get("elf_anchors") if isinstance(doc.get("elf_anchors"), dict) else {}
    sites: list[dict[str, Any]] = []
    for item in elf_raw.get("sites") or []:
        if not isinstance(item, dict):
            continue
        site_val = item.get("site")
        if type(site_val) is not int or site_val < 0:
            continue
        sites.append({
            "site": site_val,
            "site_hex": f"0x{site_val:08x}",
            "callee": item.get("callee") if isinstance(item.get("callee"), str) else None,
            "function": item.get("function") if isinstance(item.get("function"), str) else None,
            "capacity_bytes": (
                int(item["capacity_bytes"])
                if type(item.get("capacity_bytes")) is int and item["capacity_bytes"] > 0
                else None
            ),
            "sequence": item.get("sequence") if isinstance(item.get("sequence"), str) else None,
        })
    elf_anchors = {
        "functions": _dedup_texts(list(elf_raw.get("functions") or [])),
        "sites": sites,
        "callees": _dedup_texts(list(elf_raw.get("callees") or [])),
        "producer_callees": _dedup_texts(list(elf_raw.get("producer_callees") or [])),
        "repair_graph_summary": (
            elf_raw.get("repair_graph_summary")
            if isinstance(elf_raw.get("repair_graph_summary"), dict)
            else None
        ),
    }

    guards_raw = doc.get("patch_guards") if isinstance(doc.get("patch_guards"), dict) else {}
    max_lengths = sorted({
        int(val) for val in (guards_raw.get("max_lengths") or [])
        if type(val) is int and val > 0
    })
    patch_guards = {
        "strategy": guards_raw.get("strategy") if isinstance(guards_raw.get("strategy"), str) else None,
        "max_lengths": max_lengths,
        "blocked_chars": _dedup_texts(list(guards_raw.get("blocked_chars") or []), max_len=4),
        "blocked_tokens": _dedup_texts(list(guards_raw.get("blocked_tokens") or [])),
        "primitive_kinds": _dedup_texts(list(guards_raw.get("primitive_kinds") or [])),
    }

    text_raw = doc.get("text_anchors") if isinstance(doc.get("text_anchors"), dict) else {}
    edits: list[dict[str, str]] = []
    for item in text_raw.get("edits") or []:
        if isinstance(item, dict) and isinstance(item.get("old"), str) and isinstance(item.get("new"), str):
            edits.append({"old": item["old"], "new": item["new"]})
    text_anchors = {
        "text_policy": text_raw.get("text_policy") if isinstance(text_raw.get("text_policy"), dict) else None,
        "edits": edits,
    }

    normalized: dict[str, Any] = {
        "schema": VULN_SIGNATURE_SCHEMA,
        "signature_id": "",
        "source_kind": source_kind,
        "run_id": doc.get("run_id") if isinstance(doc.get("run_id"), str) else None,
        "target_kind": target_kind,
        "target_rel": target_rel,
        "architecture": doc.get("architecture") if isinstance(doc.get("architecture"), str) else None,
        "protocol": doc.get("protocol") if isinstance(doc.get("protocol"), str) else None,
        "baseline_sha256": baseline_sha,
        "candidate_sha256": candidate_sha,
        "oracle": oracle,
        "elf_anchors": elf_anchors,
        "patch_guards": patch_guards,
        "text_anchors": text_anchors,
        "poc_plan": doc.get("poc_plan") if isinstance(doc.get("poc_plan"), dict) else None,
    }
    sig_id = doc.get("signature_id")
    if isinstance(sig_id, str) and _SIG_ID_RE.fullmatch(sig_id):
        normalized["signature_id"] = sig_id
    else:
        normalized["signature_id"] = _compute_signature_id(normalized)
    return normalized


def _parse_ledger_for_signature(
    entries: list[Any],
    *,
    known_sites: set[int],
    trigger_fields: list[str],
) -> dict[str, Any]:
    functions: list[str] = []
    callees: list[str] = []
    producer_callees: list[str] = []
    literals: list[str] = []
    site_details: dict[int, dict[str, Any]] = {}

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("kind") == "model_code_site":
            site_val = entry.get("site")
            if type(site_val) is int:
                info = site_details.setdefault(site_val, {"site": site_val})
                if isinstance(entry.get("callee"), str):
                    info["callee"] = entry["callee"]
                    callees.append(entry["callee"])
                if isinstance(entry.get("sequence"), str):
                    info["sequence"] = entry["sequence"]
                fn = entry.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                    info["function"] = fn["name"]
                    functions.append(fn["name"])
            continue

        query = entry.get("query")
        answer = entry.get("answer")
        if not isinstance(query, dict) or not isinstance(answer, dict):
            continue
        op = query.get("op")
        if op == "ascii_search" and isinstance(query.get("text"), str):
            if _is_useful_literal(query["text"]):
                literals.append(query["text"])
        elif op == "call_arguments":
            site_val = query.get("site") or query.get("address") or answer.get("site")
            if type(site_val) is int and (not known_sites or site_val in known_sites):
                info = site_details.setdefault(site_val, {"site": site_val})
                if isinstance(answer.get("callee"), str):
                    info["callee"] = answer["callee"]
                    callees.append(answer["callee"])
                fn = answer.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                    info["function"] = fn["name"]
                    functions.append(fn["name"])
                for arg in answer.get("arguments") or []:
                    if not isinstance(arg, dict):
                        continue
                    prod = arg.get("produced_by")
                    if isinstance(prod, dict) and isinstance(prod.get("callee"), str):
                        producer_callees.append(prod["callee"])
        elif op == "argument_flow":
            site_val = answer.get("address") or answer.get("site")
            if type(site_val) is int and (not known_sites or site_val in known_sites):
                info = site_details.setdefault(site_val, {"site": site_val})
                if isinstance(answer.get("callee"), str):
                    info["callee"] = answer["callee"]
                    callees.append(answer["callee"])
                fn = answer.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                    info["function"] = fn["name"]
                    functions.append(fn["name"])
                cap = answer.get("capacity")
                if isinstance(cap, dict) and type(cap.get("bytes")) is int and cap["bytes"] > 0:
                    info["capacity_bytes"] = int(cap["bytes"])
        elif op == "request_source_dataflow" and isinstance(answer.get("field"), str):
            if _is_useful_literal(answer["field"]):
                literals.append(answer["field"])

    graph_summary: dict[str, Any] | None = None
    return {
        "functions": _dedup_texts(functions),
        "callees": _dedup_texts(callees),
        "producer_callees": _dedup_texts(producer_callees),
        "literals": _dedup_texts(literals),
        "site_details": site_details,
        "graph_summary": graph_summary,
    }


def _read_json_if_exists(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _fail(f"Cannot parse JSON artifact {path.name}: {exc}") from exc


def extract_signature_from_run(
    run_dir: str | Path,
    *,
    allow_unvalidated: bool = False,
) -> dict[str, Any]:
    """Extract a validated ``vuln-signature-v1`` descriptor from a completed run directory."""
    root = Path(run_dir)
    if not root.is_dir():
        raise _fail(f"Run directory not found: {root}")
    report = _read_json_if_exists(root / "report.json")
    if not isinstance(report, dict):
        raise _fail(f"Missing report.json in run directory: {root}")
    if not allow_unvalidated and report.get("status") != "validated_candidate":
        raise _fail(
            f"Run {root.name} has status {report.get('status')!r}; "
            "pass allow_unvalidated=True or use a validated_candidate run"
        )
    cfg = _read_json_if_exists(root / "config.json")
    if not isinstance(cfg, dict) or not isinstance(cfg.get("firmware"), dict):
        raise _fail(f"Missing firmware config.json in run directory: {root}")
    fw = cfg["firmware"]
    target_kind = "text_file" if (
        report.get("kind") == "firmware_text" or fw.get("target_kind") == "text_file"
    ) else "elf"
    target_rel = _normalize_target_rel(report.get("target") or fw.get("target"))

    cand_doc = _read_json_if_exists(root / "final" / "candidate.json")
    if not isinstance(cand_doc, dict):
        cand_doc = {}
    patch_record = report.get("patch_record") or cand_doc.get("patch_record") or {}

    plan = (
        _read_json_if_exists(root / "poc-analysis" / "plan.json")
        or _read_json_if_exists(root / "plan.json")
        or (cand_doc.get("plan") if isinstance(cand_doc.get("plan"), dict) else None)
    )
    outcome, trigger_fields, plan_literals = _extract_plan_literals_and_outcome(plan)

    baseline_sha = (
        patch_record.get("baseline_sha256")
        or cand_doc.get("baseline_sha256")
        or report.get("baseline_sha256")
    )
    candidate_sha = (
        patch_record.get("candidate_sha256")
        or cand_doc.get("candidate_sha256")
        or report.get("candidate_sha256")
    )

    known_sites = {
        int(val) for val in (patch_record.get("sites") or [])
        if type(val) is int and val >= 0
    }
    ledger_raw = _read_json_if_exists(root / "evidence" / "evidence-ledger.json")
    ledger_info = (
        _parse_ledger_for_signature(
            ledger_raw, known_sites=known_sites, trigger_fields=trigger_fields
        )
        if isinstance(ledger_raw, list)
        else {
            "functions": [],
            "callees": [],
            "producer_callees": [],
            "literals": [],
            "site_details": {},
            "graph_summary": None,
        }
    )

    c_sources: list[str] = []
    primitive_kinds: list[str] = []
    max_lengths: list[int] = []
    blocked_chars: list[str] = []
    blocked_tokens: list[str] = []
    strategy: str | None = None

    for artifact in patch_record.get("artifacts") or []:
        if not isinstance(artifact, dict):
            continue
        src_rel = artifact.get("source")
        if isinstance(src_rel, str):
            for base in (root / "final", root, *(sorted((root / "rounds").glob("*")) if (root / "rounds").is_dir() else [])):
                candidate_c = base / src_rel
                if candidate_c.is_file():
                    c_sources.append(candidate_c.read_text(encoding="utf-8", errors="replace"))
                    break
    if not c_sources and (root / "rounds").is_dir():
        for round_dir in sorted((root / "rounds").iterdir(), reverse=True):
            for c_path in sorted(round_dir.rglob("repair.c")):
                c_sources.append(c_path.read_text(encoding="utf-8", errors="replace"))
            prop = _read_json_if_exists(round_dir / "proposal.json")
            if isinstance(prop, dict):
                strategy = strategy or (
                    prop.get("strategy") if isinstance(prop.get("strategy"), str) else None
                )
                for edit in prop.get("edits") or []:
                    if isinstance(edit, dict) and isinstance(edit.get("source"), str):
                        c_sources.append(edit["source"])
                    prim = edit.get("primitive") if isinstance(edit, dict) else None
                    if isinstance(prim, dict):
                        if isinstance(prim.get("kind"), str):
                            primitive_kinds.append(prim["kind"])
                        if type(prim.get("max_len")) is int and prim["max_len"] > 0:
                            max_lengths.append(int(prim["max_len"]))
                        for ch in prim.get("blocked_chars") or []:
                            if isinstance(ch, str) and ch:
                                blocked_chars.append(ch)
                        for tok in prim.get("blocked_tokens") or []:
                            if isinstance(tok, str) and tok:
                                blocked_tokens.append(tok)
            if c_sources:
                break

    for c_src in c_sources:
        parsed_c = _extract_guards_from_repair_c(c_src)
        max_lengths.extend(parsed_c["max_lengths"])
        blocked_chars.extend(parsed_c["blocked_chars"])
        blocked_tokens.extend(parsed_c["blocked_tokens"])
        primitive_kinds.extend(parsed_c["primitive_kinds"])

    eq_ev = patch_record.get("equivalence_evidence") or cand_doc.get("equivalence_evidence") or {}
    if isinstance(eq_ev, dict):
        if type(eq_ev.get("capacity")) is int and eq_ev["capacity"] > 0:
            max_lengths.append(int(eq_ev["capacity"]))
        if isinstance(eq_ev.get("trigger_field"), str):
            trigger_fields.append(eq_ev["trigger_field"])
            plan_literals.append(eq_ev["trigger_field"])

    sites: list[dict[str, Any]] = []
    site_details = ledger_info["site_details"]
    for site_val in sorted(known_sites or set(site_details)):
        detail = dict(site_details.get(site_val, {"site": site_val}))
        if detail.get("capacity_bytes") is None and len(max_lengths) == 1:
            detail["capacity_bytes"] = max_lengths[0]
        sites.append(detail)

    text_anchors = {
        "text_policy": fw.get("text_policy") if isinstance(fw.get("text_policy"), dict) else None,
        "edits": cand_doc.get("edits") if isinstance(cand_doc.get("edits"), list) else [],
    }

    doc = {
        "schema": VULN_SIGNATURE_SCHEMA,
        "source_kind": "repair_run",
        "run_id": report.get("run_id") or root.name,
        "target_kind": target_kind,
        "target_rel": target_rel,
        "architecture": fw.get("architecture"),
        "protocol": fw.get("protocol") or (plan.get("protocol") if isinstance(plan, dict) else None),
        "baseline_sha256": baseline_sha,
        "candidate_sha256": candidate_sha,
        "oracle": {
            "outcome": outcome,
            "trigger_fields": _dedup_texts(trigger_fields),
            "source_literals": _dedup_texts([*plan_literals, *ledger_info["literals"]]),
        },
        "elf_anchors": {
            "functions": ledger_info["functions"],
            "sites": sites,
            "callees": ledger_info["callees"],
            "producer_callees": ledger_info["producer_callees"],
            "repair_graph_summary": ledger_info["graph_summary"],
        },
        "patch_guards": {
            "strategy": strategy,
            "max_lengths": sorted({val for val in max_lengths if val > 0}),
            "blocked_chars": _dedup_texts(blocked_chars, max_len=4),
            "blocked_tokens": _dedup_texts(blocked_tokens),
            "primitive_kinds": _dedup_texts(primitive_kinds),
        },
        "text_anchors": text_anchors,
        "poc_plan": plan if isinstance(plan, dict) else None,
    }
    return validate_vuln_signature(doc)


def _safe_ast_eval(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List):
        return [_safe_ast_eval(el) for el in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_safe_ast_eval(el) for el in node.elts)
    if isinstance(node, ast.Dict):
        return {_safe_ast_eval(k): _safe_ast_eval(v) for k, v in zip(node.keys, node.values)}
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _safe_ast_eval(node.left)
        right = _safe_ast_eval(node.right)
        if isinstance(left, str) and isinstance(right, str):
            return left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left = _safe_ast_eval(node.left)
        right = _safe_ast_eval(node.right)
        if isinstance(left, str) and isinstance(right, int) and 0 <= right <= 16384:
            return left * right
        if isinstance(right, str) and isinstance(left, int) and 0 <= left <= 16384:
            return left * right
    raise ValueError("Unsupported non-literal expression in PoC")


def _extract_case_poc_plan(case_dir: Path) -> dict | None:
    for candidate in (
        case_dir / "results" / "poc-plan.json",
        *(sorted((case_dir / "poc").glob("*.json")) if (case_dir / "poc").is_dir() else ()),
    ):
        doc = _read_json_if_exists(candidate)
        if isinstance(doc, dict):
            if isinstance(doc.get("build_plan"), dict):
                return doc["build_plan"]
            if isinstance(doc.get("requests"), list) or isinstance(doc.get("steps"), list):
                return doc
    py_poc = case_dir / "poc" / "poc_trigger.py"
    if py_poc.is_file():
        try:
            tree = ast.parse(py_poc.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            return None
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "build_plan":
                for stmt in node.body:
                    if isinstance(stmt, ast.Return) and stmt.value is not None:
                        try:
                            val = _safe_ast_eval(stmt.value)
                        except ValueError:
                            return None
                        return val if isinstance(val, dict) else None
    return None


def _parse_function_label(raw: object) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if " " in text:
        prefix, rest = text.split(" ", 1)
        if prefix in {"dynsym", "symtab", "heuristic", "symbol"}:
            return rest.strip()
    return text


def extract_signature_from_case(case_dir: str | Path) -> dict[str, Any]:
    """Extract a ``vuln-signature-v1`` descriptor from an archived case card directory."""
    root = Path(case_dir)
    if not root.is_dir():
        raise _fail(f"Case directory not found: {root}")
    result_summary = _read_json_if_exists(root / "results" / "result-summary.json") or {}
    cand_summary = _read_json_if_exists(root / "patches" / "candidate-summary.json") or {}
    cap_summary = _read_json_if_exists(root / "patches" / "capacity-summary.json") or {}
    prov_summary = _read_json_if_exists(root / "patches" / "provenance-summary.json") or {}
    proposal = _read_json_if_exists(root / "patches" / "proposal.json") or {}

    cfg_yaml: dict[str, Any] = {}
    if (root / "config").is_dir():
        for yaml_path in sorted((root / "config").glob("*.yaml")):
            loaded = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("firmware"), dict):
                cfg_yaml = loaded
                break
    fw_cfg = cfg_yaml.get("firmware") if isinstance(cfg_yaml.get("firmware"), dict) else {}
    fw_sum = result_summary.get("firmware") if isinstance(result_summary.get("firmware"), dict) else {}
    target_sum = result_summary.get("target") if isinstance(result_summary.get("target"), dict) else {}
    repair_sum = result_summary.get("repair") if isinstance(result_summary.get("repair"), dict) else {}
    run_sum = result_summary.get("run") if isinstance(result_summary.get("run"), dict) else {}

    target_kind = "text_file" if (
        fw_cfg.get("target_kind") == "text_file"
        or fw_sum.get("runtime") == "text-policy"
        or result_summary.get("kind") == "firmware_text"
    ) else "elf"

    raw_target = (
        cand_summary.get("target")
        or target_sum.get("path")
        or fw_sum.get("target")
        or fw_cfg.get("target")
    )
    target_rel = _normalize_target_rel(raw_target)
    architecture = (
        target_sum.get("architecture")
        or fw_sum.get("architecture")
        or fw_cfg.get("architecture")
    )
    protocol = (
        result_summary.get("protocol")
        or fw_sum.get("protocol")
        or fw_cfg.get("protocol")
    )
    baseline_sha = (
        cand_summary.get("baseline_sha256")
        or target_sum.get("baseline_sha256")
        or result_summary.get("baseline_sha256")
    )
    if isinstance(baseline_sha, str) and not _SHA256_RE.fullmatch(baseline_sha.lower()):
        baseline_sha = None
    candidate_sha = (
        cand_summary.get("candidate_sha256")
        or run_sum.get("candidate_sha256")
        or result_summary.get("candidate_sha256")
    )
    if isinstance(candidate_sha, str) and not _SHA256_RE.fullmatch(candidate_sha.lower()):
        candidate_sha = None

    plan = _extract_case_poc_plan(root)
    outcome, trigger_fields, plan_literals = _extract_plan_literals_and_outcome(plan)

    functions: list[str] = []
    callees: list[str] = []
    producer_callees: list[str] = []
    sites: list[dict[str, Any]] = []
    max_lengths: list[int] = []
    blocked_chars: list[str] = []
    blocked_tokens: list[str] = []
    primitive_kinds: list[str] = []

    for candidate_fn in (
        fw_sum.get("function"),
        _parse_function_label(cand_summary.get("function_recovery")),
        (cap_summary.get("source") or {}).get("lookup_function")
        if isinstance(cap_summary.get("source"), dict) else None,
    ):
        if isinstance(candidate_fn, str) and candidate_fn:
            functions.append(candidate_fn)

    for candidate_callee in (
        cand_summary.get("callee"),
        cand_summary.get("original_callee"),
        prov_summary.get("callee"),
        (cap_summary.get("source") or {}).get("callee")
        if isinstance(cap_summary.get("source"), dict) else None,
    ):
        if isinstance(candidate_callee, str) and candidate_callee:
            callees.append(candidate_callee)

    if isinstance(prov_summary.get("call_arguments"), dict):
        for arg in prov_summary["call_arguments"].values():
            if isinstance(arg, dict):
                prod = arg.get("produced_by")
                if isinstance(prod, dict) and isinstance(prod.get("callee"), str):
                    producer_callees.append(prod["callee"])

    if isinstance(cap_summary.get("source"), dict):
        fld = cap_summary["source"].get("field")
        if isinstance(fld, str) and _is_useful_literal(fld):
            trigger_fields.append(fld)
            plan_literals.append(fld)
    if isinstance(cap_summary.get("authorization"), dict):
        bound = cap_summary["authorization"].get("safe_max_offset")
        if type(bound) is int and bound > 0:
            max_lengths.append(bound)
    if isinstance(cand_summary.get("effect"), dict):
        bound = cand_summary["effect"].get("max_offset")
        if type(bound) is int and bound > 0:
            max_lengths.append(bound)

    site_vals: list[int] = []
    patch_rec = cand_summary.get("patch_record")
    if isinstance(patch_rec, dict) and isinstance(patch_rec.get("sites"), list):
        site_vals.extend(int(s) for s in patch_rec["sites"] if type(s) is int and s >= 0)
    for raw_site in (cand_summary.get("site"), repair_sum.get("site_decimal")):
        if type(raw_site) is int and raw_site >= 0 and raw_site not in site_vals:
            site_vals.append(raw_site)

    repair_c_path = root / "patches" / "repair.c"
    if repair_c_path.is_file():
        c_src = repair_c_path.read_text(encoding="utf-8", errors="replace")
        parsed_c = _extract_guards_from_repair_c(c_src)
        max_lengths.extend(parsed_c["max_lengths"])
        blocked_chars.extend(parsed_c["blocked_chars"])
        blocked_tokens.extend(parsed_c["blocked_tokens"])
        primitive_kinds.extend(parsed_c["primitive_kinds"])
    if isinstance(proposal, dict):
        for edit in proposal.get("edits") or []:
            if isinstance(edit, dict) and isinstance(edit.get("source"), str):
                parsed_c = _extract_guards_from_repair_c(edit["source"])
                max_lengths.extend(parsed_c["max_lengths"])
                blocked_chars.extend(parsed_c["blocked_chars"])
                blocked_tokens.extend(parsed_c["blocked_tokens"])
                primitive_kinds.extend(parsed_c["primitive_kinds"])

    if isinstance(repair_sum.get("strategy"), str):
        for m in re.finditer(r"(\d+)-byte", repair_sum["strategy"]):
            val = int(m.group(1))
            if 2 <= val <= 65536:
                max_lengths.append(val)

    guard_sem = cand_summary.get("guard_semantics")
    if isinstance(guard_sem, str) and not blocked_chars:
        for ch in (";", "|", "`", "$", "<", ">", "&"):
            if f" {ch} " in guard_sem or f" {ch}," in guard_sem:
                blocked_chars.append(ch)
        if "newline" in guard_sem.lower():
            blocked_chars.append("\n")
        if "backslash" in guard_sem.lower():
            blocked_chars.append("\\")
        if "double quote" in guard_sem.lower():
            blocked_chars.append('"')
        if blocked_chars and "charset_guard" not in primitive_kinds:
            primitive_kinds.append("charset_guard")

    for site_val in site_vals:
        sites.append({
            "site": site_val,
            "site_hex": f"0x{site_val:08x}",
            "callee": callees[0] if callees else None,
            "function": functions[0] if functions else None,
            "capacity_bytes": max_lengths[0] if len(max_lengths) == 1 else None,
            "sequence": cand_summary.get("call_sequence") or cand_summary.get("source_sequence"),
        })

    doc = {
        "schema": VULN_SIGNATURE_SCHEMA,
        "source_kind": "case_archive",
        "run_id": cand_summary.get("run_id") or run_sum.get("id") or result_summary.get("run_id"),
        "target_kind": target_kind,
        "target_rel": target_rel,
        "architecture": architecture,
        "protocol": protocol,
        "baseline_sha256": baseline_sha,
        "candidate_sha256": candidate_sha,
        "oracle": {
            "outcome": outcome,
            "trigger_fields": _dedup_texts(trigger_fields),
            "source_literals": _dedup_texts(plan_literals),
        },
        "elf_anchors": {
            "functions": _dedup_texts(functions),
            "sites": sites,
            "callees": _dedup_texts(callees),
            "producer_callees": _dedup_texts(producer_callees),
            "repair_graph_summary": None,
        },
        "patch_guards": {
            "strategy": (
                cand_summary.get("strategy")
                or (cand_summary.get("effect") if isinstance(cand_summary.get("effect"), str) else None)
                or repair_sum.get("strategy")
            ),
            "max_lengths": sorted({val for val in max_lengths if val > 0}),
            "blocked_chars": _dedup_texts(blocked_chars, max_len=4),
            "blocked_tokens": _dedup_texts(blocked_tokens),
            "primitive_kinds": _dedup_texts(primitive_kinds),
        },
        "text_anchors": {
            "text_policy": fw_cfg.get("text_policy") if isinstance(fw_cfg.get("text_policy"), dict) else None,
            "edits": [],
        },
        "poc_plan": plan,
    }
    return validate_vuln_signature(doc)


def load_or_extract_signature(source: str | Path) -> dict[str, Any]:
    """Load a ``vuln-signature-v1`` JSON file or extract one from a run/case directory."""
    path = Path(source)
    if path.is_file():
        data = _read_json_if_exists(path)
        return validate_vuln_signature(data)
    if path.is_dir():
        if (path / "final" / "vuln-signature.json").is_file():
            return validate_vuln_signature(
                _read_json_if_exists(path / "final" / "vuln-signature.json")
            )
        if (path / "report.json").is_file():
            return extract_signature_from_run(path)
        if (path / "results").is_dir() or (path / "patches").is_dir():
            return extract_signature_from_case(path)
        raise _fail(f"Directory is neither a repair run nor an archived case: {path}")
    raise _fail(f"Vulnerability signature source does not exist: {path}")


def write_run_vuln_signature(run_dir: str | Path) -> Path | None:
    """Persist ``final/vuln-signature.json`` when *run_dir* finished as ``validated_candidate``."""
    root = Path(run_dir)
    report = _read_json_if_exists(root / "report.json")
    if not isinstance(report, dict) or report.get("status") != "validated_candidate":
        return None
    signature = extract_signature_from_run(root)
    dest = root / "final" / "vuln-signature.json"
    save_json(dest, signature)
    return dest
