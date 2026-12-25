"""CVE deep root-cause attribution and dataset breadth/depth analyzer (Design-1).

Structures individual vulnerability root-cause explanations around Checked-C
spatial/capability invariants and aggregates breadth/depth statistics across
``cases/``, run directories, JSON manifests, or CSV tables (including future
Two-Way datasets).
"""
from __future__ import annotations

from collections import Counter
import csv
import json
from pathlib import Path
from typing import Any, Iterable

from ..errors import RepairError

CAUSAL_ATTRIBUTION_SCHEMA = "cve-causal-attribution-v1"
DATASET_ANALYSIS_SCHEMA = "cve-dataset-analysis-v1"

CHECKED_C_VIOLATION_CLASSES = frozenset({
    "nt_array_unbounded_copy",
    "cumulative_append_remaining_cap_loss",
    "format_expansion_prefix_overflow",
    "array_index_or_read_oob",
    "integer_signedness_or_truncation_bypass",
    "unquoted_shell_metachar_interpolation",
    "unencoded_output_reflection",
    "unnormalized_path_traversal",
    "untrusted_format_directive",
    "missing_endpoint_auth_or_redaction",
})

_DEFAULT_RULE_MAP: dict[str, str] = {
    "nt_array_unbounded_copy": "cwe787_checkedc_spatial_bounds",
    "cumulative_append_remaining_cap_loss": "cwe787_checkedc_spatial_bounds",
    "format_expansion_prefix_overflow": "cwe787_checkedc_spatial_bounds",
    "integer_signedness_or_truncation_bypass": "cwe787_checkedc_spatial_bounds",
    "array_index_or_read_oob": "cwe125_checkedc_read_bounds",
    "unquoted_shell_metachar_interpolation": "cwe78_command_injection_guard",
    "unencoded_output_reflection": "cwe79_output_encoding_guard",
    "unnormalized_path_traversal": "cwe22_path_traversal_guard",
    "untrusted_format_directive": "cwe134_format_string_guard",
    "missing_endpoint_auth_or_redaction": "cwe287_auth_and_disclosure_gate",
}


def infer_causal_attribution(
    fault: dict[str, Any],
    plan: dict[str, Any],
    *,
    sink_callees: Iterable[str] = (),
) -> dict[str, Any]:
    """Infer a baseline Checked-C root-cause attribution candidate from fault evidence."""
    outcome = str((fault or {}).get("outcome") or (plan or {}).get("outcome") or "")
    signal_name = str((fault or {}).get("signal_name") or "").upper()
    callees = {str(item).lower() for item in sink_callees if item}

    if outcome == "marker_created" or callees & {"system", "popen", "_system", "dosystemcmd", "twsystem"}:
        cwe_id, root_cause, sink_cat = "CWE-78", "unquoted_shell_metachar_interpolation", "command"
        invariant = "for_all c in arg: c in safe_command_allowlist or c not in shell_metachars"
    elif outcome == "auth_boundary_violation":
        cwe_id, root_cause, sink_cat = "CWE-287", "missing_endpoint_auth_or_redaction", "auth"
        invariant = "authorized(session_ctx) before privileged branch"
    elif outcome == "info_disclosure_violation":
        cwe_id, root_cause, sink_cat = "CWE-200", "missing_endpoint_auth_or_redaction", "output"
        invariant = "!leaks_secret_token(response_body)"
    elif outcome == "semantic_response_violation":
        cwe_id, root_cause, sink_cat = "CWE-79", "unencoded_output_reflection", "output"
        invariant = "for_all c in output: c not in markup_delimiters"
    elif "strcat" in callees or "strncat" in callees:
        cwe_id, root_cause, sink_cat = "CWE-787", "cumulative_append_remaining_cap_loss", "copy_format"
        invariant = "used(dst) + copy_bytes(src) + 1 <= cap(dst) && dst[used+copy_bytes] == '\\0'"
    elif "sprintf" in callees or "vsprintf" in callees:
        cwe_id, root_cause, sink_cat = "CWE-787", "format_expansion_prefix_overflow", "copy_format"
        invariant = "prefix_bytes + sum(arg_len_i) + 1 <= cap(dst) && dst[total] == '\\0'"
    elif callees & {"printf", "fprintf", "syslog"} and signal_name in {"SIGSEGV", "SIGABRT", "SIGBUS"}:
        cwe_id, root_cause, sink_cat = "CWE-134", "untrusted_format_directive", "copy_format"
        invariant = "'%' not in untrusted_fmt_arg"
    else:
        cwe_id, root_cause, sink_cat = "CWE-787", "nt_array_unbounded_copy", "copy_format"
        invariant = "write_bytes(src) + 1 <= cap(dst) && dst[write_bytes] == '\\0'"

    return {
        "schema": CAUSAL_ATTRIBUTION_SCHEMA,
        "cwe_id": cwe_id,
        "root_cause_class": root_cause,
        "root_cause_pattern": root_cause,
        "sink_category": sink_cat,
        "violated_invariant": invariant,
        "propagation_chain": [],
        "source_fields": [],
        "recommended_rule_id": _DEFAULT_RULE_MAP.get(root_cause),
        "evidence_summary": f"outcome={outcome or 'unknown'}; signal={signal_name or 'none'}",
    }


def validate_causal_attribution(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a structured causal root-cause attribution."""
    if not isinstance(raw, dict):
        raise RepairError("model_output_invalid", "Attribution must be an object")
    cwe_id = str(raw.get("cwe_id") or "").strip().upper()
    if not cwe_id.startswith("CWE-"):
        raise RepairError("model_output_invalid", "attribution.cwe_id must look like 'CWE-787'")
    raw_class = str(raw.get("root_cause_class") or raw.get("root_cause_pattern") or "").strip()
    if not raw_class:
        raise RepairError("model_output_invalid", "attribution.root_cause_pattern is required")
    canonical_class = raw_class if raw_class in CHECKED_C_VIOLATION_CLASSES else _map_freeform_cause(cwe_id, raw_class)
    sink_category = str(raw.get("sink_category") or "all").strip()
    if sink_category not in {"all", "copy_format", "command", "output", "path", "auth"}:
        raise RepairError("model_output_invalid", f"Unsupported sink_category: {sink_category!r}")
    chain = [str(item) for item in (raw.get("propagation_chain") or []) if isinstance(item, str) and item.strip()]
    fields = [str(item) for item in (raw.get("source_fields") or []) if isinstance(item, str) and item.strip()]
    invariant = str(raw.get("violated_invariant") or "checked_c_spatial_or_capability_invariant").strip()
    return {
        "schema": CAUSAL_ATTRIBUTION_SCHEMA,
        "cwe_id": cwe_id,
        "root_cause_class": canonical_class,
        "root_cause_pattern": raw_class,
        "sink_category": sink_category,
        "violated_invariant": invariant,
        "propagation_chain": chain,
        "source_fields": fields,
        "recommended_rule_id": _DEFAULT_RULE_MAP.get(canonical_class),
        "evidence_summary": str(raw.get("evidence_summary") or ""),
    }


def _map_freeform_cause(cwe_id: str, text: str) -> str:
    low = text.lower()
    if "strcat" in low or "append" in low or "concat" in low:
        return "cumulative_append_remaining_cap_loss"
    if "sprintf" in low or "format" in low and "overflow" in low:
        return "format_expansion_prefix_overflow"
    if "signed" in low or "truncat" in low or "integer" in low:
        return "integer_signedness_or_truncation_bypass"
    if cwe_id in {"CWE-78", "CWE-77"} or "command" in low or "shell" in low:
        return "unquoted_shell_metachar_interpolation"
    if cwe_id == "CWE-79" or "xss" in low or "reflect" in low:
        return "unencoded_output_reflection"
    if cwe_id in {"CWE-22", "CWE-23"} or "traversal" in low:
        return "unnormalized_path_traversal"
    if cwe_id == "CWE-134" or "format_string" in low:
        return "untrusted_format_directive"
    if cwe_id in {"CWE-287", "CWE-306", "CWE-200"} or "auth" in low or "disclosure" in low:
        return "missing_endpoint_auth_or_redaction"
    if cwe_id in {"CWE-125", "CWE-129"}:
        return "array_index_or_read_oob"
    return "nt_array_unbounded_copy"


def _extract_entry_from_report(path: Path, data: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    summary = data.get("agent_summary") or data.get("dual_plane_summary") or {}
    attr = summary.get("attribution") if isinstance(summary, dict) else None
    patch_rec = data.get("patch_record") if isinstance(data.get("patch_record"), dict) else {}
    sites = patch_rec.get("sites") or patch_rec.get("implants") or []
    site_count = len(sites) if isinstance(sites, list) else 0
    if isinstance(attr, dict) and attr.get("cwe_id"):
        norm = validate_causal_attribution(attr)
        return {
            "source": str(path),
            "cwe_id": norm["cwe_id"],
            "root_cause_class": norm["root_cause_class"],
            "recommended_rule_id": norm["recommended_rule_id"],
            "multi_site": site_count > 1 or int(summary.get("impact_scope_sink_count", 0)) > 1,
            "site_count": max(site_count, int(summary.get("impact_scope_sink_count", 0))),
            "status": str(data.get("status") or "unknown"),
        }
    return {
        "source": str(path),
        "cwe_id": str(data.get("cwe_id") or data.get("cwe") or "CWE-UNKNOWN").upper(),
        "root_cause_class": str(data.get("root_cause_class") or "unattributed"),
        "recommended_rule_id": None,
        "multi_site": site_count > 1,
        "site_count": site_count,
        "status": str(data.get("status") or "unknown"),
    }


def _collect_records(source: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not source.exists():
        raise RepairError("preparation_failed", f"CVE analysis source not found: {source}")
    if source.is_file():
        if source.suffix.lower() == ".json":
            try:
                loaded = json.loads(source.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RepairError("preparation_failed", f"Cannot parse JSON {source}: {exc}") from exc
            items = loaded if isinstance(loaded, list) else [loaded]
            for item in items:
                entry = _extract_entry_from_report(source, item)
                if entry is not None:
                    records.append(entry)
        elif source.suffix.lower() == ".csv":
            try:
                with source.open("r", encoding="utf-8", newline="") as handle:
                    for row in csv.DictReader(handle):
                        cwe = str(row.get("cwe_id") or row.get("cwe") or "CWE-UNKNOWN").upper()
                        cause = str(row.get("root_cause_class") or row.get("root_cause") or "")
                        canonical = _map_freeform_cause(cwe, cause) if cause else "unattributed"
                        records.append({
                            "source": str(source),
                            "cwe_id": cwe,
                            "root_cause_class": canonical,
                            "recommended_rule_id": _DEFAULT_RULE_MAP.get(canonical),
                            "multi_site": str(row.get("multi_site", "")).lower() in {"1", "true", "yes"},
                            "site_count": int(row["site_count"]) if str(row.get("site_count", "")).isdigit() else 1,
                            "status": str(row.get("status") or "cataloged"),
                        })
            except (OSError, ValueError) as exc:
                raise RepairError("preparation_failed", f"Cannot parse CSV {source}: {exc}") from exc
        return records

    # Directory: scan report.json and result-summary.json files deterministically.
    for pattern in ("report.json", "result-summary.json", "explainability-report.json"):
        for path in sorted(source.rglob(pattern)):
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            entry = _extract_entry_from_report(path, loaded)
            if entry is not None:
                records.append(entry)
    return records


def analyze_cve_dataset(sources: Iterable[Path]) -> dict[str, Any]:
    """Aggregate CVE breadth (CWE) and depth (Checked-C root-cause & topology) metrics."""
    records: list[dict[str, Any]] = []
    for src in sources:
        records.extend(_collect_records(Path(src)))

    cwe_counts = Counter(r["cwe_id"] for r in records)
    cause_counts = Counter(r["root_cause_class"] for r in records)
    rule_counts = Counter(r["recommended_rule_id"] for r in records if r.get("recommended_rule_id"))
    multi_site_count = sum(1 for r in records if r.get("multi_site"))
    covered_count = sum(1 for r in records if r.get("recommended_rule_id"))
    total = len(records)

    return {
        "schema": DATASET_ANALYSIS_SCHEMA,
        "total_records": total,
        "cwe_distribution": dict(cwe_counts.most_common()),
        "root_cause_distribution": dict(cause_counts.most_common()),
        "managed_rule_coverage": {
            "covered_records": covered_count,
            "coverage_ratio": round(covered_count / total, 4) if total else 0.0,
            "by_rule": dict(rule_counts.most_common()),
        },
        "topology": {
            "single_site_records": total - multi_site_count,
            "multi_site_records": multi_site_count,
        },
        "records": records,
    }


def format_cve_dataset_markdown(report: dict[str, Any]) -> str:
    """Render a dataset breadth/depth analysis report as concise Markdown tables."""
    lines = [
        "# CVE Breadth & Depth Analysis Report",
        "",
        f"- Total Records: **{report.get('total_records', 0)}**",
        f"- Multi-Site Cases: **{report.get('topology', {}).get('multi_site_records', 0)}**",
        f"- Managed Rule Coverage: **{report.get('managed_rule_coverage', {}).get('coverage_ratio', 0.0) * 100:.1f}%**",
        "",
        "## CWE Distribution",
        "| CWE | Count |",
        "|---|---|",
    ]
    for cwe, count in (report.get("cwe_distribution") or {}).items():
        lines.append(f"| `{cwe}` | {count} |")
    lines.extend([
        "",
        "## Checked-C Root-Cause Distribution",
        "| Root-Cause Class | Count |",
        "|---|---|",
    ])
    for cause, count in (report.get("root_cause_distribution") or {}).items():
        lines.append(f"| `{cause}` | {count} |")
    return "\n".join(lines) + "\n"
