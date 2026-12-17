"""Evidence organization for the localization stage.

Evidence classes have stable ids (e1, e2, ...):
  model_code_site  - an address supplied by the model, registered only after
                     its redirectable instruction shape is verified
  runtime_exit     - a kernel-backed exit event (annotated: bound to the
                     registered instance pid/sha256)
  model_query      - a query the model issued and its bounded answer

The three-level localization chain is: binary -> function -> call site.
Functions come from ELF symbols; the model must connect levels with query
answers, never with invented addresses.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from ..arch.registry import AnalysisView as ElfAnalysis
from ..storage import sha

MAX_FUNCTION_RANGE = 0x10000

# libc copies that write a request-owned string into a fixed destination.
# Shared by the crash-route builder (loop.py) and the evidence compaction
# (query.py) so a compacted function_calls page never drops the sink the
# route needs.
FATAL_COPY_CALLEE_NAMES = {
    "strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf",
    "vsprintf", "vsnprintf", "memcpy", "memmove", "bcopy", "concat", "copy",
    "memset", "read", "recv", "fgets", "gets", "scanf",
    # Firmware-local buffer APIs are common upstream copy boundaries.
    "buffer_copy_string", "buffer_copy_string_buffer",
}
INPUT_LOOKUP_CALLEE_NAMES = {
    "get_cgi", "websGetVar", "websgetvar", "httpGetEnv", "httpgetenv",
    "getenv", "getVar", "getvar", "cgiGetValueByName", "cgigetvaluebyname",
}


class EvidenceLedger:
    """Append-only ledger; every claim in later stages cites ledger ids."""

    def __init__(self, root: Path, target_path: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.target_path = Path(target_path)
        self.target_sha = sha(self.target_path)
        self.entries: list[dict] = []
        self.load()

    def load(self):
        """Restore evidence entries for this target from the saved ledger."""
        path = self.root / "evidence-ledger.json"
        if path.is_file():
            self.entries = json.loads(path.read_text(encoding="utf-8"))

    def save(self):
        """Write the current evidence ledger to its run directory."""
        path = self.root / "evidence-ledger.json"
        path.write_text(json.dumps(self.entries, indent=2), encoding="utf-8")

    def add(self, kind: str, payload: dict) -> str:
        """Add a typed payload and return the assigned evidence identifier."""
        evidence_id = f"e{len(self.entries) + 1}"
        payload = dict(payload)
        if payload.get("target_sha256") is None:
            payload["target_sha256"] = self.target_sha
        self.entries.append({"id": evidence_id, "kind": kind,
                             "time": time.time(), "target_sha256": self.target_sha,
                             **payload})
        self.save()
        return evidence_id

    def get(self, evidence_id: str) -> dict | None:
        """Return the entry identified by evidence_id, or None when absent."""
        return next((e for e in self.entries if e["id"] == evidence_id), None)

    def by_kind(self, kind: str) -> list[dict]:
        """Return entries of the requested kind in ledger order."""
        return [e for e in self.entries if e["kind"] == kind]

    def append_probe_refinement(self, probe_evidence: str, payload: dict) -> str:
        """Refine a probe claim without rewriting the original observation."""
        probe = self.get(probe_evidence)
        if probe is None or probe.get("kind") != "patch_site_probe":
            raise ValueError("A probe refinement requires patch_site_probe evidence")
        return self.add("patch_site_probe_refinement", {
            "probe": probe_evidence,
            "site": probe.get("site"),
            "site_hex": probe.get("site_hex"),
            **payload,
        })

    def effective_patch_site_probes(self) -> list[dict]:
        """Return probes with later refinements applied for site arbitration.

        An append-only ledger must still answer questions as of the latest
        controller diagnosis.  A refinement never changes the raw observation;
        it separates a controller/probe failure from a fact about the original
        call site.
        """
        refined = {
            entry.get("probe"): entry
            for entry in self.by_kind("patch_site_probe_refinement")
        }
        probes = []
        for entry in self.by_kind("patch_site_probe"):
            item = dict(entry)
            update = refined.get(entry.get("id"))
            if update is not None:
                item.update({
                    key: value for key, value in update.items()
                    if key not in {"id", "kind", "time", "probe"}
                })
                item["refined_by"] = update.get("id")
            probes.append(item)
        return probes

    def ids(self) -> list[str]:
        """Return the stored evidence identifiers in insertion order."""
        return [e["id"] for e in self.entries]

    def code_site_rejected(self, evidence_id: str) -> bool:
        """Check whether the ledger records a rejection for the given evidence."""
        entry = self.get(evidence_id)
        return bool(entry and (
            entry.get("nomination_status") == "rejected"
            or any(event.get("evidence") == evidence_id
                   and event.get("decision") == "rejected"
                   for event in self.by_kind("nomination_decision"))))

    def reject_code_site(self, evidence_id: str, *, session_id: str,
                         semantic_class: str) -> str:
        """Append a terminal rejection without rewriting historical evidence."""
        entry = self.get(evidence_id)
        if entry is None or entry.get("kind") != "model_code_site":
            raise ValueError("A nomination decision requires code-site evidence")
        return self.add("nomination_decision", {
            "evidence": evidence_id, "decision": "rejected",
            "session_id": session_id, "semantic_class": semantic_class,
        })

    def defer_code_site(self, evidence_id: str, *, session_id: str,
                        semantic_class: str, missing: list[str]) -> str:
        """Record incomplete nomination evidence without rejecting the site."""
        entry = self.get(evidence_id)
        if entry is None or entry.get("kind") != "model_code_site":
            raise ValueError("A nomination decision requires code-site evidence")
        return self.add("nomination_decision", {
            "evidence": evidence_id, "decision": "deferred",
            "session_id": session_id, "semantic_class": semantic_class,
            "missing_evidence": list(missing),
        })

    def nomination_decision(self, evidence_id: str) -> dict | None:
        """Return the latest explicit nomination decision, if any."""
        return next((event for event in reversed(self.by_kind(
            "nomination_decision")) if event.get("evidence") == evidence_id),
            None)


def register_model_code_site(ledger: EvidenceLedger, analysis: ElfAnalysis,
                             site: int) -> str:
    """Verify and register the concrete patch address selected by the model.

    Nothing is scanned or ranked here.  ``site`` must already be present in
    the model's query, and the architecture backend must verify that the exact
    bytes at that address form a redirectable indirect call sequence.
    """
    call = analysis.indirect_call_at(site)
    recovered_function = (
        analysis.containing_function(site)
        if callable(getattr(analysis, "containing_function", None)) else None)
    return ledger.add("model_code_site", {
        "annotation": "model-supplied address; redirectable call shape verified",
        "nomination_status": "pending",
        "site": call["vaddr"],
        "bytes_hex": call["bytes_hex"],
        "sequence": call.get("sequence", "canonical_16_byte"),
        "redirect_vaddr": call.get("redirect_vaddr"),
        "redirect_span": call.get("redirect_span"),
        "replayed_gap_hex": call.get("replayed_gap_hex", ""),
        "replayed_delay_hex": call.get("replayed_delay_hex", ""),
        "preserved_delay_hex": call.get("preserved_delay_hex", ""),
        "function": containing_function(analysis, site),
        "function_recovery": recovered_function,
        "callee": call.get("callee"),
        "target": call.get("target"),
        "target_hex": call.get("target_hex"),
        "got_vaddr": call.get("got_vaddr"),
        "got_value": call.get("got_value"),
        "delay_slot_hex": call.get("delay_slot_hex"),
    })


def register_controller_code_site(
        ledger: EvidenceLedger, analysis: ElfAnalysis, site: int, *,
        source_evidence: str, capacity_evidence: str,
        dominance_evidence: str, source_field: str,
        argument_index: int | None, origin_class: str = "direct") -> str:
    """Register a controller-proven source boundary execution anchor.

    This anchor does not replace a model nomination.  It authorizes only a
    controller-generated structured plan after the same ELF call-shape check,
    and carries the provenance needed to distinguish the raw request source
    from derived pointer consumers.
    """
    if not all(isinstance(item, str) and item for item in (
            source_evidence, capacity_evidence, dominance_evidence,
            source_field)):
        raise ValueError("controller code-site provenance must be evidence ids")
    if origin_class not in {"direct", "input_lookup"}:
        raise ValueError("controller source anchor origin is unsupported")
    if origin_class == "direct":
        if type(argument_index) is not int or not 0 <= argument_index <= 3:
            raise ValueError(
                "direct controller source anchor must be argument-bound")
    elif argument_index is not None:
        raise ValueError(
            "input-lookup controller source anchor is return-value-bound")
    call = analysis.indirect_call_at(site)
    recovered_function = (
        analysis.containing_function(site)
        if callable(getattr(analysis, "containing_function", None)) else None)
    return ledger.add("controller_code_site", {
        "annotation": (
            "controller-proven request-source lookup return boundary; "
            "the original lookup result is normalized after the call"
            if origin_class == "input_lookup" else
            "controller-proven direct request-source consumer; "
            "redirectable call shape re-read from the current baseline"),
        "nomination_status": "accepted_for_controller_plan",
        "site": call["vaddr"],
        "bytes_hex": call["bytes_hex"],
        "sequence": call.get("sequence", "canonical_16_byte"),
        "redirect_vaddr": call.get("redirect_vaddr"),
        "redirect_span": call.get("redirect_span"),
        "function": containing_function(analysis, site),
        "function_recovery": recovered_function,
        "callee": call.get("callee"),
        "target": call.get("target"),
        "target_hex": call.get("target_hex"),
        "got_vaddr": call.get("got_vaddr"),
        "got_value": call.get("got_value"),
        "delay_slot_hex": call.get("delay_slot_hex"),
        "source_evidence": source_evidence,
        "capacity_evidence": capacity_evidence,
        "dominance_evidence": dominance_evidence,
        "source_field": source_field,
        "argument_index": argument_index,
        "origin_class": origin_class,
    })


def containing_function(analysis: ElfAnalysis, vaddr: int) -> dict | None:
    """Smallest STT_FUNC symbol containing vaddr."""
    best = None
    for symbol in analysis.symbol_records:
        if symbol["type"] != "STT_FUNC":
            continue
        name, value, size = symbol["name"], symbol["value"], symbol["size"]
        if not value or value > vaddr:
            continue
        if size and vaddr >= value + size:
            continue
        if vaddr - value <= MAX_FUNCTION_RANGE:
            if best is None or value > best["value"]:
                best = {"name": name, "value": value, "size": size}
    return best


def register_runtime_exits(ledger: EvidenceLedger, exits: list[dict]) -> list[str]:
    """Record observed process exits and return the associated evidence identifiers."""
    ids = []
    for record in exits:
        evidence_id = ledger.add("runtime_exit", {
            "annotation": "kernel-backed waitpid event; pid/sha256 bound",
            "pid": record.get("pid"), "signal": record.get("signal_name"),
            "intentional": record.get("intentional"),
            "record": record})
        ids.append(evidence_id)
    return ids


def localization_view(ledger: EvidenceLedger, analysis: ElfAnalysis) -> dict:
    """Compact view of evidence the model created plus observed exits."""
    code_sites = []
    for entry in ledger.by_kind("model_code_site"):
        if ledger.code_site_rejected(entry["id"]):
            continue
        code_sites.append({"evidence": entry["id"], "site": entry["site"],
                           "bytes_hex": entry["bytes_hex"]})
    exits = [{"evidence": e["id"], "signal": e["signal"], "pid": e["pid"]}
             for e in ledger.by_kind("runtime_exit")]
    return {"target_sha256": ledger.target_sha,
            "levels": ["binary", "function", "call_site"],
            "model_code_sites": code_sites,
            "runtime_exits": exits}
