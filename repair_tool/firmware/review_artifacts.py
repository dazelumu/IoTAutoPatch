"""Bounded Markdown comparisons and Dev evidence for a pinned review pair."""
from __future__ import annotations

import difflib
import re
from collections.abc import Mapping, Sequence
from itertools import islice, zip_longest
from pathlib import Path

from .execution_witness import ExecutionWitnessReport
from .runtime_observations import HttpObservation, diff_nvram
from .v3_contracts import validate_sha256
from .v3_verifier import BinaryVerdict, NormalTrialRecord, SafetyTrialRecord

_SUMMARY_BYTES = 96 * 1024
_TRUNCATED = "... (truncated for size budget)\n"
_PRIVATE = re.compile(r"[\r\n/\\]|holdout|sealed|ep_suite|@case|\b(?:def|import)\s+\w+|\bclient\.", re.I)
_GROUPS = ("added", "removed", "changed", "override_added", "override_removed", "override_changed")


def _header(title: str, baseline: str, candidate: str) -> str:
    validate_sha256(baseline, "baseline_sha256")
    validate_sha256(candidate, "candidate_sha256")
    return f"# {title}\n\n- Baseline SHA-256: {baseline}\n- Candidate SHA-256: {candidate}\n"


def _safe(text, excluded):
    return not _PRIVATE.search(text) and not any(key in text for key in excluded)


def _bullets(messages, excluded, budget):
    """Share space among findings before spending any bytes on trial rows."""
    if not messages:
        return "- None\n"
    lines = []
    for message in messages:
        if not _safe(message, excluded) or message.startswith(("Baseline SHA-256:", "Candidate SHA-256:")):
            topic = re.match(r"(?:strncpy|snprintf|ShellCheck|eval|preg_match|in_array)\b", message)
            message = (topic[0] + " " if topic and topic[0] not in excluded else "") + "[private detail omitted]"
        lines.append(message.encode("utf-8", "replace"))
    limit = budget
    if sum(map(len, lines)) + 3 * len(lines) > budget:
        limit = budget // len(lines) - 3
        if limit < 4:
            return f"- {len(lines)} findings {_TRUNCATED}"
    return "".join("- " + (s.decode() if len(s) <= limit else s[:limit - 3].decode(errors="ignore") + "...")
                   + "\n" for s in lines)


def _nvram(before, after, excluded, delta=None):
    if before and after:
        delta = diff_nvram(before, after).to_dict()
    if not delta or not delta.get("comparable"):
        return "unavailable"
    changes = []
    for group in _GROUPS:
        keys = delta.get(group, ())
        if not keys:
            continue
        kept = []
        remaining = 2048
        for key in islice(keys, 32):
            public = isinstance(key, str) and re.fullmatch(r"[\w.:-]{1,128}", key) and _safe(key, excluded)
            label = f"`{key}`" if public else "[redacted]"
            remaining -= len(label.encode()) + 2
            if remaining < 0:
                break
            kept.append(label)
        more = f" (+{len(keys) - len(kept)} more)" if len(keys) > len(kept) else ""
        changes.append(f"{group} " + ", ".join(kept) + more)
    scope = delta.get("persistence_scope_after")
    label = f"{scope}, " if scope in ("persistent_disk", "volatile_tmpfs") else ""
    return label + (", ".join(changes) or "unchanged")


def _response(obs: HttpObservation) -> str:
    protocol = obs.protocol.upper() if obs.protocol in ("http", "https", "tcp", "udp") else "unknown"
    status = f" {obs.http_status}" if obs.http_status is not None else ""
    return f"{protocol}{status}, {obs.body_bytes} B"


def _trial(trial, detail, excluded):
    if isinstance(trial, NormalTrialRecord):
        base, current = trial.baseline_http, trial.patched_http
        body = (base.response_bytes_b64 != current.response_bytes_b64
                if base.response_bytes_b64 is not None and current.response_bytes_b64 is not None
                else base.body_text != current.body_text)
        changed = [name for name, flag in (
            ("body", body), ("headers", base.headers != current.headers),
            ("digest", trial.normalized_baseline_digest != trial.normalized_candidate_digest)) if flag]
        steps = [str(i) for i, (a, b) in enumerate(zip_longest(
            trial.baseline_step_digests, trial.candidate_step_digests), 1) if a != b]
        delta = current.body_bytes - base.body_bytes
        row = (f"Normal · {_response(base)} → {_response(current)} ({delta:+d} B)"
               f" · changed: {', '.join(changed) or 'none'}")
        if steps:
            row += " · changed steps: " + ", ".join(steps)
        row += "\n  - Baseline raw NVRAM: " + _nvram(trial.baseline_nvram_before, trial.baseline_nvram_after, excluded)
    else:
        row = f"Safety · {_response(trial.http)}"
        if trial.policy_satisfied is not None:
            row += " · policy " + ("passed" if trial.policy_satisfied else "failed")
    observations = detail.get("execution", {}).get("observations", ())
    if len(observations) > 1:
        statuses = [str(s["status_code"]) if type(s.get("status_code")) is int else "—" for s in observations]
        row += "\n  - Step statuses: " + " → ".join(statuses)
    return row + "\n  - Candidate raw NVRAM: " + _nvram(
        trial.nvram_before, trial.nvram_after, excluded, detail.get("delta")) + "\n"


def build_dev_summary_markdown(
    dev: BinaryVerdict, trials: Sequence[NormalTrialRecord | SafetyTrialRecord], details: Mapping,
    warnings: Sequence[str], witness_status: str, report: ExecutionWitnessReport | None,
    excluded: Sequence[str],
) -> str:
    """Render public evidence without requests, response contents, case names or suite metadata."""
    trials = [trial for trial in trials if trial.case_id not in excluded]
    checks = ", ".join(f"{name} {'PASS' if dev.checks[name].passed else 'FAIL'}"
                       for name in ("structural", "check1", "check2", "check3", "coverage", "execution_witness")
                       if name in dev.checks)
    head = (_header("Dev Verification Summary", dev.baseline_sha256, dev.candidate_sha256)
            + f"\n## Dev Verdict\n\n- Verdict: {dev.verdict}\n- fail_tag: {dev.fail_tag or 'none'}\n"
            + f"- Checks: {checks}\n- Dev trials: {len(trials)}\n- Reasons: {len(dev.reasons) or 'none'}\n")
    if dev.reasons:
        head += _bullets(dev.reasons, excluded, 4096)
    head += "\n## Check 3 Advisory Warnings\n\n"
    status = witness_status if witness_status in ("passed", "failed", "not_run", "not_applicable") else "unknown"
    witness = f"\n## Execution Witness\n\n- Status: {status}\n"
    sites = report.sites if report else ()
    for label, hit in (("Exercised", True), ("Unexercised", False)):
        addresses = [f"{s.site_vaddr:#x}" + (" (allowed)" if s.allow else "") for s in sites if s.hit == hit]
        witness += f"- {label} sites: " + (", ".join(addresses[:128]) or "none")
        witness += f" (+{len(addresses) - 128} more)\n" if len(addresses) > 128 else "\n"
    witness += "\n## Dev Trial Observations\n\n"
    remaining = _SUMMARY_BYTES - len((head + witness + _TRUNCATED).encode())
    findings = _bullets(warnings, excluded, remaining)
    remaining -= len(findings.encode())
    parts = [head, findings, witness]
    for i, trial in enumerate(trials, 1):
        row = f"- **{i}** " + _trial(trial, details.get(trial.case_id, {}), excluded)
        remaining -= len(row.encode())
        if remaining < 0:
            parts.append(_TRUNCATED)
            break
        parts.append(row)
    return "".join(parts)


def read_dev_summary_markdown(path: Path, baseline_sha256: str, candidate_sha256: str) -> str:
    """Validate the controller's size and exact pinned header before returning the original Markdown."""
    if not path.is_file():
        raise ValueError("Invalid Dev summary")
    with path.open("rb") as stream:
        data = stream.read(_SUMMARY_BYTES + 1)
    if len(data) > _SUMMARY_BYTES:
        raise ValueError("Invalid Dev summary size")
    text = data.decode("utf-8")
    header = _header("Dev Verification Summary", baseline_sha256, candidate_sha256)
    if not text.startswith(header) or re.search(r"^- (?:Baseline|Candidate) SHA-256:", text[len(header):], re.M):
        raise ValueError("Dev summary artifact mismatch")
    return text


def text_diff(before: bytes, after: bytes) -> dict:
    """Produce a bounded unified diff with fixed labels and visible missing newlines."""
    if max(len(before), len(after)) > 4 << 20:
        raise ValueError("Text diff too large. Use line or byte windows.")
    lines = difflib.diff_bytes(difflib.unified_diff, before.splitlines(True), after.splitlines(True),
                               fromfile=b"baseline", tofile=b"candidate")
    output = bytearray()
    for line in lines:
        output.extend(line)
        if not line.endswith(b"\n"):
            output.extend(b"\n\\ No newline at end of file\n")
        if len(output) > 65536:
            break
    return dict(diff=output[:65536].decode(errors="replace"), truncated=len(output) > 65536)


def _ranges(before, after, offset):
    end = min(len(before), len(after))
    start = None
    for chunk in range(offset, end, 65536):
        stop = min(chunk + 65536, end)
        if before[chunk:stop] == after[chunk:stop]:
            if start is not None:
                yield start, chunk
                start = None
            continue
        for pos in range(chunk, stop):
            if before[pos] != after[pos]:
                if start is None:
                    start = pos
            elif start is not None:
                yield start, pos
                start = None
    if start is not None or len(before) != len(after):
        yield start if start is not None else max(offset, end), max(len(before), len(after))


def elf_diff(before: bytes, after: bytes, offset: int, overview, disassemble) -> dict:
    """Page through byte differences, pairing nearby executable windows by file offset."""
    if offset >= max(len(before), len(after)):
        raise ValueError("Offset outside artifacts")
    changes = list(islice(_ranges(before, after, offset), 17))
    segments = {side: overview(artifact=side)["executable_segments"]
                for side in ("baseline", "candidate")}
    windows = {}
    rows = []
    for start, stop in changes[:16]:
        row = dict(offset=start, length=stop - start)
        for side, data in (("baseline", before), ("candidate", after)):
            row[side + "_hex"] = data[start:min(stop, start + 64)].hex()
            row[side] = None
            for seg in segments[side]:
                pos = max(start, seg["offset"])
                if pos >= min(stop, seg["offset"] + seg["filesz"]):
                    continue
                addr = seg["vaddr"] + pos - seg["offset"]
                base = max(seg["vaddr"], (addr & ~15) - 16)
                key = side, base
                if key not in windows:
                    windows[key] = disassemble(base, byte_length=48, artifact=side)
                row[side] = windows[key]
                break
        rows.append(row)
    return dict(modified_ranges=rows, next_offset=changes[16][0] if len(changes) > 16 else None)


def _fence(language, text):
    fence = "`" * max(3, 1 + max(map(len, re.findall(r"`+", text)), default=0))
    text = text.removesuffix("\n")
    return f"{fence}{language}\n{text}\n{fence}\n"


def bounded_fence(language: str, text: str, limit: int) -> str:
    """Fit a complete fenced block and any truncation notice into a character budget."""
    sample = text[:limit]
    block = _fence(language, sample)
    if len(block) <= limit:
        return block
    overhead = len(block) - len(sample.removesuffix("\n"))
    room = limit - overhead - len(_TRUNCATED)
    return _fence(language, text[:room]) + _TRUNCATED if room > 0 else _TRUNCATED[:limit]


def format_patch_diff_markdown(before: bytes, after: bytes, baseline_sha256: str, candidate_sha256: str,
                               *, offset=0, overview=None, disassemble=None) -> str:
    """Show the pinned text diff or a page of ELF edits with both disassembly windows."""
    header = _header("Patch Diff", baseline_sha256, candidate_sha256)
    if overview is None:
        result = text_diff(before, after)
        return header + "\n" + _fence("diff", result["diff"]) + (_TRUNCATED if result["truncated"] else "")
    page = elf_diff(before, after, offset, overview, disassemble)
    parts = [header, "## ELF byte edits\n"]
    for row in page["modified_ranges"]:
        parts.append(f"### Offset {row['offset']:#x} ({row['length']} bytes)\n")
        for side in ("baseline", "candidate"):
            preview = row[side + "_hex"] or "absent"
            parts.append(f"**{side.title()}** `{preview}`" + (" …" if row["length"] > 64 else ""))
            if window := row[side]:
                parts.append(_fence("asm", window["disassembly"]))
    if not page["modified_ranges"]:
        parts.append("No byte changes.\n")
    if page["next_offset"] is not None:
        parts.append(f"- next_offset: {page['next_offset']}\n")
    return "\n".join(parts)
