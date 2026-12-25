"""Read-only batch static triage over the D-Link 60-firmware manifest (ranks 31..60)."""
from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

from repair_tool.arch.platforms import architecture_for_elf_bytes
from repair_tool.firmware.profiles.auto_profile_schema import auto_profile_candidates
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan
from repair_tool.firmware.triage_adapters.squashfs import SquashfsAdapter

_NON_LOCAL_KEYWORDS = (
    ("improper firmware", "firmware_pki_signature_missing"),
    ("signature verification", "firmware_pki_signature_missing"),
    ("without any firmware verification", "firmware_pki_signature_missing"),
    ("csrf", "csrf_architecture_missing"),
    ("cross-site request forgery", "csrf_architecture_missing"),
)

_CGI_FILE_RE = re.compile(r"(?:/cgi-bin/|/cgi/|www/|/htdocs/)?([A-Za-z0-9_.-]+\.(?:cgi|xgi|php|asp|bin))", re.IGNORECASE)


def _find_zip(dataset_dir: Path, row: dict) -> Path | None:
    rel = (row.get("local_path") or "").strip()
    if rel:
        cand = dataset_dir / rel
        if cand.is_file():
            return cand
    fname = (row.get("filename") or "").strip()
    if fname:
        for hit in (dataset_dir / "firmware").rglob(fname):
            if hit.is_file():
                return hit
    return None


def _extract_rootfs(fw_bytes: bytes, scratch: Path) -> tuple[Path | None, str]:
    fw_file = scratch / "firmware.bin"
    fw_file.write_bytes(fw_bytes)
    work_root = scratch / "sqfs_work"
    out_dir = scratch / "out"
    work_root.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        adapter = SquashfsAdapter(work_root=work_root)
        report = adapter.execute(fw_file, output=out_dir, run_id="batch", brand="dlink")
        sq_path = (report.get("squashfs") or {}).get("rootfs")
        if sq_path and Path(sq_path).is_dir():
            steps = report["squashfs"].get("steps") or []
            tool = str(steps[0].get("tool") if steps else "squashfs")
            return Path(sq_path), tool
        return None, str(report.get("status") or "extract_failed")
    except Exception as exc:
        return None, f"extract_error:{type(exc).__name__}:{str(exc)[:120]}"


def _select_firmware_payload(zip_path: Path, scratch: Path) -> tuple[bytes | None, str]:
    with zipfile.ZipFile(zip_path) as zf:
        members = [
            info for info in zf.infolist()
            if not info.is_dir() and not info.filename.lower().endswith((".pdf", ".txt", ".doc", ".html"))
        ]
        if not members:
            return None, "empty_zip"
        best = max(members, key=lambda info: info.file_size)
        return zf.read(best.filename), best.filename


def _scan_pair(rootfs: Path, desc: str, arch_set: set[str], cve: str) -> dict:
    desc_low = desc.lower()
    for kw, boundary in _NON_LOCAL_KEYWORDS:
        if kw in desc_low:
            return {"cve": cve, "triage_class": "architectural_non_local", "reason": boundary}

    if not any(a in {"mips32be", "mips32le", "arm32le", "aarch64le", "mips64n32be"} for a in arch_set):
        return {
            "cve": cve,
            "triage_class": "unsupported_arch_or_rtos",
            "reason": f"no registered user-space architecture found (found {sorted(arch_set)})",
        }

    # Look for named scripts/binaries/functions in description
    hints = set(_CGI_FILE_RE.findall(desc))
    func_hits: list[str] = []
    for token in ("SetWan3Settings", "SetDynamicDNSIPv6Settings", "ssdpcgi_main", "do_hnap",
                  "cgi_check_rsync_rw", "file_sharing.cgi", "dsk_mgr.cgi", "remote_backup.cgi",
                  "apply.cgi", "login.cgi", "login.xgi", "index.xgi", "webcm", "load_file.cgi",
                  "session_login.php"):
        if token.lower() in desc_low:
            func_hits.append(token)

    matched_files: list[str] = []
    symbol_matched = False
    for fp in rootfs.rglob("*"):
        if not fp.is_file() or fp.is_symlink():
            continue
        if fp.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".css", ".ico", ".svg", ".ko"}:
            continue
        rel = fp.relative_to(rootfs).as_posix()
        name = fp.name
        if name in hints or any(f.lower() in rel.lower() for f in hints):
            matched_files.append(rel)
        if func_hits and fp.stat().st_size <= 8 * 1024 * 1024:
            try:
                blob = fp.read_bytes()
            except OSError:
                continue
            if any(tok.encode("ascii", errors="ignore") in blob for tok in func_hits):
                symbol_matched = True
                if rel not in matched_files:
                    matched_files.append(rel)
        if len(matched_files) >= 6:
            break

    if hints or func_hits:
        if matched_files or symbol_matched:
            return {
                "cve": cve,
                "triage_class": "candidate_ready",
                "matched_files": matched_files[:5],
                "symbol_matched": symbol_matched,
            }
        return {
            "cve": cve,
            "triage_class": "negative_absent",
            "reason": f"none of hinted targets {sorted(hints | set(func_hits))} found in extracted rootfs",
        }
    return {"cve": cve, "triage_class": "candidate_ready", "matched_files": [], "symbol_matched": False}


def run_batch_triage(dataset_dir: Path, *, rank_start: int = 31, rank_end: int = 60, limit: int = 0) -> dict:
    """Run bounded static extraction and boundary triage over manifest ranks."""
    manifest = dataset_dir / "manifest" / "cve_candidates_60.csv"
    with manifest.open(encoding="utf-8-sig") as handle:
        rows = [
            row for row in csv.DictReader(handle)
            if rank_start <= int(row["selection_rank"]) <= rank_end
        ]
    if limit > 0:
        rows = rows[:limit]

    results: list[dict] = []
    class_counts: Counter[str] = Counter()
    for row in rows:
        rk = int(row["selection_rank"])
        tid = f"{rk:02d}_{row['base_model']}"
        zip_path = _find_zip(dataset_dir, row)
        entry: dict = {
            "rank": rk,
            "target_id": tid,
            "device_class": row["device_class"],
            "firmware_version": row["firmware_version"],
            "zip": zip_path.name if zip_path else None,
            "pairs": [],
        }
        if zip_path is None:
            entry["extract_status"] = "missing_zip"
            results.append(entry)
            continue

        with tempfile.TemporaryDirectory(prefix=f"triage-{rk}-") as td:
            scratch = Path(td)
            fw_bytes, payload_name = _select_firmware_payload(zip_path, scratch)
            entry["payload_member"] = payload_name
            if fw_bytes is None:
                entry["extract_status"] = payload_name
                results.append(entry)
                continue
            rootfs, extract_info = _extract_rootfs(fw_bytes, scratch)
            entry["extract_status"] = "ok" if rootfs is not None else extract_info
            if rootfs is None:
                for idx in ("1", "2"):
                    cve = (row.get(f"cve_{idx}") or "").strip()
                    if cve:
                        entry["pairs"].append({"cve": cve, "triage_class": "unsupported_arch_or_rtos", "reason": extract_info})
                        class_counts["unsupported_arch_or_rtos"] += 1
                results.append(entry)
                continue

            arch_set: set[str] = set()
            has_libc = any((rootfs / d / f).exists() for d in ("lib", "lib32", "lib64", "usr/lib") for f in ("libc.so.0", "libc.so.6", "libuClibc-0.9.30.so"))
            if not has_libc:
                has_libc = any(rootfs.rglob("libc.so*"))
            for fp in rootfs.rglob("*"):
                if not fp.is_file() or fp.is_symlink() or fp.stat().st_size < 64:
                    continue
                try:
                    head = fp.read_bytes()[:64]
                except OSError:
                    continue
                if head[:4] == b"\x7fELF":
                    arch = architecture_for_elf_bytes(head)
                    if arch:
                        arch_set.add(arch)
            try:
                cands = auto_profile_candidates(infer_boot_plan(rootfs))
            except Exception:
                cands = []
            entry["architectures"] = sorted(arch_set)
            entry["has_libc"] = has_libc
            entry["auto_candidates"] = len(cands)
            entry["top_candidates"] = [
                {"target": c.get("target"), "protocol": c.get("protocol"), "arch": c.get("architecture")}
                for c in cands[:4]
            ]

            for idx in ("1", "2"):
                cve = (row.get(f"cve_{idx}") or "").strip()
                if not cve:
                    continue
                desc = row.get(f"description_{idx}") or ""
                if not has_libc:
                    pair_res = {"cve": cve, "triage_class": "delta_rootfs", "reason": "missing libc.so in extracted rootfs"}
                else:
                    pair_res = _scan_pair(rootfs, desc, arch_set, cve)
                entry["pairs"].append(pair_res)
                class_counts[pair_res["triage_class"]] += 1
        results.append(entry)

    return {
        "rank_range": f"{rank_start}-{rank_end}",
        "firmwares_scanned": len(results),
        "pair_class_counts": dict(class_counts),
        "entries": results,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for read-only D-Link dataset batch triage."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", required=True, help="Path to iot-patch-targets dataset directory")
    parser.add_argument("--rank-start", type=int, default=31)
    parser.add_argument("--rank-end", type=int, default=60)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--output-json", required=True)
    args = parser.parse_args(argv)
    report = run_batch_triage(
        Path(args.dataset_dir),
        rank_start=args.rank_start,
        rank_end=args.rank_end,
        limit=args.limit,
    )
    Path(args.output_json).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("Scanned:", report["firmwares_scanned"], "Counts:", report["pair_class_counts"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
