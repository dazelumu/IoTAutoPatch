"""Deterministic out-of-scope boundary diagnosis for firmware triage and doctor."""
from __future__ import annotations

import json
from pathlib import Path

from ..arch.platforms import ELF_MACHINE_NAMES, classify_elf_identity
from .profiles.env_synthesis import detect_missing_elf_interpreter

_RTOS_MARKERS = (b"eCos", b"ecos", b"VxWorks", b"Nucleus")
_UIMAGE_MAGIC = b"\x27\x05\x19\x56"
_NON_LOCAL_BOUNDARIES = frozenset({
    "csrf_architecture_missing",
    "firmware_pki_signature_missing",
    "boot_time_credential_seed",
})


def diagnose_firmware_boundary(
    rootfs: Path,
    target_rel: str,
    *,
    target_kind: str = "elf",
    base_rootfs: Path | None = None,
    poc_path: Path | None = None,
) -> dict:
    """Classify deterministic out-of-scope boundaries for *target_rel* inside *rootfs*."""
    rootfs = Path(rootfs)
    target_path = rootfs / target_rel.lstrip("/")
    if not target_path.is_file():
        return {
            "supported": False,
            "boundary": "missing_target",
            "reason": f"Target file does not exist in rootfs: {target_rel}",
        }

    if poc_path is not None and Path(poc_path).is_file():
        try:
            poc_doc = json.loads(Path(poc_path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            poc_doc = None
        if isinstance(poc_doc, dict):
            declared = poc_doc.get("out_of_scope_boundary")
            if declared in _NON_LOCAL_BOUNDARIES:
                return {
                    "supported": False,
                    "boundary": str(declared),
                    "reason": (
                        f"PoC declares non-local architectural defect {declared!r}; "
                        "not repairable by an isolated binary call-site patch"
                    ),
                }

    if target_kind == "text_file":
        return {"supported": True, "boundary": None}

    try:
        head = target_path.read_bytes()[:4096]
    except OSError as exc:
        return {
            "supported": False,
            "boundary": "unreadable_target",
            "reason": f"Cannot inspect target header: {exc}",
        }

    if len(head) < 40 or head[:4] != b"\x7fELF":
        is_rtos = head[:4] == _UIMAGE_MAGIC or any(m in head for m in _RTOS_MARKERS)
        boundary = "bare_metal_rtos" if is_rtos else "non_elf_binary"
        return {
            "supported": False,
            "boundary": boundary,
            "reason": (
                "Target is a monolithic/RTOS firmware image rather than a Linux user-space ELF"
                if is_rtos else "Target is not a valid ELF executable or shared object"
            ),
        }

    elf_class = {1: "ELF32", 2: "ELF64"}.get(head[4])
    endianness = {1: "little", 2: "big"}.get(head[5])
    if elf_class is None or endianness is None:
        return {
            "supported": False,
            "boundary": "invalid_elf_header",
            "reason": "Unrecognized ELF class or endianness",
        }
    order = "big" if endianness == "big" else "little"
    machine_code = int.from_bytes(head[18:20], order)
    flags_offset = 36 if elf_class == "ELF32" else 48
    e_flags = int.from_bytes(head[flags_offset:flags_offset + 4], order) if len(head) >= flags_offset + 4 else 0
    identity = classify_elf_identity(
        elf_class=elf_class,
        endianness=endianness,
        machine_code=machine_code,
        e_flags=e_flags,
    )
    if identity["candidate"] is None:
        machine_name = ELF_MACHINE_NAMES.get(machine_code, f"e_machine={machine_code}")
        return {
            "supported": False,
            "boundary": "unregistered_architecture",
            "machine": machine_name,
            "reason": identity["family_reason"] or f"Unregistered ELF architecture {machine_name} ({elf_class}/{endianness})",
        }

    missing_dep = detect_missing_elf_interpreter(rootfs, target_rel)
    if missing_dep is not None:
        covered_by_base = False
        if base_rootfs is not None and Path(base_rootfs).is_dir():
            dep_rel = missing_dep.lstrip("/")
            base_dir = Path(base_rootfs)
            covered_by_base = (
                (base_dir / dep_rel).exists()
                or any((base_dir / sub / dep_rel).exists() for sub in ("lib", "lib32", "lib64", "usr/lib", "pfrm2.0/lib"))
            )
        if not covered_by_base:
            return {
                "supported": False,
                "boundary": "delta_rootfs_missing_base_libs",
                "missing_dependency": missing_dep,
                "reason": (
                    f"Delta/partial rootfs is missing runtime dependency {missing_dep!r}; "
                    "provide firmware.base_rootfs or a complete firmware rootfs"
                ),
            }

    return {"supported": True, "boundary": None}
