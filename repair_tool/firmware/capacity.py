"""Capacity primitives shared by the repair loop and the equivalence layer.

These helpers are deliberately free of workflow state: they parse, audit or
classify bytes that the controller already observed, so they can be unit
tested and reused without constructing a ``FirmwareWorkflow``.

Public surface (re-exported by ``loop.py`` for backward compatibility):
``mapping_for_pointer``, ``wrapper_source_memory_writes``,
``capacity_marker_audit``.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path


def mapping_for_pointer(maps_text: str, pointer: int) -> dict | None:
    """Return the ``/proc/self/maps`` entry containing ``pointer``.

    ``prefix`` is the number of writable bytes from ``pointer`` to the end of
    the mapping; it is the read-only bound a capacity probe reports before
    any write is authorized.
    """
    for line in maps_text.splitlines():
        match = re.match(
            r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([^ ]+)", line)
        if match is None:
            continue
        start = int(match.group(1), 16)
        end = int(match.group(2), 16)
        if start <= pointer < end:
            permissions = match.group(3)
            writable = (permissions[:2] == "rw"
                        and len(permissions) >= 4
                        and permissions[3] == "p")
            return {
                "start": start,
                "start_hex": f"0x{start:08x}",
                "end": end,
                "end_hex": f"0x{end:08x}",
                "permissions": permissions,
                "writable": writable,
                "prefix": end - pointer if writable else 0,
                "line": line[:500],
            }
    return None


def wrapper_source_memory_writes(source: str) -> list[str]:
    """Return memory assignments in a legacy wrapper's C source.

    Authorization needs to distinguish an already-read-only predicate from a
    wrapper that mutates memory.  Contract wording is not evidence.  This
    recognizes the C assignment subset accepted by the deterministic source
    validator; equality comparisons are not writes.
    """
    without_equality = re.sub(r"==|!=", " ", source)
    # A pointer declaration with an initializer binds a local name; it is not
    # a store through that pointer.  Remove the declaration target so
    # ``const unsigned char *p = (const unsigned char *)arg`` is not mistaken
    # for ``*p = ...``.
    without_equality = re.sub(
        r"(?:(?<=^)|(?<=[;,{(&|!]))\s*"
        r"(?:(?:const|volatile|unsigned|signed)\s+)*"
        r"(?:void|char|short|int|long|float|double|unsigned)\b"
        r"[^;{}=]*\*\s*[A-Za-z_]\w*\s*(?:\[[^\]]*\])?\s*=(?!=)",
        " ",
        without_equality,
        flags=re.IGNORECASE | re.DOTALL,
    )
    return re.findall(
        r"(?:\b\w+\s*\[[^]]+\]|\*\s*[A-Za-z_]\w*)\s*=(?!=)",
        without_equality, flags=re.DOTALL)


def capacity_marker_audit(marker_path: Path, contents: bytes) -> dict:
    """Describe a guest marker file without trusting its path or type."""
    try:
        exists = marker_path.is_file() and not marker_path.is_symlink()
    except OSError:
        exists = False
    return {
        "expected_marker_path": str(marker_path),
        "marker_exists": exists,
        "marker_size": len(contents),
        "marker_sha256": hashlib.sha256(contents).hexdigest(),
        "marker_empty": not contents,
    }
