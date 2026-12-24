"""Fixed, bounded metadata collectors for a private FirmAE serial port."""
from __future__ import annotations

import os
import re
import socket
import stat
import threading
import time
import uuid
from collections.abc import Sequence
from pathlib import Path

from ..runtime_observations import MarkerObservation, NvramSnapshot, parse_nvram_dump

# Only emit a digest after a successful read. Keep each request on one TTY line.
_BB = 'BB=""; [ -x /firmadyne/busybox ] && BB=/firmadyne/busybox; '
_HASH = (
    'if h=$($BB sha256sum < "$f" 2>/dev/null) && [ -n "$h" ]; then a=sha256; '
    'elif h=$($BB md5sum < "$f" 2>/dev/null) && [ -n "$h" ]; then a=md5; '
    'else false; fi'
)
_SIZE = (
    'n=$($BB wc -c < "$f" 2>/dev/null || $BB stat -c %s "$f" 2>/dev/null) '
    '&& [ -n "$n" ]'
)
# _frame redirects stderr for the whole subshell. On a failed batch (including
# E2BIG), exit without an end marker so a partial dump cannot look complete.
_NVRAM = (
    _BB + 'echo __V3_NVRAM_BEGIN__;d=/firmadyne/libnvram;'
    'mt="";while read _ m t _;do [ "$m" = "$d" ]&&mt=$t;done </proc/mounts;'
    '[ -n "$mt" ]&&echo MOUNT_TYPE:$mt;'
    'for s in NVRAM OVERRIDE;do echo SECTION:$s;'
    '[ $s = NVRAM ]||{ d=$d.override;[ -e $d ]||continue; };'
    '[ -d $d -a -r $d -a -x $d ]&&[ ! -L $d ]||exit;'
    'set --;for f in $d/* $d/.[!.]* $d/..?*;do '
    '[ -f "$f" ]&&[ ! -L "$f" ]&&set -- "$@" "$f";done;'
    '[ $# = 0 ]&&continue;echo COUNT:$#;'
    'a=sha256;$BB sha256sum "$@"||{ a=md5;$BB md5sum "$@"||exit; };echo ALG:$a;'
    """$BB stat -c '%s %n' "$@"||$BB wc -c "$@"||exit;done;echo __V3_NVRAM_END__"""
)
_KEY_NAME = r"[a-zA-Z0-9._:+@=-]{1,255}"
_CANONICAL_KEY = re.compile(rf"KEY([:\t])({_KEY_NAME})\1[0-9]+\1(?:sha256|md5)\1[a-fA-F0-9]+")


def _nvram_rows(directory: str, lines: list[str]) -> list[str]:
    """Join one batch by exact path, accepting already canonical responders too."""
    if not lines:
        return []
    if lines[0].startswith(("KEY:", "KEY\t")):
        for line in lines:
            match = _CANONICAL_KEY.fullmatch(line)
            if not match or match[2] in (".", ".."):
                raise ValueError("Invalid NVRAM key")
        return lines

    metadata = re.compile(
        r"[ \t]*(?:(?P<digest>[a-fA-F0-9]{64}|[a-fA-F0-9]{32})|(?P<size>[0-9]{1,20}))[ \t]+"
        + re.escape(directory) + rf"/(?P<name>{_KEY_NAME})"
    )
    hashes: dict[str, str] = {}
    sizes: dict[str, str] = {}
    algorithm = count = None
    for index, line in enumerate(lines):
        if index == 0 and re.fullmatch(r"COUNT:[0-9]{1,7}", line):
            count = int(line[6:])
            continue
        if line in ("ALG:sha256", "ALG:md5") and algorithm is None:
            algorithm = line[4:]
            continue
        # Multi-file wc adds an aggregate, distinct from a real key named total.
        if index == len(lines) - 1 and len(sizes) >= 2 and re.fullmatch(r"[ \t]*[0-9]+[ \t]+total", line):
            continue
        match = metadata.fullmatch(line)
        if not match or match["name"] in (".", ".."):
            raise ValueError("Invalid NVRAM metadata")
        name = match["name"]
        entries = hashes if match["digest"] else sizes
        if name in entries:
            raise ValueError("Duplicate NVRAM metadata")
        entries[name] = match["digest"] or match["size"]
    if (not algorithm or not hashes or hashes.keys() != sizes.keys()
            or count is not None and count != len(hashes)):
        raise ValueError("Incomplete NVRAM metadata")
    return [f"KEY\t{name}\t{sizes[name]}\t{algorithm}\t{digest}" for name, digest in hashes.items()]


def _parse_nvram(raw: str) -> NvramSnapshot:
    """Normalize both guest namespaces before applying the canonical dump checks."""
    lines = raw.replace("\r\n", "\n").strip("\n").split("\n")
    try:
        primary = lines.index("SECTION:NVRAM")
        override = lines.index("SECTION:OVERRIDE")
        if (lines[0] != "__V3_NVRAM_BEGIN__" or lines[-1] != "__V3_NVRAM_END__"
                or not 0 < primary < override
                or any(not row.startswith(("MOUNT_TYPE:", "MOUNT:")) for row in lines[1:primary])):
            raise ValueError("Invalid NVRAM frame")
        rows = lines[:primary + 1]
        rows.extend(_nvram_rows("/firmadyne/libnvram", lines[primary + 1:override]))
        rows.append(lines[override])
        rows.extend(_nvram_rows("/firmadyne/libnvram.override", lines[override + 1:-1]))
        rows.append(lines[-1])
    except ValueError:
        return parse_nvram_dump("")
    return parse_nvram_dump("\n".join(rows))


def _path(value: str, *, marker: bool = False) -> str:
    prefix = r"/(?:tmp|var)/" if marker else "/"
    if (not isinstance(value, str) or len(value) > 240 or ".." in value
            or not re.fullmatch(prefix + r"[A-Za-z0-9._/-]+", value)
            or any(part in ("", ".") for part in value[1:].split("/"))):
        raise ValueError("Invalid guest path")
    return value


def _frame(sock_path: Path, script: str, deadline: float) -> str | None:
    tag = uuid.uuid4().hex
    start, end = (f"__V3S1{part}_{tag}__".encode() for part in "BE")
    line = (f'echo; echo "__V3S1B""_{tag}__"; ( {script} ) 2>/dev/null; '
            f'echo "__V3S1E""_{tag}__"\n').encode("ascii")
    try:
        parent = sock_path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_mode & 0o077 or sock_path.is_symlink()):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(max(0, deadline - time.monotonic()))
            sock.connect(str(sock_path))
            sock.sendall(line)
            data = bytearray()
            rows = None
            remaining = 1024 * 1024
            while remaining > 0 and time.monotonic() < deadline:
                sock.settimeout(max(0, deadline - time.monotonic()))
                chunk = sock.recv(min(8192, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                data.extend(chunk)
                while b"\n" in data:
                    row, _, data = data.partition(b"\n")
                    row = row.rstrip(b"\r")
                    if row == start:
                        if rows is not None:
                            return None
                        rows = []
                    elif rows is not None:
                        if row == end:
                            return b"\n".join(rows).decode("ascii")
                        rows.append(row)
    except (OSError, UnicodeError):
        return None
    return None


class Serial1Telemetry:
    """Read guest metadata from a local serial responder, serializing concurrent probes."""

    def __init__(self, serial1_sock: Path):
        self._path = serial1_sock
        self._lock = threading.Lock()

    def snapshot_nvram(self, timeout: float = 30.0) -> NvramSnapshot:
        """Collect sizes and digests from both namespaces without returning values."""
        with self._lock:
            return _parse_nvram(_frame(self._path, _NVRAM, time.monotonic() + timeout) or "")

    def check_markers(self, paths: Sequence[str], timeout: float = 10.0) -> MarkerObservation:
        """Inspect only requested temporary paths and distinguish absence from failure."""
        if isinstance(paths, str) or len(paths) > 64:
            raise ValueError("Expected at most 64 marker paths")
        checked = list(dict.fromkeys(_path(path, marker=True) for path in paths))
        markers = {}
        deadline = time.monotonic() + timeout
        with self._lock:
            for path in checked:
                script = (
                    _BB + f'f={path}; if [ -f "$f" ] && [ ! -L "$f" ]; then '
                    + _SIZE + ' && echo "PRESENT:$((n))"; '
                    'elif [ -e "$f" ] || [ -L "$f" ]; then echo PRESENT; else echo ABSENT; fi'
                )
                row = _frame(self._path, script, deadline)
                if row is None:
                    return MarkerObservation(False, False, False, {})
                if match := re.fullmatch(r"(PRESENT|ABSENT)(?::([0-9]{1,20}))?", row):
                    present = match[1] == "PRESENT"
                    if present or not match[2]:
                        markers[path] = {"present": present, "size": int(match[2]) if match[2] else None}
        return MarkerObservation(True, len(markers) == len(checked),
                                 any(entry["present"] for entry in markers.values()), markers)

    def measure_file_digest(self, guest_path: str, timeout: float = 10.0) -> tuple[str, str] | None:
        """Measure one regular file with the strongest available supported checksum."""
        script = (_BB + f'f={_path(guest_path)}; [ -f "$f" ] && [ ! -L "$f" ] && '
                  '{ ' + _HASH + ' && echo "$a:${h%% *}"; }')
        with self._lock:
            row = _frame(self._path, script, time.monotonic() + timeout) or ""
        if re.fullmatch(r"(?:sha256:[a-fA-F0-9]{64}|md5:[a-fA-F0-9]{32})", row):
            algorithm, digest = row.split(":")
            return algorithm, digest.lower()
        return None

    def check_process_alive(self, process_name: str, timeout: float = 10.0) -> bool | None:
        """Check an exact process name without returning process arguments."""
        if (not isinstance(process_name, str) or ".." in process_name
                or not re.fullmatch(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,127}", process_name)):
            raise ValueError("Invalid process name")
        # Missing applets can also return 1. Require readable process evidence
        # before reporting absence. Only compare argv[0], never later arguments.
        script = (
            _BB + f'p={process_name}; if $BB pidof "$p" >/dev/null 2>&1; then echo ALIVE; '
            'else state=; for d in /proc/[0-9]*; do '
            'if IFS= read -r name < "$d/comm"; then state=ABSENT; '
            '[ "$name" = "$p" ] && { state=ALIVE; break; }; fi; '
            # POSIX read lacks a NUL delimiter. Translate it on shells without read -d.
            'if IFS= read -r -d "" arg < "$d/cmdline" 2>/dev/null || '
            """arg=$($BB tr '\\000' '\\n' < "$d/cmdline" | { IFS= read -r x && echo "$x"; }); """
            'then state=ABSENT; [ "${arg##*/}" = "$p" ] && { state=ALIVE; break; }; fi; '
            'done; echo "$state"; fi'
        )
        with self._lock:
            row = _frame(self._path, script, time.monotonic() + timeout)
        return {"ALIVE": True, "ABSENT": False}.get(row)
