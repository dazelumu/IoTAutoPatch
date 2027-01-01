"""Fixed, bounded metadata collectors for a private FirmAE serial port."""
from __future__ import annotations

import os
import re
import socket
import stat
import threading
import time
import uuid
from collections.abc import Iterator, Sequence
from contextlib import suppress
from pathlib import Path

from ..runtime_observations import MarkerObservation, NvramSnapshot, parse_nvram_dump

_TX_CHUNK = 16  # One 16550A receive FIFO.
_TX_PAUSE = 0.002  # Leave room for 64 marker requests sharing a 10s deadline.

# The interactive shell edits each physical line, including heredoc input.
_BB = """BB=""
[ -x /firmadyne/busybox ] && BB=/firmadyne/busybox"""

_HASH = '''[ -f "$f" ] && [ ! -L "$f" ] || exit
if h=$($BB sha256sum < "$f") && [ -n "$h" ]; then
    a=sha256
elif h=$($BB md5sum < "$f") && [ -n "$h" ]; then
    a=md5
else
    exit
fi
echo "$a:${h%% *}"'''

_MARKER = """if [ -f "$f" ] && [ ! -L "$f" ]; then
    n=$($BB wc -c < "$f" || $BB stat -c %s "$f") || exit
    [ -n "$n" ] && echo "PRESENT:$((n))"
elif [ -e "$f" ] || [ -L "$f" ]; then
    echo PRESENT
else
    echo ABSENT
fi"""

# Require readable evidence before reporting absence. Compare only argv[0].
# Use tr on shells whose read builtin lacks the NUL delimiter option.
_PROCESS = r'''if $BB pidof "$p" >/dev/null 2>&1; then
    echo ALIVE
    exit
fi
state=
for d in /proc/[0-9]*; do
    if IFS= read -r name < "$d/comm"; then
        state=ABSENT
        [ "$name" = "$p" ] && { state=ALIVE; break; }
    fi
    if IFS= read -r -d "" arg < "$d/cmdline" 2>/dev/null ||
        arg=$($BB tr '\000' '\n' < "$d/cmdline" |
              { IFS= read -r x && echo "$x"; }); then
        state=ABSENT
        [ "${arg##*/}" = "$p" ] && { state=ALIVE; break; }
    fi
done
echo "$state"'''

# _frame redirects stderr for the whole subshell. On a failed batch (including
# E2BIG), exit without an end marker so a partial dump cannot look complete.
_NVRAM = _BB + r"""
sizes() {
    z=$($BB stat -c '%s %n' "$@" || $BB wc -c "$@") || exit
}
echo __V3_NVRAM_BEGIN__
d=/firmadyne/libnvram
mt=
while read _ m t _; do
    [ "$m" = "$d" ] && mt=$t
done </proc/mounts
[ -n "$mt" ] && echo MOUNT_TYPE:$mt
for s in NVRAM OVERRIDE; do
    echo SECTION:$s
    if [ "$s" = OVERRIDE ]; then
        d=$d.override
        [ -e "$d" ] || continue
    fi
    [ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ] || exit
    [ ! -L "$d" ] || exit
    set -- "$d"/*
    ok=1
    for f; do [ -f "$f" ] && [ ! -L "$f" ] || { ok=0; break; }; done
    for f in "$d"/.[!.]* "$d"/..?*; do
        [ -e "$f" ] || [ -L "$f" ] && ok=0
    done
    if [ "$ok" = 0 ]; then
        set --
        for f in "$d"/* "$d"/.[!.]* "$d"/..?*; do
            [ -f "$f" ] && [ ! -L "$f" ] && set -- "$@" "$f"
        done
    fi
    [ "$#" = 0 ] && continue
    echo COUNT:$#
    sizes "$@"
    pre=$z
    a=sha256
    $BB sha256sum "$@" || {
        a=md5
        $BB md5sum "$@" || exit
    }
    set -- "$d"/*
    ok=1
    for f; do [ -f "$f" ] && [ ! -L "$f" ] || { ok=0; break; }; done
    for f in "$d"/.[!.]* "$d"/..?*; do
        [ -e "$f" ] || [ -L "$f" ] && ok=0
    done
    if [ "$ok" = 0 ]; then
        set --
        for f in "$d"/* "$d"/.[!.]* "$d"/..?*; do
            [ -f "$f" ] && [ ! -L "$f" ] && set -- "$@" "$f"
        done
    fi
    [ "$#" -gt 0 ] || exit
    sizes "$@"
    [ "$pre" = "$z" ] || exit
    echo ALG:$a
    printf '%s\n' "$z"
done
echo __V3_NVRAM_END__"""

EMPTY_DIGEST = {
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "md5": "d41d8cd98f00b204e9800998ecf8427e",
}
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
    snapshot = parse_nvram_dump("\n".join(rows))
    for namespace in (snapshot.keys, snapshot.override_keys):
        for entry in namespace.values():
            if (entry.size == 0) != (entry.digest == EMPTY_DIGEST[entry.digest_alg]):
                return parse_nvram_dump("")
    return snapshot


def _path(value: str, *, marker: bool = False) -> str:
    prefix = r"/(?:tmp|var|htdocs|boaroot|www)/" if marker else "/"
    if (not isinstance(value, str) or len(value) > 240 or ".." in value
            or not re.fullmatch(prefix + r"[A-Za-z0-9._/-]+", value)
            or any(part in ("", ".") for part in value[1:].split("/"))):
        raise ValueError("Invalid guest path")
    return value


def _marker_paths(paths: Sequence[str]) -> list[str]:
    if isinstance(paths, str) or len(paths) > 64:
        raise ValueError("Expected at most 64 marker paths")
    return list(dict.fromkeys(_path(path, marker=True) for path in paths))


def _probe(variable: str, value: str, body: str) -> str:
    """Assign a validated ASCII path or process name in short literal pieces."""
    lines = [_BB, f'{variable}="{value[:48]}"']
    for i in range(48, len(value), 48):
        lines.append(f'{variable}="${{{variable}}}{value[i:i + 48]}"')
    return "\n".join([*lines, body])


def _send_request(sock: socket.socket, request: bytes, deadline: float) -> None:
    for offset in range(0, len(request), _TX_CHUNK):
        if offset:
            time.sleep(min(_TX_PAUSE, max(0, deadline - time.monotonic())))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        sock.sendall(request[offset:offset + _TX_CHUNK])


def _read_frame(sock: socket.socket, start: bytes, end: bytes, deadline: float) -> str | None:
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
    return None


def _frame(sock_path: Path, script: str, deadline: float) -> str | None:
    tag = uuid.uuid4().hex
    start, end = (f"__V3S1{part}_{tag}__".encode() for part in "BE")
    # Quote the delimiter so only the child shell expands the script. Split
    # the markers in the source to keep the console echo out of the response.
    delimiter = f"V3_{tag[:8]}"
    request = (
        f"(s=/firmadyne/sh; [ -x \"$s\" ] || s=sh; exec \"$s\")<<'{delimiter}'\n"
        f'echo\necho "__V3S1B""_{tag}__"\n'
        f"(\n{script}\n) 2>/dev/null\n"
        f'echo "__V3S1E""_{tag}__"\n'
        f"{delimiter}\n"
    ).encode("ascii")
    if any(len(line) > 72 for line in request.split(b"\n")):
        raise ValueError("Serial console line exceeds 72 bytes")
    try:
        parent = sock_path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_mode & 0o077 or sock_path.is_symlink()):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(max(0, deadline - time.monotonic()))
            sock.connect(str(sock_path))
            with suppress(OSError, UnicodeError):
                _send_request(sock, request, deadline)
                result = _read_frame(sock, start, end, deadline)
                if result is not None:
                    return result
            # Abort a partial heredoc before the next probe, even at deadline.
            sock.setblocking(False)
            sock.sendall(b"\x03\n")
    except OSError:
        return None
    return None


def _attempt_deadlines(deadline: float, attempts: int, pause: float) -> Iterator[float]:
    """Split the remaining time across attempts, pausing only before a retry."""
    for left in range(attempts, 0, -1):
        now = time.monotonic()
        if now >= deadline:
            return
        if left == 1 or deadline - now <= pause:
            yield deadline
            return
        yield now + (deadline - now) / left
        if deadline - time.monotonic() <= pause:
            return
        time.sleep(pause)


class Serial1Telemetry:
    """Serialize guest metadata probes and witness cleanup on the private console."""

    def __init__(self, serial1_sock: Path):
        self._path = serial1_sock
        self._lock = threading.Lock()

    def snapshot_nvram(self, timeout: float = 30.0) -> NvramSnapshot:
        """Collect sizes and digests from both namespaces without returning values."""
        deadline = time.monotonic() + timeout
        with self._lock:
            for end in _attempt_deadlines(deadline, 3, 0.5):
                raw = _frame(self._path, _NVRAM, end)
                if raw is not None:
                    snapshot = _parse_nvram(raw)
                    if snapshot.available and snapshot.complete:
                        return snapshot
        return parse_nvram_dump("")

    def clear_markers(self, paths: Sequence[str], timeout: float = 10.0) -> None:
        """Remove only twin-generated hit and allow paths, requiring a serial acknowledgement."""
        checked = _marker_paths(paths)
        if any(not re.fullmatch(r"/tmp/\.v3_[ha]_[0-9a-fA-F]{8}_[0-9a-f]{8}", path) for path in checked):
            raise ValueError("Invalid witness marker path")
        deadline = time.monotonic() + timeout
        with self._lock:
            for path in checked:
                script = _probe("f", path, '[ ! -L "${f%/*}" ] && $BB rm -f "$f" && echo CLEARED')
                if _frame(self._path, script, deadline) != "CLEARED":
                    raise OSError("Witness marker removal was not confirmed")

    def check_markers(self, paths: Sequence[str], timeout: float = 10.0) -> MarkerObservation:
        """Inspect only allowed marker paths and distinguish absence from failure."""
        checked = _marker_paths(paths)
        markers = {}
        deadline = time.monotonic() + timeout
        with self._lock:
            for path in checked:
                script = _probe("f", path, _MARKER)
                for end in _attempt_deadlines(deadline, 2, 0.3):
                    row = _frame(self._path, script, end)
                    if row is not None:
                        break
                else:
                    return MarkerObservation(False, False, False, {})
                if match := re.fullmatch(r"(PRESENT|ABSENT)(?::([0-9]{1,20}))?", row):
                    present = match[1] == "PRESENT"
                    if present or not match[2]:
                        markers[path] = {"present": present, "size": int(match[2]) if match[2] else None}
        return MarkerObservation(True, len(markers) == len(checked),
                                 any(entry["present"] for entry in markers.values()), markers)

    def measure_file_digest(self, guest_path: str, timeout: float = 10.0) -> tuple[str, str] | None:
        """Measure one regular file with the strongest available supported checksum."""
        script = _probe("f", _path(guest_path), _HASH)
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
        script = _probe("p", process_name, _PROCESS)
        with self._lock:
            row = _frame(self._path, script, time.monotonic() + timeout)
        return {"ALIVE": True, "ABSENT": False}.get(row)
