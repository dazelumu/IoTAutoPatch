"""Data-driven PID-1 supervisor for a resident MIPS HTTP daemon.

The profile artifact selects the rootfs target, argv, readiness statuses and
port.  This module implements only the generic lifecycle and the same admin
RPC surface used by the repair controller.  Vendor-specific supervisors remain
separate compatibility profiles.
"""
from __future__ import annotations

import copy
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path, PurePosixPath

from repair_tool.firmware.session.http_tunnel import isolated_http_tunnel
from repair_tool.firmware.session.processes import (
    copy_tree,
    process_start_id,
    remove_socket_path,
    sha,
)
from repair_tool.firmware.runtimes.native_proot_mips32be.loader import (
    executable_mappings,
    executable_mappings_from_bytes,
)

READY_TIMEOUT_SECONDS = 120.0
READY_POLL_SECONDS = 0.2
GDBSTUB_CONNECT_TIMEOUT_SECONDS = 10.0
GDBSTUB_CONNECT_POLL_SECONDS = 0.2
READINESS_HTTP_INTERVAL_SECONDS = 1.0
# Vendor modules may invoke slow external NVRAM helpers while handling the
# first request.  Two seconds was shorter than a real DAP-1620 boot under
# WSL/QEMU even though the service had bound port 80 and would return HTTP 200.
READY_HTTP_TIMEOUT_SECONDS = 5.0
CLEANUP_TERM_SECONDS = 3.0
CLEANUP_KILL_SECONDS = 2.0
TARGET_SERVICE_NAME = "generic-resident-http-daemon"
DEFAULT_FAULT_DEBUG_PORT = 12345
RUNTIME_PROBE_GATE_GUEST_PATH = "/tmp/.repair_runtime_probe_active"
QEMU_TARGET_SIGNAL = re.compile(
    rb"qemu: uncaught target signal (\d+)", re.IGNORECASE)
FATAL_SIGNAL_NAMES = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"}
GDB_REGISTER_NAMES = ("pc", "ra", "sp", "gp", "a0", "a1", "a2", "a3")
QEMU_PC_PATTERN = re.compile(r"\bpc=0x([0-9a-fA-F]{8})\b", re.IGNORECASE)
QEMU_GPR_LINE_PATTERN = re.compile(r"^\s*GPR(?:04|28):\s*(.*)$", re.IGNORECASE)
QEMU_REGISTER_PATTERN = re.compile(
    r"\b(a[0-3]|gp|sp|ra)\s+(?:0x)?([0-9a-fA-F]{8})\b", re.IGNORECASE)

NVRAM_SHIM_SOURCE = """
typedef unsigned int nv_size;
static char nv_keys[256][64];
static char nv_vals[256][4096];
static int nv_count = 0;

static unsigned nv_len(const char *s) {
    unsigned n = 0;
    while (s && s[n]) n++;
    return n;
}

static int nv_eq(const char *a, const char *b) {
    unsigned i = 0;
    while (a[i] && b[i]) { if (a[i] != b[i]) return 0; i++; }
    return a[i] == b[i];
}

static void nv_copy(char *dst, const char *src, unsigned cap) {
    unsigned i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}

static int nv_find(const char *key) {
    int i;
    for (i = 0; i < nv_count; i++) {
        if (nv_eq(nv_keys[i], key)) return i;
    }
    return -1;
}

static const char *nv_default(const char *key) {
    static const char def_keys[] = "IPAddress\0" "SubnetMask\0" "lan_ipaddr\0"
        "lan_netmask\0" "DefaultGateway\0" "IPAddressMode\0" "NetMask\0"
        "netmask\0" "LANIP\0" "ConfigSystemLanguage\0" "AdminID\0"
        "AdminPassword\0" "HTTPAuthentication\0" "AccessControlEnable\0"
        "ViewMode\0";
    static const char def_vals[] = "192.168.0.20\0" "255.255.255.0\0"
        "192.168.0.20\0" "255.255.255.0\0" "192.168.0.1\0" "static\0"
        "255.255.255.0\0" "255.255.255.0\0" "192.168.0.20\0" "eng\0"
        "admin\0" "\0" "1\0" "0\0" "3\0";
    unsigned ki = 0, vi = 0;
    while (def_keys[ki]) {
        if (nv_eq(key, def_keys + ki)) return def_vals + vi;
        while (def_keys[ki]) ki++;
        ki++;
        while (def_vals[vi]) vi++;
        vi++;
    }
    return (char *)0;
}

static char nv_empty[1];

static void nv_log_key(const char *key) {
    register long v0 asm("v0") = 4004;
    register long a0 asm("a0") = 2;
    register long a1 asm("a1") = (long)key;
    register long a2 asm("a2") = (long)nv_len(key);
    asm volatile("syscall" : "+r"(v0) :
                 "r"(a0), "r"(a1), "r"(a2) : "memory");
}

static char *nv_lookup(const char *key) {
    nv_log_key(key);
    int i = nv_find(key);
    if (i >= 0) return nv_vals[i];
    {
        const char *value = nv_default(key);
        if (value) return value;
    }
    return nv_empty;
}

int nvram_init(void) { return 0; }
int nvram_close(void) { return 0; }
int nvram_commit(void) { return 0; }
int nvram_unset(const char *key) {
    int i = nv_find(key);
    if (i < 0) return 0;
    nv_keys[i][0] = 0;
    nv_vals[i][0] = 0;
    return 0;
}
char *nvram_get(const char *key) { return nv_lookup(key); }
int nvram_set(const char *key, const char *value) {
    int i = nv_find(key);
    if (i < 0) {
        if (nv_count >= 256) return -1;
        i = nv_count++;
        nv_copy(nv_keys[i], key, 64);
    }
    nv_copy(nv_vals[i], value, 4096);
    return 0;
}
char *nvram_bufget(int index, const char *key) {
    (void)index;
    return nv_lookup(key);
}
int nvram_bufset(int index, const char *key, const char *value) {
    (void)index;
    return nvram_set(key, value);
}
int nvram_getall(char *buffer, int length) {
    int used = 0, i;
    if (!buffer || length <= 0) return -1;
    buffer[0] = 0;
    for (i = 0; i < nv_count; i++) {
        unsigned k = nv_len(nv_keys[i]);
        unsigned v = nv_len(nv_vals[i]);
        if ((int)(k + v + 2) >= length - used) break;
        nv_copy(buffer + used, nv_keys[i], k + 1);
        buffer[used + k] = '=';
        nv_copy(buffer + used + k + 1, nv_vals[i], v + 1);
        buffer[used + k + 1 + v] = '\\n';
        used += (int)(k + v + 2);
    }
    buffer[used] = 0;
    return used;
}

static int nv_parse_ip(const char *s, unsigned char *out) {
    int index = 0;
    unsigned value = 0;
    int digits = 0;
    unsigned octets[4];
    while (s && *s) {
        if (*s >= '0' && *s <= '9') {
            value = value * 10 + (unsigned)(*s - '0');
            digits++;
            if (digits > 3 || value > 255) return 0;
        } else if (*s == '.') {
            if (!digits || index >= 4) return 0;
            octets[index++] = value;
            value = 0;
            digits = 0;
        } else if (digits) {
            break;
        }
        s++;
    }
    if (!digits || index != 3) return 0;
    octets[index++] = value;
    for (index = 0; index < 4; index++) out[index] = (unsigned char)octets[index];
    return 1;
}

int inet_aton(const char *s, void *addr) {
    unsigned char bytes[4];
    if (!nv_parse_ip(s, bytes)) return 0;
    {
        unsigned char *out = (unsigned char *)addr;
        out[0] = bytes[0];
        out[1] = bytes[1];
        out[2] = bytes[2];
        out[3] = bytes[3];
    }
    return 1;
}

unsigned int inet_addr(const char *s) {
    unsigned char bytes[4];
    if (!nv_parse_ip(s, bytes)) return 0xffffffffu;
    return (unsigned int)bytes[0] | ((unsigned int)bytes[1] << 8)
        | ((unsigned int)bytes[2] << 16) | ((unsigned int)bytes[3] << 24);
}
"""


def resolve_fault_debug_settings(
    config: dict, *, fault_debug: bool = False,
    fault_debug_port: int | None = None,
) -> tuple[bool, int]:
    """Resolve fault diagnostics while preserving explicit profile choices.

    CPU tracing and gdbstub are diagnostic modes, not default boot modes: both
    can materially change timing or output volume.  A confirmed crash is the
    trigger for the controller to request one bounded diagnostic replay.
    """
    profile_debug = config.get("fault_debug", False)
    if not isinstance(profile_debug, bool):
        raise RuntimeError("Invalid fault_debug configuration")
    default_port = DEFAULT_FAULT_DEBUG_PORT if profile_debug else 0
    raw_port = (fault_debug_port if fault_debug_port is not None
                else config.get("fault_debug_port", default_port))
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Invalid fault_debug_port configuration") from exc
    if not 0 <= port <= 65535:
        raise RuntimeError("fault_debug_port is outside the TCP port range")
    enabled = bool(
        fault_debug or profile_debug
        or port > 0)
    return enabled, port


def compile_nvram_shim(architecture: str | None, output: Path) -> bool:
    """Compile a memory-backed NVRAM shim for the guest architecture."""
    clang = shutil.which("clang")
    if not clang:
        return False
    target = ("mipsel-linux-musl" if architecture == "mips32le"
              else "mips-linux-musl")
    source_path = output.with_suffix(".c")
    source_path.write_text(NVRAM_SHIM_SOURCE, encoding="utf-8")
    result = subprocess.run(
        [clang, f"--target={target}", "-nostdlib", "-shared", "-fPIC",
         "-march=mips1", "-fuse-ld=lld", "-O2", "-o", str(output),
         str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


UNALIGNED_PROBE_SOURCE = r'''
/* Runtime probe: one deliberately misaligned word store and load.
 *
 * Linux emulates unaligned user-space accesses and resumes; stock qemu-user
 * raises AdEL/AdES, which the guest sees as SIGBUS (BUS_ADRALN).  The
 * supervisor runs this once per session so the report states what the
 * emulator really did instead of trusting a label.
 *
 * Written in assembly so the probe needs no stack, no gp and no libc: it
 * ends with an exit syscall and returns 0 only when the misaligned access
 * was performed and read back.  Stock qemu-user dies with SIGBUS (rc 135).
 */
        .set noreorder
        .globl __start
        .text
__start:
        lui   $t0, %hi(buf)
        addiu $t0, $t0, %lo(buf)
        addiu $t0, $t0, 2
        li    $t1, 0x2a
        sw    $t1, 0($t0)        /* misaligned word store */
        lw    $t2, 0($t0)        /* misaligned word load  */
        li    $a0, 1
        bne   $t2, $t1, 1f
        nop
        li    $a0, 0             /* emulated and read back */
1:      li    $v0, 4001          /* exit */
        syscall

        .data
        .align 3
buf:    .space 8
'''


DEFAULT_QEMU_USER_DIR = Path.home() / "tools" / "qemu-user-unaligned"


def resolve_qemu_user_dir(configured: str | None) -> str | None:
    """Where the patched qemu-user build lives for this installation.

    Explicit configuration (profile key or ``REPAIR_QEMU_USER_DIR``) wins.
    Otherwise the standard build location is used when it exists, so a
    default installation gets the emulation without extra setup.  ``None``
    means: use the system emulator.
    """
    value = (configured or os.environ.get("REPAIR_QEMU_USER_DIR")
             or (str(DEFAULT_QEMU_USER_DIR) if DEFAULT_QEMU_USER_DIR.is_dir()
                 else None))
    return value or None


def qemu_user_candidates(architecture: str,
                         qemu_user_dir: str | None) -> list[tuple[str, str]]:
    """Return ``(path, origin)`` candidates for the architecture's qemu-user.

    A configured directory (the patched build) wins; the system emulator is
    the fallback so installations without the patched build keep working.
    """
    name = "qemu-mipsel" if architecture == "mips32le" else "qemu-mips"
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    if qemu_user_dir:
        candidate = Path(qemu_user_dir) / name
        if candidate.is_file():
            resolved = str(candidate.resolve())
            if resolved not in seen:
                seen.add(resolved)
                found.append((resolved, "configured_dir"))
    system = shutil.which(name)
    if system:
        resolved = str(Path(system).resolve())
        if resolved not in seen:
            seen.add(resolved)
            found.append((resolved, "system"))
    return found or [(name, "unresolved")]


def compile_unaligned_probe(architecture: str, output: Path) -> bool:
    """Cross-compile the misaligned-store probe for the guest architecture."""
    clang = shutil.which("clang")
    if not clang:
        return False
    target = ("mipsel-linux-musl" if architecture == "mips32le"
              else "mips-linux-musl")
    source_path = output.with_suffix(".S")
    source_path.write_text(UNALIGNED_PROBE_SOURCE, encoding="utf-8")
    result = subprocess.run(
        [clang, f"--target={target}", "-nostdlib", "-static",
         "-march=mips32r2", "-fuse-ld=lld", "-Wl,-e,__start",
         "-o", str(output), str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


def probe_unaligned_emulation(qemu: str, architecture: str,
                              runtime: Path) -> dict:
    """Run the probe under ``qemu`` and report whether it survived."""
    probe = runtime / f"unaligned-probe-{architecture}"
    if not probe.is_file() and not compile_unaligned_probe(architecture, probe):
        return {"status": "probe_unavailable"}
    try:
        result = subprocess.run(
            [qemu, str(probe)], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "probe_failed", "error": str(exc)[:200]}
    emulated = result.returncode == 0
    return {
        "status": "emulated" if emulated else "sigbus",
        "returncode": result.returncode,
    }


class TargetStartError(RuntimeError):
    def __init__(self, message: str, failure: dict):
        super().__init__(message)
        self.failure = failure


def _gdb_checksum(packet: bytes) -> int:
    return sum(packet) & 0xff


def _encode_gdb_packet(payload: bytes) -> bytes:
    return b"$" + payload + b"#" + f"{_gdb_checksum(payload):02x}".encode()


def _decode_gdb_packet(data: bytes) -> bytes | None:
    if len(data) < 4 or data[:1] != b"$" or data[-3:-2] != b"#":
        return None
    try:
        checksum = int(data[-2:], 16)
    except ValueError:
        return None
    payload = data[1:-3]
    return payload if _gdb_checksum(payload) == checksum else None


def _parse_gdb_stop(payload: bytes) -> tuple[str, int] | None:
    match = re.match(rb"[TS]([0-9a-fA-F]{2})", payload)
    if match is None:
        return None
    return "signal", int(match.group(1), 16)


def _resolve_guest_file(root: Path, guest_path: str) -> Path | None:
    """Resolve a guest absolute path to a regular file inside ``root``.

    Follows in-rootfs symlinks for a bounded number of hops; returns None
    on escapes, loops, or non-files.
    """
    from pathlib import PurePosixPath
    if not isinstance(guest_path, str) or not guest_path.startswith("/"):
        return None
    current = PurePosixPath(guest_path)
    try:
        for _ in range(9):
            parts = current.parts[1:]
            if not parts or any(part in {"", ".", ".."} for part in parts):
                return None
            candidate = root.joinpath(*parts)
            if candidate.is_symlink():
                target = os.readlink(candidate)
                if target.startswith("/"):
                    current = PurePosixPath(target)
                else:
                    current = PurePosixPath(
                        os.path.normpath(str(current.parent / target)))
                continue
            return candidate if candidate.is_file() else None
    except OSError:
        return None
    return None


def _parse_gdb_registers(payload: bytes,
                         little_endian: bool = False) -> dict[str, int]:
    raw = bytes.fromhex(payload.decode("ascii"))
    # Linux MIPS32 o32 register order ends with pc at word 37. The argument
    # and frame registers used here precede it and do not require a full XML
    # target description.  QEMU reports each register in target byte order,
    # so mips32le must not be decoded as big-endian.
    names = {
        4: "a0", 5: "a1", 6: "a2", 7: "a3",
        28: "gp", 29: "sp", 31: "ra", 37: "pc",
    }
    return {
        name: int.from_bytes(
            raw[index * 4:index * 4 + 4],
            "little" if little_endian else "big")
        for index, name in names.items()
        if len(raw) >= (index + 1) * 4
    }


def compile_runtime_nvram_wrapper(profile: dict, output: Path) -> bool:
    """Compile a static NVRAM reader outside the PID-1 namespace."""
    state = profile.get("supervisor_config", {}).get("runtime_state", [])
    entries = []
    for item in state if isinstance(state, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        parts = item["path"].split("/", 1)
        if (len(parts) == 2 and parts[0] == "gh_nvram" and parts[1]
                and isinstance(item.get("content"), str)):
            entries.append((parts[1], item["content"]))
    if not entries:
        return False
    clang = shutil.which("clang")
    linker = shutil.which("ld.lld")
    if not clang or not linker:
        return False
    source = (
        "#include <string.h>\n"
        "#include <unistd.h>\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc != 3 || __builtin_strcmp(argv[1], \"get\") != 0) "
        "{ return 127; }\n"
        "    const char *key = argv[2];\n"
        "    const char *value = \"\";\n"
        "    size_t length = 0;\n"
        "    if (0) {\n"
        + "".join(
            f"        if (__builtin_strcmp(key, {json.dumps(key)}) == 0) "
            f"{{ value = {json.dumps(value)}; "
            f"length = __builtin_strlen(value); }}\n"
            for key, value in entries)
        + "    }\n"
        "    if (length) { if (write(1, value, length) != (ssize_t)length) "
        "{ return 126; } }\n"
        "    return 0;\n"
        "}\n"
    )
    source_path = output.with_suffix(".c")
    source_path.write_text(source, encoding="utf-8")
    target = "mipsel-linux-musl" \
        if profile.get("architecture") == "mips32le" else "mips-linux-musl"
    result = subprocess.run(
        [clang, f"--target={target}", "-fuse-ld=lld", "-static", "-O2",
         "-o", str(output), str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


def _mathopd_server_blocks(conf_text: str) -> list[str]:
    """Return the text of every top-level ``Server { ... }`` block."""
    blocks: list[str] = []
    for match in re.finditer(r"(?m)^Server\s*\n\s*\{", conf_text):
        depth = 0
        start = match.end() - 1
        for index in range(start, len(conf_text)):
            char = conf_text[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(conf_text[match.start():index + 1])
                    break
    return blocks


class _SpawnedProcess:
    """Minimal handle for a process started with ``os.posix_spawn``."""

    def __init__(self, pid: int):
        self.pid = pid
        self.returncode: int | None = None

    def poll(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        try:
            done, status = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:
            self.returncode = 0
            return self.returncode
        if done == self.pid:
            self.returncode = os.waitstatus_to_exitcode(status)
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.returncode is None:
            try:
                done, status = os.waitpid(self.pid, os.WNOHANG)
            except ChildProcessError:
                self.returncode = 0
                break
            if done == self.pid:
                self.returncode = os.waitstatus_to_exitcode(status)
                break
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("posix_spawn", timeout)
            time.sleep(0.05)
        return self.returncode

    def kill(self) -> None:
        try:
            os.kill(self.pid, 9)
        except ProcessLookupError:
            pass

    def terminate(self) -> None:
        try:
            os.kill(self.pid, 15)
        except ProcessLookupError:
            pass


class GenericDaemonSupervisor:
    # Session-wide handles that lifecycle methods read before ``__init__``
    # has run in tests that build a bare instance with ``object.__new__``.
    tunnel = None
    stop_requested = False
    working_directory = None
    cgi_lifecycle = False
    cgi_target = ""
    cgi_aliases: tuple[str, ...] = ()
    _cgi_log_signal_offset = 0
    _cgi_exit_sequence = 0
    _cgi_exit_offset = 0

    def __init__(self, rootfs: Path, session: Path | None = None,
                 trace: bool = False, fault_debug: bool = False,
                 fault_debug_port: int | None = None,
                 qemu_user_dir: str | None = None):
        if os.getpid() != 1:
            raise RuntimeError("Supervisor must be PID 1 inside an isolated namespace")
        os.umask(0o077)
        self.trace = trace
        self.fault_debug = fault_debug
        self.out = session or Path("/tmp")
        self.out.mkdir(parents=True, exist_ok=True)
        artifact_path = self.out / "auto-profile.json"
        try:
            self.profile = json.loads(artifact_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Cannot read session profile: {exc}") from exc
        config = self.profile.get("supervisor_config")
        if self.profile.get("supervisor_template") != TARGET_SERVICE_NAME \
                or not isinstance(config, dict):
            raise RuntimeError("Profile does not select generic-resident-http-daemon")
        self.target_rel = self.profile["target"]
        self.process_rel = self.profile.get("process_target", self.target_rel)
        self.argv = [str(item) for item in config["argv"]]
        self.working_directory = (
            "/" + str(config["cwd"]).lstrip("/")
            if config.get("cwd") else None)
        self.port = int(config.get("port", 80))
        self.readiness_path = str(config.get("readiness_path", "/"))
        self.readiness_statuses = set(config.get("readiness_statuses", (200,)))
        self.prestart, self.prestart_skipped_for_shim = (
            self._effective_prestarts(config))
        self.read_only_paths = [
            str(item) for item in config.get("read_only_paths", ())]
        self.vendor_service = self._parse_vendor_service(
            config.get("vendor_service"))
        self.root = self.out / "rootfs"
        self.runtime = self.out / "runtime"
        copy_tree(Path(rootfs), self.root)
        # The vendor image ships ``tmp -> var/tmp``.  proot resolves a
        # binding target through the rootfs, so ``-b runtime:/tmp`` would
        # land on ``/var/tmp`` and then be shadowed by the ``/var``
        # binding the vendor chain adds later; the daemon's ``/tmp`` would
        # then miss the session socket and runtime files.  Replace the
        # link with a real directory in the private copy so the binding
        # is literal.  ``/var/tmp`` keeps serving through ``/var``.
        self._materialize_tmp_directory(self.root)

        for name in ("etc", "run", "log", "tmp"):
            (self.runtime / name).mkdir(parents=True, exist_ok=True)
        if config.get("runtime_config") is not None:
            (self.runtime / "lighttpd.conf").write_text(
                self._lighttpd_config(config.get("runtime_config")),
                encoding="utf-8")
        for item in config.get("runtime_state", []):
            state_path = self.root / item["path"]
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(item["content"], encoding="utf-8")
        runtime_dirs = list(config.get("runtime_dirs", []))
        if config.get("target_lifecycle") == "per-request-cgi":
            # CGI/FastCGI children routinely use the standard writable
            # locations (temporary XML bodies, logs, pid files).  Vendor
            # init creates them at boot; a rehosted session must too.
            runtime_dirs += [item for item in
                             ("/tmp", "/var/tmp", "/var/log", "/run")
                             if item not in runtime_dirs]
        for item in runtime_dirs:
            if (not isinstance(item, str) or not item.startswith("/")
                    or "\\" in item or "\x00" in item):
                raise RuntimeError("Invalid runtime directory in automatic profile")
            parts = PurePosixPath(item).parts[1:]
            if not parts or any(part in {"", ".", ".."} for part in parts):
                raise RuntimeError("Unsafe runtime directory in automatic profile")
            (self.root.joinpath(*parts)).mkdir(parents=True, exist_ok=True)
        for item in config.get("runtime_symlinks", []):
            self._create_runtime_symlink(item)
        self.runtime_adaptations: list[dict] = []
        if self.vendor_service is not None:
            self._adapt_cgi_xmldb_socket()
        process_target = self.root / self.process_rel
        patch_target = self.root / self.target_rel
        if process_target.is_symlink() or not process_target.is_file():
            raise RuntimeError("Configured target is not a regular file")
        self.original_sha = {
            self.process_rel: sha(process_target),
            self.target_rel: sha(patch_target),
        }
        self.process_sha = self.original_sha[self.process_rel]
        self.cgi_lifecycle = (
            config.get("target_lifecycle") == "per-request-cgi"
            and bool(config.get("cgi_target")))
        self.cgi_target = (
            "/" + str(config["cgi_target"]).lstrip("/")
            if self.cgi_lifecycle else "")
        # Paths the daemon may ``exec`` to run the same file: vendor web
        # servers often name a symlink (``prog.fcgi -> /bin/prog.cgi``) in
        # their FastCGI/CGI configuration.
        self.cgi_aliases = tuple(
            "/" + str(alias).lstrip("/")
            for alias in config.get("cgi_aliases", ())
            if isinstance(alias, str) and alias.strip()) \
            if self.cgi_lifecycle else ()
        self._cgi_exit_offset = 0
        self._mappings, self._elf_header = executable_mappings(patch_target)
        self.process: subprocess.Popen | None = None
        self.prestart_processes: list[subprocess.Popen] = []
        self.target: dict | None = None
        self.launch_sequence = 0
        self.tunnel = None
        self.stop_requested = False
        self.exit_lock = threading.Lock()
        self.monitor = None
        self.fault_socket: socket.socket | None = None
        self.fault_debug_context: dict | None = None
        self.read_only_mounted = False
        self.report = {
            "session": str(self.out),
            "adapter": "generic-resident-http-daemon",
            "profile": self.profile.get("profile_name"),
            "target_rel": self.target_rel,
            "process_target_rel": self.process_rel,
            "events": [],
        }
        if self.runtime_adaptations:
            self.report["runtime_adaptations"] = list(self.runtime_adaptations)
            for adaptation in self.runtime_adaptations:
                self.event("runtime_adaptation_applied", **adaptation)
        if getattr(self, "runtime_compatibility", None):
            self.report["runtime_compatibility"] = dict(
                self.runtime_compatibility)
        for name, details in getattr(self, "_pending_events", []):
            self.event(name, **details)
        self._pending_events = []
        if self.prestart_skipped_for_shim:
            self.event("prestart_skipped_for_nvram_shim",
                       programs=self.prestart_skipped_for_shim)
        self._install_runtime_nvram_wrapper(config.get("runtime_state", []))
        proot = shutil.which("proot") or "proot"
        architecture = self.profile.get("architecture")
        qemu_user_dir = resolve_qemu_user_dir(
            qemu_user_dir or config.get("qemu_user_dir"))
        # A live gdbstub is cheap and gives a fatal SIGSEGV its PC/RA window.
        # Legacy automatic profiles predate the persisted defaults, so resolve
        # the setting here as well as in newly generated profile artifacts.
        self.fault_debug, self.fault_debug_port = resolve_fault_debug_settings(
            config, fault_debug=fault_debug,
            fault_debug_port=fault_debug_port)
        candidates = qemu_user_candidates(architecture, qemu_user_dir)
        qemu, qemu_origin = candidates[0]
        self.qemu_base = qemu
        # Record what the emulator actually does with a misaligned word
        # store.  Vendor binaries that rely on the kernel's emulation only
        # load under a qemu-user that emulates it.
        (self.runtime / "etc").mkdir(parents=True, exist_ok=True)
        probe = probe_unaligned_emulation(qemu, architecture, self.runtime)
        try:
            qemu_sha = sha(Path(qemu)) if Path(qemu).is_file() else None
        except OSError:
            qemu_sha = None
        self.runtime_compatibility = {
            "qemu_user": qemu,
            "qemu_user_origin": qemu_origin,
            "qemu_user_sha256": qemu_sha,
            "unaligned_access": probe,
            "note": ("misaligned guest loads/stores are emulated like the "
                     "Linux kernel does" if probe.get("status") == "emulated"
                     else "misaligned guest loads/stores raise SIGBUS"),
        }
        self.event("runtime_compatibility", **self.runtime_compatibility)
        self.prefix = [proot, "-v", "1", "-r", str(self.root), "-q", qemu,
                       "-b", str(self.runtime) + ":/tmp",
                       "-b", str(self.runtime / "log") + ":/runtime-log",
                       "-b", "/proc:/proc", "-b", "/dev/null:/dev/null",
                       "-b", "/dev/random:/dev/random",
                       "-b", "/dev/urandom:/dev/urandom",
                       "-w", self.working_directory or "/"]
        self.env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        if config.get("nvram_shim"):
            shim = self.runtime / "librepair-nvram.so"
            if not compile_nvram_shim(self.profile.get("architecture"), shim):
                raise RuntimeError("Cannot compile the guest NVRAM shim")
            guest_lib_dir = self.root / "lib"
            guest_shim = guest_lib_dir / "librepair-nvram.so"
            guest_lib_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(shim, guest_shim)
            self.env["QEMU_SET_ENV"] = \
                "LD_PRELOAD=/lib/librepair-nvram.so,Debug_Trace_Level=99"
            nvramd_pid = self.root / "var/run/nvramd.pid"
            nvramd_pid.parent.mkdir(parents=True, exist_ok=True)
            nvramd_pid.write_text("1\n", encoding="utf-8")

    def event(self, name: str, **details) -> None:
        self.report.setdefault("events", []).append(
            {"event": name, "time": time.time(), **details})
        (self.out / "report.json").write_text(
            json.dumps(self.report, indent=2), encoding="utf-8")

    def _create_runtime_symlink(self, item: dict, *,
                                link_root: Path | None = None) -> None:
        """Create a vendor-created CGI symlink inside the private copy.

        Vendor service scripts expose a CGI with ``ln -s /htdocs/cgibin
        /var/htdocs/upnp/<iface>/soap.cgi``.  The link is created here, in
        the session's own rootfs copy, only when both ends stay inside the
        copy and the target is an existing regular file.
        """
        link = item.get("link") if isinstance(item, dict) else None
        target = item.get("target") if isinstance(item, dict) else None
        if (not isinstance(link, str) or not link.startswith("/")
                or not isinstance(target, str) or not target.startswith("/")
                or "\\" in link or "\\" in target
                or "\x00" in link or "\x00" in target):
            raise RuntimeError("Invalid runtime symlink in automatic profile")
        link_parts = PurePosixPath(link).parts[1:]
        target_parts = PurePosixPath(target).parts[1:]
        if (not link_parts or not target_parts
                or any(part in {"", ".", ".."} for part in link_parts)
                or any(part in {"", ".", ".."} for part in target_parts)):
            raise RuntimeError("Unsafe runtime symlink in automatic profile")
        host_link = (link_root or self.root).joinpath(*link_parts)
        host_target = self.root.joinpath(*target_parts)
        # The link lives in link_root (which may be the bound /var); its
        # target always refers to the rootfs copy, which is what the guest
        # path resolves to.
        if not host_link.parent.resolve().is_relative_to(
                (link_root or self.root).resolve()):
            raise RuntimeError("Runtime symlink escapes the private rootfs")
        if (host_target.is_symlink() or not host_target.is_file()
                or not host_target.resolve().is_relative_to(self.root.resolve())):
            raise RuntimeError(
                "Runtime symlink target is not a regular file in the rootfs")
        host_link.parent.mkdir(parents=True, exist_ok=True)
        # The link content is the guest's absolute target path; proot
        # translates it inside the session, whether the link itself sits
        # in the rootfs copy or in the bound /var directory.
        guest_target = "/" + "/".join(target_parts)
        if host_link.is_symlink() or host_link.exists():
            if host_link.is_symlink() and os.readlink(host_link) == guest_target:
                return
            raise RuntimeError(
                "Runtime symlink path already exists with other content")
        os.symlink(guest_target, host_link)
        # __init__ runs before self.report exists; stash the event and
        # flush it once the report is created.
        pending = getattr(self, "_pending_events", None)
        if pending is None:
            self._pending_events = pending = []
        pending.append(("runtime_symlink_created", {"link": link, "target": target}))

    @staticmethod
    def _effective_prestarts(config: dict) -> tuple[list[str], list[str]]:
        configured = [str(item) for item in config.get("prestart", ())]
        if not config.get("nvram_shim"):
            return configured, []
        skipped = [item for item in configured
                   if Path(item).name in {"nvram_daemon", "nvramd"}]
        remaining = [item for item in configured if item not in skipped]
        return remaining, skipped

    def _lighttpd_config(self, runtime_config) -> str:
        modules: list[str] = []
        directives: list[str] = []
        if runtime_config == "lighttpd-minimal":
            pass
        elif isinstance(runtime_config, dict) and "vendor_config" in runtime_config:
            return self._lighttpd_vendor_config(self.root, runtime_config)
        elif isinstance(runtime_config, dict):
            modules.extend(str(item) for item in runtime_config.get("modules", ()))
            directives.extend(
                str(item) for item in runtime_config.get("directives", ()))
        else:
            raise RuntimeError("Unsupported lighttpd runtime configuration")
        module_text = ", ".join(f'"{self._lighttpd_module(item)}"' for item in modules)
        lines = [
            f"server.modules = ({module_text})",
            'server.bind = "0.0.0.0"',
            'server.port = 80',
            'server.event-handler = "select"',
            'server.document-root = "/www"',
            'server.errorlog = "/tmp/error.log"',
            'server.pid-file = "/tmp/lighttpd.pid"',
            'server.upload-dirs = ("/tmp")',
            *directives,
        ]
        return '\n'.join(lines) + '\n'

    @staticmethod
    def _lighttpd_vendor_config(root: Path, runtime_config: dict) -> str:
        """Session copy of a vendor lighttpd config without TLS blocks.

        The vendor config is kept verbatim so its CGI / FastCGI routing
        still works.  ``$SERVER["socket"]`` blocks that enable ``ssl.engine``
        are removed with brace balancing: an image carries no certificate
        material, so lighttpd refuses to start while they are present.
        The vendor pid-file, error log and upload dirs are pointed at the
        session's private /tmp, which the runtime binding provides.
        """
        relative = runtime_config.get("vendor_config")
        if not isinstance(relative, str) or not relative.startswith("/"):
            raise RuntimeError("Invalid vendor lighttpd configuration path")
        parts = [part for part in relative.split("/") if part]
        if any(part in {"", ".", ".."} for part in parts):
            raise RuntimeError("Unsafe vendor lighttpd configuration path")
        source = Path(root).joinpath(*parts)
        if source.is_symlink() or not source.is_file():
            raise RuntimeError("Vendor lighttpd configuration is missing")
        text = source.read_text(encoding="utf-8", errors="replace")
        output: list[str] = []
        index = 0
        pattern = re.compile(r'\$SERVER\[\s*"socket"\s*\]\s*==')
        while index < len(text):
            match = pattern.search(text, index)
            if match is None:
                output.append(text[index:])
                break
            output.append(text[index:match.start()])
            brace = text.find("{", match.end())
            if brace < 0:
                output.append(text[match.start():])
                break
            depth = 0
            end = brace
            for end in range(brace, len(text)):
                char = text[end]
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        break
            else:
                end = len(text) - 1
            block = text[match.start():end + 1]
            # Only TLS blocks are dropped; plain conditional sockets stay.
            if not re.search(r"ssl\.engine\s*=\s*\"enable\"", block):
                output.append(block)
            index = end + 1
        result = "".join(output)
        # Point the vendor's own runtime paths at the session's /tmp.
        result = re.sub(r'(?m)^(\s*server\.pid-file\s*=\s*)"[^"]*"', r'\1"/tmp/lighttpd.pid"', result)
        result = re.sub(r'(?m)^(\s*server\.errorlog\s*=\s*)"[^"]*"', r'\1"/tmp/error.log"', result)
        result = re.sub(r'(?m)^(\s*server\.upload-dirs\s*=\s*)\([^)]*\)', r'\1("/tmp")', result)
        # Rehost serves IPv4 only; the vendor's dual-stack wildcard is not
        # needed and is not reachable inside the isolated namespace.
        result = re.sub(r'(?m)^(\s*server\.use-ipv6\s*=\s*)"enable"',
                        r'\1"disable"', result)
        # The vendor's explicit ``$SERVER["socket"] == "0.0.0.0:<port>"``
        # block duplicates the top-level ``server.port`` bind (lighttpd binds
        # every socket it sees in a ``$SERVER["socket"]`` condition).  On the
        # device the IPv6 wildcard kept them distinct; with IPv4 only the
        # second bind fails with "address already in use".  Drop blocks that
        # only repeat the top-level port.
        port_match = re.search(r'(?m)^\s*server\.port\s*=\s*(\d+)\s*$', result)
        if port_match:
            top_port = port_match.group(1)
            result = re.sub(
                r'\$SERVER\[\s*"socket"\s*\]\s*==\s*"0\.0\.0\.0:' + top_port +
                r'"\s*\{[^{}]*\}\s*', "", result)
        result = GenericDaemonSupervisor._fastcgi_subpath_routing(root, result)
        if not result.strip():
            raise RuntimeError("Vendor lighttpd configuration became empty")
        return result

    @staticmethod
    def _fastcgi_subpath_routing(root: Path, text: str) -> str:
        """Let a FastCGI binary dispatch sub-URIs it declares itself.

        A vendor ``fastcgi.server`` entry may be a prefix (``"/HNAP1/"``)
        with ``check-local => enable``.  Some CGI binaries dispatch on
        deeper URIs (``/HNAP1/Login``) that have no file in the docroot,
        so lighttpd answers 404 before the CGI sees them.  When the
        binary itself contains such a literal, the session disables the
        docroot existence check for that one prefix: routing is then
        decided by the CGI, exactly as the binary expects.
        """
        entry = re.compile(
            r'"(?P<prefix>/[^"]*/)"\s*=>\s*\(\((?P<body>(?:.|\n)*?)\)\)',
            re.MULTILINE)
        output: list[str] = []
        index = 0
        for match in entry.finditer(text):
            output.append(text[index:match.start()])
            body = match.group("body")
            bin_match = re.search(r'"bin-path"\s*=>\s*"([^"]+)"', body)
            if not bin_match or '"check-local" => "enable"' not in body:
                output.append(match.group(0))
                index = match.end()
                continue
            target = _resolve_guest_file(root, bin_match.group(1))
            prefix = match.group("prefix").encode("ascii", "ignore")
            if target is None or not prefix:
                output.append(match.group(0))
                index = match.end()
                continue
            try:
                if target.stat().st_size > 16 * 1024 * 1024:
                    raise OSError
                data = target.read_bytes()
            except OSError:
                output.append(match.group(0))
                index = match.end()
                continue
            if not re.search(
                    re.escape(prefix) + rb"[A-Za-z0-9._-]+", data):
                output.append(match.group(0))
                index = match.end()
                continue
            output.append(match.group(0).replace(
                '"check-local" => "enable"', '"check-local" => "disable"', 1))
            index = match.end()
        output.append(text[index:])
        return "".join(output)

    def _install_runtime_nvram_wrapper(self, state: list) -> None:
        """Build a tiny NVRAM reader for this private session.

        Vendor daemons frequently execute ``nvram get`` while serving even a
        readiness request.  The bare-metal command probes an ioctl device that
        does not exist under PRoot, and compatibility libraries can spend their
        whole first-call budget seeding defaults.  When the auto profile
        supplies ``gh_nvram`` state, compile a static architecture-matching
        reader for exactly those keys; unknown reads return empty without
        spawning another process.
        """
        entries = []
        for item in state:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                continue
            parts = item["path"].split("/", 1)
            if (len(parts) == 2 and parts[0] == "gh_nvram" and parts[1]
                    and isinstance(item.get("content"), str)):
                entries.append((parts[1], item["content"]))
        if not entries:
            return
        precompiled = self.runtime / "nvram-wrapper"
        vendor = self.root / "bin" / "nvram"
        preserved = self.root / "bin" / "nvram.vendor"
        if not vendor.is_file() or preserved.exists():
            return
        if not precompiled.is_file():
            self.event("runtime_nvram_wrapper_unavailable")
            return
        vendor.replace(preserved)
        precompiled.replace(vendor)
        vendor.chmod(0o755)
        self.event("runtime_nvram_wrapper_installed", keys=[key for key, _ in entries])

    @staticmethod
    def _lighttpd_module(value: str) -> str:
        if not value or any(char in value for char in ('"', "'", '\\', '\0', '\r', '\n')):
            raise RuntimeError("Invalid lighttpd module name")
        return value

    def _readiness_ok(self) -> bool:
        """Probe the daemon directly, without host proxy or urllib behavior."""
        # A daemon bound with SO_BINDTODEVICE to a vendor interface is not
        # reachable through loopback; probe the addresses assigned to the
        # session interfaces first, then loopback.
        for address in self._readiness_addresses():
            request = (
                f"GET {self.readiness_path} HTTP/1.0\r\n"
                f"Host: {address}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            try:
                with socket.create_connection((address, self.port),
                                      timeout=READY_HTTP_TIMEOUT_SECONDS) as stream:
                    stream.settimeout(READY_HTTP_TIMEOUT_SECONDS)
                    stream.sendall(request)
                    stream.shutdown(socket.SHUT_WR)
                    status = stream.recv(128)
                    if not status or not status.startswith(b"HTTP/"):
                        continue
                    code = int(status.split(b" ", 2)[1])
                    if code in self.readiness_statuses:
                        return True
            except (OSError, ValueError, IndexError):
                continue
        return False

    def _readiness_addresses(self) -> list[str]:
        addresses = list(getattr(self, "readiness_addresses", []) or [])
        if "127.0.0.1" not in addresses:
            addresses.append("127.0.0.1")
        return addresses

    def _listener_exists(self) -> bool:
        """Check the isolated namespace TCP table without resolving fd owners."""
        port = f"{self.port:04X}"
        for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
            try:
                lines = table.read_text().splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                fields = line.split()
                if (len(fields) >= 4 and fields[3] == "0A"
                        and fields[1].rsplit(":", 1)[-1].upper() == port):
                    return True
        return False

    def _record_exit(self, returncode: int) -> None:
        if self.target is None:
            return
        signum = -returncode if returncode < 0 else None
        debug_context = getattr(self, "fault_debug_context", None)
        self.fault_debug_context = None
        qemu_target_signal = None
        log = self.out / f"target-{self.launch_sequence}.log"
        if not self.cgi_lifecycle:
            try:
                signals = QEMU_TARGET_SIGNAL.findall(log.read_bytes())
                if signals:
                    qemu_target_signal = int(signals[-1])
            except (OSError, ValueError):
                qemu_target_signal = None
        # In per-request-CGI mode the daemon log also carries QEMU signal
        # lines for CGI children; those belong to the CGI ledger and must not
        # be reported as the resident daemon's own exit signal.
        if qemu_target_signal is not None:
            signum = qemu_target_signal
        context_signal = (
            debug_context.get("signal")
            if isinstance(debug_context, dict) else None)
        if type(context_signal) is int:
            signum = context_signal
        try:
            signal_name = signal.Signals(signum).name if signum else None
        except ValueError:
            signal_name = None
        if getattr(self, "fault_socket", None) is not None:
            if debug_context is None:
                # A crashed stub must still produce a bounded diagnostic
                # window.  QEMU can stop emitting packets after an abnormal
                # disconnect; an infinite blocking read here would hang the
                # monitor thread.
                self.fault_socket.settimeout(5.0)
                debug_context = self._collect_gdb_fault_context()
            try:
                self.fault_socket.close()
            except OSError:
                pass
            self.fault_socket = None
        if (debug_context is None and signal_name in FATAL_SIGNAL_NAMES
                and self.target.get("fault_log") is not None):
            debug_context = self.parse_fault_context(
                self.target.get("fault_log"))
        record = {
            "pid": self.target["pid"],
            "label": self.target["label"],
            "program": "/" + getattr(self, "process_rel", self.target_rel),
            "sha256": self.target["sha256"],
            "exit_code": None if signum is not None else returncode,
            "signal": signum,
            "signal_name": signal_name,
            "intentional": self.target.get("intentional_stop", False),
            "phase": "running",
            "identity_confirmed": True,
            "launch_id": self.target.get("launch_id"),
            "host_returncode": returncode,
            "qemu_target_signal": qemu_target_signal,
            "source": ("PRoot wait + QEMU target signal log"
                       if qemu_target_signal is not None
                       else "PRoot host process wait status"),
            "fault_log_path": (
                str(self.target.get("fault_log"))
                if self.target.get("fault_log") is not None else None),
            "debug_context": debug_context,
            "observed_at": time.time(),
        }
        with self.exit_lock:
            # Deduplicate against the ledger without re-entering the CGI
            # collectors (they take this lock too).
            if self.cgi_lifecycle:
                self._collect_cgi_exits_locked()
                self._collect_cgi_log_signals_locked()
            if any(item.get("pid") == record["pid"]
                   for item in self._read_exit_ledger()):
                return
            with (self.out / "target-exits.jsonl").open("a") as stream:
                stream.write(json.dumps(record) + "\n")
        self.event("target_exit", pid=record["pid"], signal=signal_name,
                   intentional=record["intentional"],
                   launch_id=record["launch_id"])

    def _collect_gdb_fault_context(self) -> dict | None:
        try:
            endian = "little" if self.profile.get(
                "architecture") == "mips32le" else "big"
            while True:
                payload = self._gdb_read_packet()
                if payload is None:
                    return None
                stop = _parse_gdb_stop(payload)
                if stop is None:
                    continue
                if stop[1] not in {11, 7, 4, 10, 8}:
                    return None
                registers = _parse_gdb_registers(
                    self._gdb_command(b"g"), little_endian=endian == "little")
                context = {
                    "source": "qemu gdbstub fault stop",
                    "signal": stop[1],
                    **{name: registers[name]
                       for name in GDB_REGISTER_NAMES if name in registers},
                }
                code_words = []
                try:
                    with (self.root / self.target_rel).open("rb") as target_file:
                        for register in ("pc", "ra"):
                            address = registers.get(register)
                            if not isinstance(address, int):
                                continue
                            value = self.read_guest_word(target_file, address)
                            if value is not None:
                                code_words.append({
                                    "register": register,
                                    "vaddr": address,
                                    "bytes_hex": value,
                                })
                except OSError:
                    pass
                if code_words:
                    context["static_code_words"] = code_words
                return context
        except (OSError, ValueError):
            return None

    def _gdb_send_packet(self, payload: bytes) -> None:
        assert self.fault_socket is not None
        self.fault_socket.sendall(_encode_gdb_packet(payload))

    def _gdb_read_packet(self) -> bytes | None:
        assert self.fault_socket is not None
        data = bytearray()
        while len(data) <= 4096:
            block = self.fault_socket.recv(4096)
            if not block:
                return None
            data.extend(block)
            if data[:1] != b"+":
                break
            data = data[1:]
        if data[:1] != b"$":
            return None
        while b"#" not in data or len(data.split(b"#", 1)[1]) < 2:
            block = self.fault_socket.recv(4096)
            if not block:
                return None
            data.extend(block)
        payload = _decode_gdb_packet(bytes(data))
        if payload is not None:
            self.fault_socket.sendall(b"+")
        return payload

    def _gdb_command(self, command: bytes) -> bytes:
        self._gdb_send_packet(command)
        payload = self._gdb_read_packet()
        if payload is None:
            raise OSError("invalid GDB response")
        return payload

    def _monitor_process(self) -> None:
        process = self.process
        if process is None:
            return
        while process.poll() is None:
            fault_socket = getattr(self, "fault_socket", None)
            if fault_socket is None:
                time.sleep(READY_POLL_SECONDS)
                continue
            readable, _, _ = select.select(
                [fault_socket], [], [], READY_POLL_SECONDS)
            if not readable:
                continue
            fault_socket.settimeout(1.0)
            try:
                context = self._collect_gdb_fault_context()
                if context is None:
                    self._gdb_send_packet(b"c")
                    time.sleep(0.05)
                    continue
                self.fault_debug_context = context
                self.event("gdbstub_fault_stop", context=context)
                if context.get("signal") in {4, 7, 8, 11}:
                    # Continuing a MIPS fatal exception re-enters the same
                    # stop.  Preserve the register snapshot, close this QEMU
                    # instance, and let restart create a clean target.
                    self._signal_process_group(process, signal.SIGKILL)
                else:
                    self._gdb_send_packet(b"c")
            except (OSError, ValueError, AssertionError) as exc:
                self.event("gdbstub_fault_context_failed", error=str(exc))
                try:
                    self._gdb_send_packet(b"c")
                except OSError:
                    pass
                time.sleep(0.05)
        returncode = process.wait()
        self._record_exit(returncode)

    def _monitor_cgi_exits(self) -> None:
        """Fold CGI exits promptly so a PoC wait never misses a crash.

        The daemon's waitpid reaps each CGI before any RPC can observe it;
        the wrapper's exit lines are the only timely evidence, so poll them
        for the resident daemon's whole lifetime.
        """
        while not self.stop_requested:
            self._collect_cgi_exits()
            self._collect_cgi_log_signals()
            time.sleep(0.2)

    def parse_fault_context(self, fault_log: Path) -> dict | None:
        """Extract a neutral QEMU register snapshot from the log tail."""
        if fault_log is None:
            return None
        try:
            size = fault_log.stat().st_size
            with fault_log.open("rb") as stream:
                if size > 2 * 1024 * 1024:
                    stream.seek(size - 2 * 1024 * 1024)
                    stream.readline()
                text = stream.read().decode(errors="replace")
        except OSError:
            return None
        snapshots: list[dict] = []
        registers: dict | None = None
        for line in text.splitlines():
            pc_match = QEMU_PC_PATTERN.search(line)
            if pc_match:
                registers = {"pc": int(pc_match.group(1), 16)}
                snapshots.append(registers)
                continue
            gpr_match = QEMU_GPR_LINE_PATTERN.match(line)
            if registers is None or gpr_match is None:
                continue
            for match in QEMU_REGISTER_PATTERN.finditer(gpr_match.group(1)):
                registers[match.group(1).lower()] = int(match.group(2), 16)
        if not snapshots:
            return None
        registers = snapshots[-1]
        context = {
            "source": "qemu execution log tail",
            "log_path": str(fault_log),
            **{name: registers[name]
               for name in ("pc", "ra", "sp", "gp", "a0", "a1", "a2", "a3")
               if name in registers},
        }
        code_words = []
        try:
            with (self.root / self.target_rel).open("rb") as target_file:
                for register in ("pc", "ra"):
                    address = registers.get(register)
                    if not isinstance(address, int):
                        continue
                    value = self.read_guest_word(target_file, address)
                    if value is not None:
                        code_words.append({
                            "register": register,
                            "vaddr": address,
                            "bytes_hex": value,
                        })
        except OSError:
            pass
        if code_words:
            context["static_code_words"] = code_words
        return context

    def read_guest_word(self, stream, address: int) -> str | None:
        for segment in self._mappings:
            start = segment["guest_vaddr"]
            end = start + segment["filesz"]
            if start <= address and address + 4 <= end:
                stream.seek(segment["file_offset"] + address - start)
                data = stream.read(4)
                if len(data) == 4:
                    return data.hex()
        return None

    def _fault_debug_qemu_options(self, fault_log: Path) -> str:
        executable_ranges = ",".join(
            f"0x{mapping['guest_vaddr']:x}.."
            f"0x{mapping['guest_vaddr'] + mapping['filesz'] - 1:x}"
            for mapping in self._mappings
            if mapping["filesz"] and mapping["flags"] & 1)
        if not executable_ranges:
            return ""
        return (f" -d cpu -dfilter {executable_ranges}"
                f" -D /runtime-log/{fault_log.name}")

    @staticmethod
    def _qemu_wrapper_source() -> str:
        return r'''#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef REPAIR_QEMU_PATH
#error REPAIR_QEMU_PATH is required
#endif

/* REPAIR_QEMU_WRAPPER_TARGET is a ':'-separated list of guest program paths.
   The first entry is the resident daemon; later entries are per-request
   programs (CGI) that the daemon re-executes.  Every listed program gets the
   QEMU diagnostic options, and each per-request program writes one exit line
   to REPAIR_CGI_EXIT_LOG so a crash is attributable without the daemon's
   waitpid. */
static int in_list(const char *list, const char *value, int skip_first) {
    if (!list || !value) return 0;
    const char *cursor = list;
    int index = 0;
    while (*cursor) {
        const char *end = strchr(cursor, ':');
        size_t length = end ? (size_t)(end - cursor) : strlen(cursor);
        if (length == strlen(value) && strncmp(cursor, value, length) == 0
                && (!skip_first || index > 0))
            return 1;
        if (!end) break;
        cursor = end + 1;
        index++;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *target_list = getenv("REPAIR_QEMU_WRAPPER_TARGET");
    const char *options = getenv("REPAIR_QEMU_WRAPPER_OPTIONS");
    const char *debug = getenv("REPAIR_QEMU_WRAPPER_DEBUG");
    const char *cgi_exit_log = getenv("REPAIR_CGI_EXIT_LOG");
    const char *cgi_log_template = getenv("REPAIR_CGI_QEMU_LOG");
    const char *program = (argc > 1) ? argv[1] : NULL;
    const char *cgi_program = NULL;
    char *expanded[argc + 33];
    char buffer[4096];
    int count = 1;
    int target_match = 0;
    int cgi_match = 0;
    char *cursor;
    char *token;

    expanded[0] = REPAIR_QEMU_PATH;
    if (debug && debug[0]) {
        fprintf(stderr, "qemu-wrapper: argc=%d target=%s options=%s argv=",
                argc, target_list ? target_list : "<null>",
                options ? options : "<null>");
        for (int index = 1; index < argc; index++)
            fprintf(stderr, "%s%s", index == 1 ? "" : ",", argv[index]);
        fputs("\n", stderr);
    }
    if (target_list) {
        for (int index = 1; index < argc; index++) {
            if (in_list(target_list, argv[index], 0)) target_match = 1;
        }
        /* PRoot starts QEMU as ``qemu -U NAME -0 <guest> <argv0> ...`` for
           a -q interpreter, so the guest program is not argv[1].  Match
           every argument against the CGI entries; the resident daemon is
           the first entry and is excluded by skip_first. */
        cgi_match = 0;
        for (int index = 1; index < argc; index++) {
            if (in_list(target_list, argv[index], 1)) {
                cgi_match = 1;
                cgi_program = argv[index];
            }
        }
        if (cgi_match) program = cgi_program;
    }
    if (options && options[0] && target_match) {
        if (strlen(options) >= sizeof(buffer)) {
            fputs("qemu wrapper options are too long\n", stderr);
            return 125;
        }
        strcpy(buffer, options);
        cursor = buffer;
        while (count <= 32) {
            token = strtok(cursor, " \t");
            cursor = NULL;
            if (!token) break;
            expanded[count++] = token;
        }
        if (count > 32) {
            fputs("qemu wrapper has too many options\n", stderr);
            return 125;
        }
    } else {
        options = NULL;
    }
    for (int index = 1; index < argc; index++) expanded[count++] = argv[index];
    expanded[count] = NULL;
    unsetenv("REPAIR_QEMU_WRAPPER_DEBUG");
    /* The daemon keeps the wrapper settings in its environment: PRoot
       re-enters this wrapper for every guest program the daemon execs
       (CGI/FastCGI children), and those invocations read the same
       variables from the environment the daemon inherited. */
    if (cgi_match && cgi_exit_log && cgi_exit_log[0]) {
        /* Fork so the daemon's waitpid sees the wrapper, while we own the
           QEMU child status and can record the guest signal ourselves. */
        char cgi_log_path[4096];
        cgi_log_path[0] = 0;
        if (cgi_log_template && cgi_log_template[0]) {
            int suffix_len = snprintf(NULL, 0, "%d", (int)getpid());
            if (strlen(cgi_log_template) + suffix_len + 8 < sizeof(cgi_log_path)) {
                snprintf(cgi_log_path, sizeof(cgi_log_path), "%s-%d.qemu.log",
                         cgi_log_template, (int)getpid());
                /* Replace the daemon's log path inside the QEMU options
                   with a per-CGI path so register context is not shared. */
                for (int index = 0; index + 1 < count; index++) {
                    if (strcmp(expanded[index], "-D") == 0)
                        expanded[index + 1] = cgi_log_path;
                }
            }
        }
        pid_t child = fork();
        if (child == 0) {
            execv(REPAIR_QEMU_PATH, expanded);
            fprintf(stderr, "cannot execute %s: %s\n", REPAIR_QEMU_PATH,
                    strerror(errno));
            _exit(127);
        }
        if (child < 0) {
            fprintf(stderr, "qemu-wrapper: fork failed: %s\n", strerror(errno));
            return 125;
        }
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        int code = 0;
        const char *kind = "exit";
        if (WIFSIGNALED(status)) {
            code = WTERMSIG(status);
            kind = "signal";
        } else if (WIFEXITED(status)) {
            code = WEXITSTATUS(status);
        }
        FILE *log = fopen(cgi_exit_log, "a");
        if (log) {
            fprintf(log, "{\"kind\":\"%s\",\"code\":%d,\"pid\":%d,\"program\":\"%s\",\"log\":\"%s\"}\n",
                    kind, code, (int)getpid(), program ? program : "", cgi_log_path);
            fclose(log);
        }
        if (WIFSIGNALED(status)) {
            signal(code, SIG_DFL);
            raise(code);
        }
        return WIFEXITED(status) ? WEXITSTATUS(status) : 125;
    }
    execv(REPAIR_QEMU_PATH, expanded);
    fprintf(stderr, "cannot execute %s: %s\n", REPAIR_QEMU_PATH,
            strerror(errno));
    return 127;
}
'''

    def _target_qemu_wrapper(self, fault_log: Path) -> str:
        """Build a target-scoped ELF QEMU launcher for PRoot.

        PRoot's ``-q`` accepts an interpreter path, not a command line.  Older
        code appended QEMU options to that path, which made the target fail
        before executing.  A generated ELF wrapper also scopes a TCP gdbstub to
        the configured process: vendor firmware commonly forks helper ELF
        programs, and inheriting one fixed gdb port makes those children fail
        with ``bind: Address already in use``.
        """
        options: list[str] = []
        if self.fault_debug_port:
            options.extend(("-g", str(self.fault_debug_port)))
        elif self.fault_debug:
            options.extend(self._fault_debug_qemu_options(fault_log).split())
        if self.trace:
            options.append("-d")
            options.append("strace")
        if not options and not self.cgi_lifecycle:
            self.env.pop("REPAIR_QEMU_WRAPPER_TARGET", None)
            self.env.pop("REPAIR_QEMU_WRAPPER_OPTIONS", None)
            return self.qemu_base

        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            raise TargetStartError("QEMU wrapper compiler missing", {
                "kind": "target_start_failed",
                "reason": "fault debugging requires a host C compiler",
            })
        stem = f"qemu-target-{self.launch_sequence + 1}"
        source = self.runtime / f"{stem}.c"
        wrapper = self.runtime / stem
        source.write_text(self._qemu_wrapper_source(), encoding="utf-8")
        # PRoot invokes the wrapper in the guest root, while its ``-q`` path
        # is host-relative.  The host root is explicitly bound at
        # /host-rootfs, so the wrapper must return to that host QEMU binary.
        qemu_path = str(Path(self.qemu_base).resolve())
        if qemu_path.startswith("/"):
            qemu_path = "/host-rootfs" + qemu_path
        result = subprocess.run(
            [compiler, "-O2", "-Wall", "-Werror",
             f'-DREPAIR_QEMU_PATH="{qemu_path}"',
             "-o", str(wrapper), str(source)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if result.returncode != 0 or not wrapper.is_file():
            try:
                reason = result.stderr.decode(errors="replace")[:1000]
            except AttributeError:
                reason = "compiler did not produce the QEMU wrapper"
            raise TargetStartError("Cannot build QEMU wrapper", {
                "kind": "target_start_failed",
                "reason": reason,
            })
        self.env["REPAIR_QEMU_WRAPPER_TARGET"] = "/".join(
            part for part in ("/" + self.process_rel.lstrip("/"),
                              self.cgi_target) if part)
        if self.cgi_aliases:
            self.env["REPAIR_QEMU_WRAPPER_TARGET"] += ":" + ":".join(
                self.cgi_aliases)
        self.env["REPAIR_CGI_EXIT_LOG"] = (
            # The wrapper runs under PRoot's path translation: every path
            # it opens is a guest path.  The session log directory is
            # bound at /runtime-log.
            "/runtime-log/cgi-exits.jsonl"
            if self.cgi_target else "")
        # The wrapper runs inside the guest; the runtime dir is bound there.
        self.env["REPAIR_CGI_QEMU_LOG"] = (
            "/runtime-log/cgi" if self.cgi_target else "")
        if self.cgi_target and not options:
            # No fault debugging was requested, but the CGI still needs a
            # QEMU log for the guest signal; keep the daemon's log untouched.
            options.extend(("-D", f"/runtime-log/{fault_log.name}.cgi"))

        self.env["REPAIR_QEMU_WRAPPER_OPTIONS"] = " ".join(options)
        return str(wrapper)

    def _mount_read_only_paths(self) -> None:
        """Preserve firmware image semantics for immutable content trees."""
        if self.read_only_mounted:
            return
        for guest_path in self.read_only_paths:
            relative = guest_path.lstrip("/")
            if not relative:
                raise RuntimeError("Empty read-only path")
            host_path = self.root / relative
            if host_path.is_symlink() or not host_path.is_dir():
                raise RuntimeError(
                    f"Read-only content path is not a directory: {guest_path}")
            try:
                subprocess.run(
                    ["mount", "--bind", "-o", "ro", str(host_path),
                     str(host_path)], check=True, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    text=True)
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError(
                    f"Cannot mount read-only content path {guest_path}: {exc}"
                ) from exc
            self.event("read_only_mount", guest_path=guest_path,
                       host_path=str(host_path))
        self.read_only_mounted = True

    def _connect_fault_debug_socket(self, process) -> bool:
        """Connect to QEMU gdbstub only after its bounded handshake works."""
        deadline = time.monotonic() + GDBSTUB_CONNECT_TIMEOUT_SECONDS
        attempt = 0
        while time.monotonic() < deadline:
            attempt += 1
            if process.poll() is not None:
                self.event(
                    "gdbstub_connect_failed", attempt=attempt,
                    reason="target_exited_before_handshake",
                    exit_code=process.returncode)
                return False
            try:
                sock = socket.create_connection(
                    ("127.0.0.1", self.fault_debug_port), timeout=5.0)
                self.fault_socket = sock
                initial_stop = self._gdb_command(b"?")
                if _parse_gdb_stop(initial_stop) is None:
                    raise OSError("gdbstub did not return an initial stop")
                self._gdb_send_packet(b"c")
                self.fault_socket.settimeout(None)
                self.event("gdbstub_connected", attempt=attempt,
                           port=self.fault_debug_port)
                return True
            except OSError as exc:
                if self.fault_socket is not None:
                    self.fault_socket.close()
                self.fault_socket = None
                if process.poll() is not None:
                    self.event(
                        "gdbstub_connect_failed", attempt=attempt,
                        reason="target_exited_during_handshake",
                        exit_code=process.returncode, error=str(exc))
                    return False
                self.event("gdbstub_connect_retry", attempt=attempt,
                           error=str(exc))
                time.sleep(GDBSTUB_CONNECT_POLL_SECONDS)
        self.event(
            "gdbstub_connect_failed", attempt=attempt,
            reason="handshake_deadline_exceeded",
            timeout_seconds=GDBSTUB_CONNECT_TIMEOUT_SECONDS)
        return False

    def start_target(self) -> None:
        self.stop_target()
        # Every target process owns a new guest-side Unix socket.  The host
        # TCP bridge must follow that lifecycle too: retaining the bridge from
        # an earlier launch can leave a long verification session connected to
        # a stale socket endpoint after many restarts/replacements.
        if self.tunnel is not None:
            self.tunnel.close()
            self.tunnel = None
        remove_socket_path(self.out / "http.sock")
        self._clear_runtime_probe_gate()
        self._mount_read_only_paths()
        self.launch_sequence += 1
        # New launch means a new daemon log; restart CGI evidence windows.
        self._cgi_log_signal_offset = 0
        self._cgi_exit_offset = 0
        self._start_prestart_daemons()
        self._run_vendor_service_chain()
        target_path = self.root / self.process_rel
        digest = sha(self.root / self.target_rel)
        process_digest = sha(target_path)
        log = self.out / f"target-{self.launch_sequence}.log"
        fault_log_fd, fault_log_name = tempfile.mkstemp(
            prefix=f"target-{self.launch_sequence}-",
            suffix=".qemu.log", dir=self.runtime / "log")
        os.close(fault_log_fd)
        fault_log = Path(fault_log_name)
        qemu = self._target_qemu_wrapper(fault_log)
        self.prefix[self.prefix.index("-q") + 1] = qemu
        with log.open("wb") as handle:
            try:
                process = subprocess.Popen(
                    self.prefix + self.argv, stdout=handle,
                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                    start_new_session=True, env=self.env)
            except OSError as exc:
                raise TargetStartError("Cannot launch target", {
                    "kind": "target_start_failed", "reason": str(exc)}) from exc
        self.process = process
        if self.fault_debug_port:
            self._connect_fault_debug_socket(process)
        self.target = {
            "pid": process.pid, "label": f"target-{self.launch_sequence}",
            "program": "/" + self.process_rel, "sha256": digest,
            "process_sha256": process_digest,
            "process_start_id": process_start_id(process.pid),
            "launch_id": f"launch-{self.launch_sequence}",
            "fault_log": fault_log,
            "intentional_stop": False,
        }
        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        next_readiness_event = 0.0
        next_readiness_http = 0.0
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self._record_exit(process.returncode)
                self.process = None
                raise TargetStartError("Target exited before readiness", {
                    "kind": "target_start_failed",
                    "reason": "target exited before readiness",
                    "exit_code": process.returncode})
            listener = self._listener_exists()
            http_ready = False
            now = time.monotonic()
            if listener and now >= next_readiness_http:
                http_ready = self._readiness_ok()
                next_readiness_http = now + READINESS_HTTP_INTERVAL_SECONDS
            if (http_ready or listener) and now >= next_readiness_event:
                self.event("readiness_probe", http_ready=http_ready,
                           listener_exists=listener)
                next_readiness_event = now + 1.0
            if listener and (http_ready or self.fault_debug_port):
                self._enable_runtime_probe_gate()
                try:
                    extra = {number: (self._readiness_addresses()[0], number)
                             for number in getattr(self, "vendor_ports", ())}
                    self.tunnel = isolated_http_tunnel(
                        self.out / "http.sock",
                        target=(self._readiness_addresses()[0], self.port),
                        ports=extra)
                except OSError as exc:
                    self.stop_target()
                    raise TargetStartError("Cannot restart HTTP tunnel", {
                        "kind": "target_start_failed",
                        "reason": str(exc),
                    }) from exc
                else:
                    self.monitor = threading.Thread(
                        target=self._monitor_process, daemon=True)
                    self.monitor.start()
                    if self.cgi_lifecycle:
                        threading.Thread(
                            target=self._monitor_cgi_exits, daemon=True).start()
                    self.event("target_registered", pid=process.pid,
                               sha256=digest, port=self.port,
                               qemu_command=qemu)
                    return
            time.sleep(READY_POLL_SECONDS)
        self.stop_target()
        raise TargetStartError("Target service not ready", {
            "kind": "target_start_failed",
            "reason": "generic daemon did not become HTTP ready"})

    @staticmethod
    def _parse_vendor_service(value: object) -> dict | None:
        """Validate the optional vendor service chain declared by a profile.

        The chain reproduces what the vendor's own ``service <NAME> start``
        does: start the XML database daemon, load the default node tree,
        render ``/etc/services/<NAME>.php`` with ``xmldbc -P ... -V
        START=<path> -V STOP=<path>``, then start the daemon named in the
        rendered script.  Every path must stay inside the rootfs and every
        program must be an existing regular file.
        """
        if value is None:
            return None
        required = {
                "database", "default_value", "name", "start_script",
                "stop_script", "console_log"}
        if not isinstance(value, dict) or not required <= set(value) \
                or set(value) - required - {"prerequisites", "runtime_seed"}:
            raise RuntimeError("Invalid vendor_service in automatic profile")
        def guest(item: object, label: str) -> str:
            if (not isinstance(item, str) or not item.startswith("/")
                    or "\\" in item or "\x00" in item):
                raise RuntimeError(f"Invalid vendor_service {label}")
            parts = PurePosixPath(item).parts[1:]
            if not parts or any(part in {"", ".", ".."} for part in parts):
                raise RuntimeError(f"Unsafe vendor_service {label}")
            return "/" + "/".join(parts)
        database = value["database"]
        if (not isinstance(database, dict)
                or set(database) != {"program", "argv", "root_name_file"}
                or not isinstance(database["argv"], list)
                or not all(isinstance(item, str) for item in database["argv"])):
            raise RuntimeError("Invalid vendor_service database")
        program = guest(database["program"], "database.program")
        parsed: dict = {
            "database": {
                "program": program,
                "argv": [guest(item, "database.argv")
                         if item.startswith("/") else str(item)
                         for item in database["argv"]],
                "root_name_file": guest(database["root_name_file"],
                                        "database.root_name_file"),
            },
            "default_value": guest(value["default_value"], "default_value"),
            "name": str(value["name"]),
            "start_script": guest(value["start_script"], "start_script"),
            "stop_script": guest(value["stop_script"], "stop_script"),
            "console_log": guest(value["console_log"], "console_log"),
        }
        prerequisites = value.get("prerequisites", [])
        if not isinstance(prerequisites, list) or not all(
                isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", item)
                for item in prerequisites):
            raise RuntimeError("Invalid vendor prerequisites")
        if prerequisites:
            parsed["prerequisites"] = list(prerequisites)
        seed = value.get("runtime_seed")
        if seed is not None:
            if (not isinstance(seed, dict)
                    or set(seed) != {"interface", "phyinf", "address", "nodes"}
                    or not isinstance(seed["interface"], str)
                    or not isinstance(seed["phyinf"], str)
                    or not isinstance(seed["nodes"], list)
                    or not all(isinstance(node, dict) and set(node) == {"path", "value"}
                               and isinstance(node["path"], str)
                               and node["path"].startswith("/")
                               and isinstance(node["value"], str)
                               for node in seed["nodes"])):
                raise RuntimeError("Invalid vendor runtime seed")
            parsed["runtime_seed"] = copy.deepcopy(seed)
        return parsed

    def _run_vendor_service_chain(self) -> None:
        """Run the vendor's own service start chain inside the session.

        ``svchlper`` is the vendor implementation of ``service X start``:
        it renders ``/etc/services/X.php`` into a start script with
        ``xmldbc -P`` and runs it.  This method reproduces those two steps
        with the same tools from the rootfs, then reads the daemon launch
        line out of the rendered script so the daemon itself is still
        started by this supervisor in the foreground.  Keeping the launch
        here preserves PID binding, exit attribution and fault collection;
        the vendor script starts it as a background daemon instead.
        """
        # Tests and legacy sessions build the supervisor without running
        # __init__; no chain is declared for those.
        spec = getattr(self, "vendor_service", None)
        if spec is None:
            return
        root = self.root
        database = spec["database"]
        for guest_path in (database["program"], spec["default_value"]):
            host = root.joinpath(*PurePosixPath(guest_path).parts[1:])
            if host.is_symlink() or not host.is_file():
                raise TargetStartError("Vendor service dependency missing", {
                    "kind": "dependency_start_failed",
                    "reason": f"vendor service file is missing: {guest_path}"})
        # proot translates a Unix socket bind unreliably: the same
        # launch lands the socket in the session or in the host's
        # /var/run depending on timing.  /tmp is already a session-owned
        # binding and the vendor binaries let both sides name the socket,
        # so the database listens on /tmp/xmldb_sock and every client call
        # is routed there by a wrapper that replaces the xmldbc symlink in
        # the private rootfs copy only.  The vendor image is untouched.
        # self.runtime is bound over the guest's /tmp (see self.prefix),
        # so a socket at /tmp/xmldb_sock lands directly in self.runtime.
        socket_guest = "/tmp/xmldb_sock"
        socket_host = self.runtime / "xmldb_sock"
        self._install_xmldbc_wrapper()
        var_root = self.runtime / "var"
        for sub in ("run", "servd", "tmp", "log", "sealpac/wizard",
                    "htdocs/upnp", "htdocs/web"):
            (var_root / sub).mkdir(parents=True, exist_ok=True)
        var_binding = f"{var_root}:/var"
        insert_at = self.prefix.index("-w")
        if var_binding not in self.prefix:
            self.prefix[insert_at:insert_at] = ["-b", var_binding]
            insert_at += 2
        # Vendor-declared runtime directories and CGI symlinks that live
        # under /var are recreated inside the bound directory so the
        # daemon sees them; their targets stay in the rootfs copy.
        config = self.profile.get("supervisor_config", {})
        for item in config.get("runtime_dirs", []):
            if isinstance(item, str) and item.startswith("/var/"):
                (var_root.joinpath(*PurePosixPath(item).parts[2:])).mkdir(
                    parents=True, exist_ok=True)
        for item in config.get("runtime_symlinks", []):
            if (isinstance(item, dict)
                    and str(item.get("link", "")).startswith("/var/")):
                self._create_runtime_symlink(
                    {**item, "link": item["link"][len("/var"): ]},
                    link_root=var_root)
        console = var_root.joinpath(
            *PurePosixPath(spec["console_log"]).parts[2:])
        console.parent.mkdir(parents=True, exist_ok=True)
        console.write_bytes(b"")
        # The vendor helper redirects everything to /dev/console; expose
        # the session's own log file there instead of a real console.
        console_binding = f"{console}:/dev/console"
        if console_binding not in self.prefix:
            insert_at = self.prefix.index("-w")
            self.prefix[insert_at:insert_at] = ["-b", console_binding]
        self.event("vendor_var_bound", host=str(var_root),
                   database_socket=socket_guest)
        self.report["guest_path_bindings"] = {
            "/tmp": str(self.runtime), "/var": str(var_root)}
        self.event("vendor_var_bound", host=str(var_root))
        root_name = root.joinpath(
            *PurePosixPath(database["root_name_file"]).parts[1:]
        ).read_text(encoding="utf-8", errors="replace").strip()
        if not root_name or "\n" in root_name:
            raise TargetStartError("Vendor service root name invalid", {
                "kind": "dependency_start_failed",
                "reason": "image_sign is empty or multi-line"})
        database_log = self.out / "vendor-xmldb.log"
        self.event("vendor_database_start", program=database["program"],
                   log=str(database_log), root_name=root_name)
        # The init line is ``xmldb -n $image_sign -t``; the variable is
        # the file's content, in the same argument position.
        database_argv = [root_name if item.startswith("$") else item
                         for item in database["argv"]]
        database_argv += ["-s", socket_guest, "-p", "/tmp/xmldb.pid"]
        if root_name not in database_argv:
            raise TargetStartError("Vendor database root argument missing", {
                "kind": "dependency_start_failed",
                "reason": "init script does not pass the root name to xmldb"})
        trace_db = (self.out / "vendor-xmldb.strace").exists() or \
            bool(os.environ.get("REPAIR_VENDOR_STRACE"))
        db_prefix = list(self.prefix)
        if trace_db:
            qi = db_prefix.index("-q") + 1
            db_prefix[qi] = db_prefix[qi] + " -strace"
        process = self._spawn_vendor_process(
            db_prefix + [database["program"], *database_argv], database_log)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise TargetStartError("Vendor database exited", {
                    "kind": "dependency_start_failed",
                    "reason": f"vendor database exited with {process.returncode}",
                    "log": str(database_log)})
            if socket_host.exists():
                break
            time.sleep(0.1)
        else:
            raise TargetStartError("Vendor database socket missing", {
                "kind": "dependency_start_failed",
                "reason": "/tmp/xmldb_sock was not created",
                "log": str(database_log)})
        self.prestart_processes.append(process)
        # ``xmldbc`` is a symlink to ``xmldb`` (same binary, argv[0]
        # dispatch).  Resolve it and require a regular file in the rootfs.
        xmldbc = root / "usr" / "sbin" / "xmldbc"
        try:
            resolved_client = xmldbc.resolve(strict=True)
            client_ok = (resolved_client.is_file()
                         and resolved_client.is_relative_to(root.resolve())
                         and not resolved_client.is_symlink())
        except OSError:
            client_ok = False
        if not client_ok:
            raise TargetStartError("Vendor xmldbc missing", {
                "kind": "dependency_start_failed",
                "reason": "/usr/sbin/xmldbc is missing or escapes the rootfs"})
        client_log = self.out / "vendor-xmldbc.log"
        def client(*arguments: str) -> None:
            with client_log.open("ab") as handle:
                result = subprocess.run(
                    self.prefix + ["/usr/sbin/xmldbc", *arguments],
                    stdout=handle, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, env=self.env, timeout=60)
            if result.returncode != 0:
                raise TargetStartError("Vendor service step failed", {
                    "kind": "dependency_start_failed",
                    "reason": "xmldbc " + " ".join(arguments),
                    "exit_code": result.returncode,
                    "log": str(client_log)})
        self.event("vendor_default_value_load", path=spec["default_value"])
        client("-L", spec["default_value"])
        seed = spec.get("runtime_seed")
        if seed:
            for node in seed["nodes"]:
                client("-s", node["path"], node["value"])
            self.event("vendor_runtime_seed_written", interface=seed["interface"],
                       nodes=len(seed["nodes"]))
        # Services whose start scripts must run before the target
        # service: they register runtime nodes and CGI symlinks the
        # target's rendered configuration depends on.  Each one is
        # rendered and executed exactly like the target service, except
        # that the daemon launch line of the *target* is not expected in
        # them.  A prerequisite that itself ends with ``service <target>
        # restart`` is run in full; the restart is reproduced below by
        # re-rendering the target service.
        for prerequisite in spec.get("prerequisites", []):
            self._run_vendor_prerequisite(client, prerequisite)
        self.event("vendor_start_script_render", service=spec["name"],
                   path=spec["start_script"])
        client("-P", f"/etc/services/{spec['name']}.php",
               "-V", f"START={spec['start_script']}",
               "-V", f"STOP={spec['stop_script']}")
        rendered = (self.runtime / "var").joinpath(
            *PurePosixPath(spec["start_script"]).parts[2:])
        if not rendered.is_file() or rendered.stat().st_size == 0:
            raise TargetStartError("Vendor start script not rendered", {
                "kind": "dependency_start_failed",
                "reason": f"{spec['start_script']} is empty or missing"})
        script_text = rendered.read_text(encoding="utf-8", errors="replace")
        prelude, launch = self._vendor_daemon_launch(script_text)
        if launch is None:
            raise TargetStartError("Vendor daemon launch line not found", {
                "kind": "dependency_start_failed",
                "reason": "rendered start script has no launch line for "
                          "the process target"})
        # The vendor start script renders the daemon configuration on the
        # lines before the daemon itself.  Run exactly those lines (and
        # skip everything from the daemon line on) so the configuration
        # the daemon reads is the vendor's own render, then start the
        # daemon in the foreground under this supervisor.
        if prelude:
            # self.runtime is bound to the guest's /tmp, so the prelude is
            # visible to the guest at a fixed path.
            prelude_path = self.runtime / "vendor-start-prelude.sh"
            prelude_path.write_text(
                "#!/bin/sh\n" + "\n".join(prelude) + "\n", encoding="utf-8")
            prelude_log = self.out / "vendor-prelude.log"
            with prelude_log.open("wb") as handle:
                result = subprocess.run(
                    self.prefix + ["/bin/sh", "/tmp/vendor-start-prelude.sh"],
                    stdout=handle, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, env=self.env, timeout=120)
            if result.returncode != 0:
                raise TargetStartError("Vendor start prelude failed", {
                    "kind": "dependency_start_failed",
                    "reason": f"start script prelude exited {result.returncode}",
                    "log": str(prelude_log)})
            self.event("vendor_start_prelude_done", lines=len(prelude))
        self._bind_vendor_interfaces(launch)
        self._export_cgi_headers(launch)
        self.argv = launch
        self.event("vendor_daemon_launch", argv=launch,
                   source=spec["start_script"])

    def _run_vendor_prerequisite(self, client, service: str) -> None:
        """Render and run a vendor service the target service depends on.

        The prerequisite's start script is produced by the vendor helper
        contract (``xmldbc -P /etc/services/<name>.php -V START=...``)
        and executed in full under the session; its final
        ``service <target> restart`` line re-renders the target service
        configuration, which the target chain below then reads.
        """
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", service):
            raise TargetStartError("Vendor prerequisite invalid", {
                "kind": "dependency_start_failed",
                "reason": "prerequisite name is not a service name"})
        start = f"/var/servd/{service}_start.sh"
        stop = f"/var/servd/{service}_stop.sh"
        self.event("vendor_prerequisite_render", service=service)
        client("-P", f"/etc/services/{service}.php",
               "-V", f"START={start}", "-V", f"STOP={stop}")
        rendered = (self.runtime / "var").joinpath(
            *PurePosixPath(start).parts[2:])
        if not rendered.is_file() or rendered.stat().st_size == 0:
            raise TargetStartError("Vendor prerequisite not rendered", {
                "kind": "dependency_start_failed",
                "reason": f"{start} is empty or missing"})
        # The prerequisite script ends with ``service <target> restart``,
        # which would start a second daemon outside this supervisor.  The
        # target configuration is re-rendered by the target chain itself,
        # so that line is dropped and the rest runs as-is.
        text = rendered.read_text(encoding="utf-8", errors="replace")
        kept = [line for line in text.splitlines()
                if not re.match(r"\s*service\s+\S+\s+(restart|start)\s*$", line)]
        script = self.runtime / f"vendor-prerequisite-{service}.sh"
        script.write_text("#!/bin/sh\n" + "\n".join(kept) + "\n", encoding="utf-8")
        log = self.out / f"vendor-prerequisite-{service}.log"
        with log.open("wb") as handle:
            result = subprocess.run(
                self.prefix + ["/bin/sh", f"/tmp/vendor-prerequisite-{service}.sh"],
                stdout=handle, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, env=self.env, timeout=120)
        if result.returncode != 0:
            raise TargetStartError("Vendor prerequisite failed", {
                "kind": "dependency_start_failed",
                "reason": f"{service} start script exited {result.returncode}",
                "log": str(log)})
        self.event("vendor_prerequisite_done", service=service)

    def _export_cgi_headers(self, launch: list[str]) -> None:
        """Make the daemon export request headers to CGI programs.

        Mathopd only passes a request header to a CGI program when it is
        listed in an ``Export`` block, and the vendor configuration names
        none.  A CGI that reads ``HTTP_SOAPACTION`` therefore exits before
        doing any work.  Every ``Control`` block in the rendered
        configuration gets ``Export { * }`` so the vendor CGI contract is
        observable; the vendor image itself is untouched.
        """
        conf = None
        for index, word in enumerate(launch):
            if word in ("-f", "--config") and index + 1 < len(launch):
                conf = launch[index + 1]
        if conf is None:
            return
        parts = PurePosixPath(conf).parts[1:]
        if parts and parts[0] == "var":
            path = (self.runtime / "var").joinpath(*parts[1:])
        elif parts and parts[0] == "tmp":
            path = self.runtime.joinpath(*parts[1:])
        else:
            path = self.root.joinpath(*parts)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise TargetStartError("Vendor daemon configuration missing", {
                "kind": "dependency_start_failed",
                "reason": f"cannot read {conf}"} ) from exc
        if "Export" in text:
            return
        out: list[str] = []
        control = False
        current_port: int | None = None
        for line in text.splitlines():
            out.append(line)
            port_match = re.match(r"\s*Port\s+(\d+)\s*$", line)
            if port_match:
                current_port = int(port_match.group(1))
            if re.match(r"\s*Control\s*$", line):
                control = True
            elif control and re.match(r"\s*\{\s*$", line):
                # Only the web server block needs CGI header export; the
                # UPnP/SSDP blocks are served by the vendor CGI contract.
                if current_port in (None, 80):
                    out.append("\tExport { * }")
                control = False
        rendered = "\n".join(out) + "\n"
        if "REPAIR_MATHOPD_LOGS" in os.environ:
            rendered = rendered.replace("#LogGMT On", "LogGMT On", 1).replace("#ErrorLog /dev/console", "ErrorLog /tmp/mathopd-error.log\nLog /tmp/mathopd-access.log", 1)
        path.write_text(rendered, encoding="utf-8")
        self.event("vendor_cgi_header_export_added", config=conf)

    def _spawn_vendor_process(self, argv: list[str],
                              log: Path) -> "_SpawnedProcess":
        """Start a vendor daemon with ``posix_spawn``.

        proot redirects a child's Unix socket bind only when proot itself
        was started through ``posix_spawn`` (vfork semantics); a plain
        fork+exec leaves the bind in the host's path.  ``Popen`` falls
        back to fork+exec whenever ``start_new_session`` is requested, so
        the vendor database is spawned directly and tracked through a
        small handle with the same ``poll``/``kill``/``wait`` surface.
        """
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            null_fd = os.open(os.devnull, os.O_RDONLY)
            try:
                pid = os.posix_spawn(
                    argv[0], argv, self.env,
                    file_actions=[
                        (os.POSIX_SPAWN_DUP2, null_fd, 0),
                        (os.POSIX_SPAWN_DUP2, fd, 1),
                        (os.POSIX_SPAWN_DUP2, fd, 2),
                        (os.POSIX_SPAWN_CLOSE, null_fd),
                        (os.POSIX_SPAWN_CLOSE, fd),
                    ],
                    setsigdef=[signal.SIGINT, signal.SIGTERM])
            finally:
                os.close(null_fd)
        finally:
            os.close(fd)
        # Own process group, matching what Popen(start_new_session) gives
        # the other session daemons, so group-wide stop works the same.
        try:
            os.setpgid(pid, pid)
        except OSError:
            pass
        return _SpawnedProcess(pid)


    @staticmethod
    def _materialize_tmp_directory(root: Path) -> None:
        """Replace ``tmp -> var/tmp`` with a real directory in the copy."""
        tmp_path = root / "tmp"
        if tmp_path.is_symlink():
            tmp_path.unlink()
            tmp_path.mkdir()

    def _adapt_cgi_xmldb_socket(self) -> None:
        """Point the vendor CGI's embedded database client at the session socket.

        ``htdocs/cgibin`` carries an xmldb client that connects to the
        hard-coded ``/var/run/xmldb_sock``.  The session database listens
        on ``/tmp/xmldb_sock`` (see ``_run_vendor_service_chain``), so in
        the private copy only, every occurrence of that path literal is
        rewritten to the same length.  The vendor image is untouched; the
        rewrite is recorded so the patch baseline reflects it.
        """
        # Same length: the shorter path is NUL-padded so every string that
        # follows it keeps its offset.
        old, new = b"/var/run/xmldb_sock", b"/tmp/xmldb_sock\x00\x00\x00\x00"
        for rel in dict.fromkeys((self.target_rel, self.process_rel)):
            path = self.root / rel
            if path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            offsets: list[int] = []
            start = 0
            while True:
                index = data.find(old, start)
                if index < 0:
                    break
                offsets.append(index)
                data = data[:index] + new + data[index + len(old):]
                start = index + len(new)
            if not offsets:
                continue
            path.write_bytes(data)
            self.runtime_adaptations.append({
                "kind": "xmldb_socket_path",
                "path": "/" + rel,
                "from": "/var/run/xmldb_sock",
                "to": "/tmp/xmldb_sock",
                "offsets": [hex(item) for item in offsets],
            })

    def _install_xmldbc_wrapper(self) -> None:
        """Route every ``xmldbc`` client call to the session socket.

        ``xmldbc`` is a symlink to ``xmldb``; the binary selects client
        mode from argv[0].  In the private copy the link is replaced by a
        two-line script that creates a correctly named link under /tmp and
        execs it with ``-S /tmp/xmldb_sock``.  Vendor scripts (svchlper,
        HTTP.php, the PHP helper library) keep calling plain ``xmldbc``.
        """
        real = self.root / "usr" / "sbin" / "xmldb"
        if real.is_symlink() or not real.is_file():
            raise TargetStartError("Vendor xmldb missing", {
                "kind": "dependency_start_failed",
                "reason": "/usr/sbin/xmldb is missing"})
        client = self.root / "usr" / "sbin" / "xmldbc"
        if not client.is_symlink() and client.is_file():
            # Not the vendor layout (a real client binary): leave it alone.
            return
        client.unlink(missing_ok=True)
        client.write_text(
            "#!/bin/sh\n"
            "# Private-session wrapper installed by the repair runtime.\n"
            "[ -e /tmp/xmldbc ] || ln -s /usr/sbin/xmldb /tmp/xmldbc\n"
            "exec /tmp/xmldbc -S /tmp/xmldb_sock \"$@\"\n",
            encoding="utf-8")
        client.chmod(0o755)
        self.event("vendor_xmldbc_wrapper_installed",
                   path="/usr/sbin/xmldbc", socket="/tmp/xmldb_sock")

    def _bind_vendor_interfaces(self, launch: list[str]) -> None:
        """Create the interfaces the vendor-rendered daemon config names.

        Mathopd's ``Interface <name>`` makes the daemon bind with
        SO_BINDTODEVICE, which fails unless the interface exists in the
        session's network namespace.  The name comes from the rendered
        configuration (``httpd -f <conf>``), never from a device table.
        A bridge is created and brought up with a private address so the
        daemon has something to listen on; loopback is raised too.
        """
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        conf = None
        for index, word in enumerate(launch):
            if word in ("-f", "--config") and index + 1 < len(launch):
                conf = launch[index + 1]
        if conf is None:
            return
        # /var is bound to self.runtime/"var" and /tmp to self.runtime.
        parts = PurePosixPath(conf).parts[1:]
        if parts and parts[0] == "var":
            conf_host = (self.runtime / "var").joinpath(*parts[1:])
        elif parts and parts[0] == "tmp":
            conf_host = self.runtime.joinpath(*parts[1:])
        else:
            conf_host = self.root.joinpath(*parts)
        try:
            text = conf_host.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        names: list[str] = []
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Interface "):
                name = stripped.split(None, 1)[1].strip().strip('"')
                if name and re.fullmatch(r"[A-Za-z0-9_.:-]+", name) \
                        and name not in names:
                    names.append(name)
        ports: set[int] = set()
        for port in re.findall(r"^\s*Port\s+(\d{1,5})\s*$", text, re.MULTILINE):
            if 1 <= int(port) <= 65535:
                ports.add(int(port))
        # The tunnel relays to every port the vendor configuration binds
        # (80 for the web UI, 49152 for UPnP, 1900 for SSDP) so a plan
        # may address any of them by its ``port`` field.  Readiness stays
        # on the port the profile declared.
        self.vendor_ports = sorted(ports - {self.port})
        if self.vendor_ports:
            self.event("vendor_ports_bound", ports=self.vendor_ports)
        if not hasattr(self, "readiness_addresses"):
            self.readiness_addresses = []
        for name in names:
            exists = subprocess.run(
                ["ip", "link", "show", name], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL).returncode == 0
            if not exists:
                kind = "bridge" if name.startswith(("br", "lan")) else "dummy"
                subprocess.run(["ip", "link", "add", name, "type", kind],
                               check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            subprocess.run(["ip", "link", "set", name, "up"], check=True)
            has_addr = subprocess.run(
                ["ip", "-o", "-4", "addr", "show", "dev", name],
                stdout=subprocess.PIPE, text=True).stdout.strip()
            if not has_addr:
                subprocess.run(
                    ["ip", "addr", "add",
                     (self.vendor_service or {}).get(
                         "runtime_seed", {}).get("address", "192.168.0.1") + "/24",
                     "dev", name],
                    check=False, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
            assigned = subprocess.run(
                ["ip", "-o", "-4", "addr", "show", "dev", name],
                stdout=subprocess.PIPE, text=True).stdout.split()
            for index, token in enumerate(assigned):
                if index and assigned[index - 1] == "inet":
                    addr = token.split("/")[0]
                    if addr and addr not in self.readiness_addresses:
                        self.readiness_addresses.append(addr)
        if names:
            self.event("vendor_interfaces_ready", interfaces=names,
                       config=conf)
        chosen = self._vendor_readiness_path(text)
        if chosen:
            self.readiness_path = chosen
            # The controller reads the profile artifact; publish the
            # runtime-selected path so its readiness request matches.
            self.report["readiness_path"] = chosen
            self.report["readiness_addresses"] = list(
                self._readiness_addresses())

    def _vendor_readiness_path(self, conf_text: str) -> str | None:
        """Pick a readiness path the vendor daemon serves without a helper.

        The vendor's ``/`` usually maps to a PHP index that needs the
        vendor CGI interpreter and returns 500 in a session where that
        interpreter is not fully functional.  Readiness only needs proof
        that the daemon answers HTTP, so a static file under the root
        alias whose extension is not handed to an ``External`` interpreter
        is used instead.
        """
        # Only the server bound to the readiness port matters: the vendor
        # configuration also carries SSDP and UPnP servers whose ``/``
        # aliases point at directories the session does not serve.
        server_blocks = _mathopd_server_blocks(conf_text)
        block_text = next(
            (text for text in server_blocks
             if re.search(rf"^\s*Port\s+{int(self.port)}\s*$", text, re.MULTILINE)),
            None)
        if block_text is None:
            return None
        external_exts: set[str] = set()
        # Walk every ``External`` keyword and take its brace-balanced
        # block; inside it, each ``handler { ext... }`` names extensions
        # an interpreter handles.  MIME ``Types`` entries are not touched.
        for match in re.finditer(r"\bExternal\b", block_text):
            depth = 0
            block: list[str] = []
            for char in block_text[match.end():]:
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        break
                if depth > 0:
                    block.append(char)
            for _handler, extensions in re.findall(
                    r"(\S+)\s*\{([^{}]+)\}", "".join(block)):
                external_exts.update(extensions.split())
        external_exts.update(("php", "cgi", "asp"))
        root_alias = re.search(
            r"Alias\s+/\s*\n\s*Location\s+(\S+)", block_text)
        if root_alias is None:
            return None
        location = root_alias.group(1).strip()
        directory = self.root.joinpath(*PurePosixPath(location).parts[1:])
        if not directory.is_dir():
            return None
        for entry in sorted(directory.iterdir()):
            if not entry.is_file() or entry.is_symlink():
                continue
            suffix = entry.suffix.lstrip(".").lower()
            if suffix and suffix in external_exts:
                continue
            if suffix in ("php", "cgi", "asp"):
                continue
            return "/" + entry.name
        return None

    
    def _vendor_daemon_launch(
            self, script: str) -> tuple[list[str], list[str] | None]:
        """Split a rendered vendor start script into prelude and launch.

        The vendor script renders the daemon configuration and then runs
        the daemon in the background.  This supervisor needs the render
        steps executed but must own the daemon process itself, so the
        script is split at the first line whose program is the configured
        process target: everything before it is the prelude, that line is
        the launch (with ``-n`` added when missing), everything after it
        is ignored.
        """
        program = "/" + self.process_rel
        lines = script.splitlines()
        prelude: list[str] = []
        for index, raw in enumerate(lines):
            line = raw.strip()
            if not line or line.startswith("#") or line == "#!/bin/sh":
                continue
            words = line.split()
            if not words:
                continue
            candidate = words[0]
            if candidate.startswith("./"):
                candidate = program.rsplit("/", 1)[0] + "/" + candidate[2:]
            elif "/" not in candidate:
                sbin_candidate = "/sbin/" + words[0]
                usr_candidate = "/usr/sbin/" + words[0]
                if (self.root.joinpath(
                        *PurePosixPath(sbin_candidate).parts[1:])).exists():
                    candidate = sbin_candidate
                elif (self.root.joinpath(
                        *PurePosixPath(usr_candidate).parts[1:])).exists():
                    candidate = usr_candidate
                else:
                    candidate = "/" + words[0]
            if candidate == program:
                if "-n" not in words[1:]:
                    words.append("-n")
                return prelude, words
            prelude.append(line)
        return prelude, None

    def _start_prestart_daemons(self) -> None:
        self._stop_prestart_daemons()
        for index, relative in enumerate(self.prestart, start=1):
            dependency = self.root / relative.lstrip("/")
            if dependency.is_symlink() or not dependency.is_file():
                raise TargetStartError("Prestart dependency missing", {
                    "kind": "dependency_start_failed",
                    "reason": f"prestart dependency is not a regular file: {relative}"})
            log = self.out / f"prestart-{index}.log"
            self.event("prestart_start", program=relative,
                       log=str(log), launch_id=f"launch-{self.launch_sequence}")
            with log.open("wb") as handle:
                try:
                    process = subprocess.Popen(
                        self.prefix + [relative], stdout=handle,
                        stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                        start_new_session=True, env=self.env)
                except OSError as exc:
                    raise TargetStartError("Cannot launch prestart dependency", {
                        "kind": "dependency_start_failed",
                        "reason": str(exc)}) from exc
            time.sleep(2.0)
            if process.poll() not in (None, 0):
                self._stop_prestart_daemons()
                try:
                    log_tail = log.read_text(
                        encoding="utf-8", errors="replace")[-4000:]
                except OSError:
                    log_tail = None
                self.event("prestart_exit", program=relative,
                           exit_code=process.returncode, log_tail=log_tail)
                raise TargetStartError("Prestart dependency exited", {
                    "kind": "dependency_start_failed",
                    "reason": f"{relative} exited with {process.returncode}"})
            self.prestart_processes.append(process)
            self.event("prestart_started", program=relative,
                       pid=process.pid, launch_id=f"launch-{self.launch_sequence}")

    def _stop_prestart_daemons(self) -> None:
        for process in getattr(self, "prestart_processes", ()):
            if process.poll() is None:
                try:
                    self._signal_process_group(process, signal.SIGTERM)
                    try:
                        process.wait(timeout=CLEANUP_TERM_SECONDS)
                    except subprocess.TimeoutExpired:
                        self._signal_process_group(process, signal.SIGKILL)
                        process.wait(timeout=CLEANUP_KILL_SECONDS)
                except (OSError, subprocess.TimeoutExpired, ValueError):
                    pass
        self.prestart_processes = []

    def public_target(self) -> dict | None:
        if self.target is None or self.process is None or self.process.poll() is not None:
            return None
        if (process_start_id(self.process.pid)
                != self.target.get("process_start_id")
                or sha(self.root / self.process_rel) != self.target["process_sha256"]
                or sha(self.root / self.target_rel) != self.target["sha256"]
                or self.port not in {80}):
            return None
        result = dict(self.target)
        result.pop("fault_log", None)
        result["lifecycle"] = "resident-daemon"
        if self.cgi_lifecycle:
            # The patched file is re-executed per request; identity is the
            # on-disk CGI plus the resident daemon that serves it (GO-RT
            # style), so a crash can be attributed by sha rather than pid.
            result.update({
                "pid": 0,
                "program": self.cgi_target,
                "sha256": self.target["sha256"],
                "resident_pid": self.target["pid"],
                "resident_program": "/" + self.process_rel.lstrip("/"),
                "lifecycle": "per-request-cgi",
                "launch_id": "on-disk-target",
            })
        return result

    def target_identity(self) -> dict:
        """Return public identity plus all invalidity checks and last exits."""
        target = self.public_target()
        process = self.process
        start_id_matches = (
            process is not None and self.target is not None
            and process_start_id(process.pid)
            == self.target.get("process_start_id"))
        checks = {
            "process_present": process is not None,
            "process_running": process is not None
                and process.poll() is None,
            "process_start_id_matches": start_id_matches,
            "process_sha_matches": False,
            "patch_target_sha_matches": False,
            "port_valid": self.port in {80},
        }
        if self.target is not None:
            checks["process_sha_matches"] = (
                process is not None
                and sha(self.root / self.process_rel)
                == self.target["process_sha256"])
            checks["patch_target_sha_matches"] = (
                sha(self.root / self.target_rel)
                == self.target["sha256"])
        return {
            "valid": target is not None and all(checks.values()),
            "target": target,
            "checks": checks,
            "last_target_exits": self._load_exits()[-3:],
        }

    def _clear_runtime_probe_gate(self) -> None:
        """Disable diagnostic cut-through before every target launch."""
        try:
            (self.root / "tmp" / ".repair_runtime_probe_active").unlink(
                missing_ok=True)
        except OSError:
            # A failed gate reset is reported by target readiness itself; it
            # must not hide the more specific launch/readiness failure.
            pass

    def _enable_runtime_probe_gate(self) -> None:
        """Activate diagnostic cut-through only after HTTP readiness."""
        gate_directory = self.root / "tmp"
        gate_directory.mkdir(parents=True, exist_ok=True)
        (gate_directory / ".repair_runtime_probe_active").write_text(
            "ready\n", encoding="ascii")

    def replace(self, source: Path) -> None:
        source = Path(source)
        data = source.read_bytes()
        try:
            executable_mappings_from_bytes(data)
        except RuntimeError as exc:
            endian = "little-endian" if self.profile.get("architecture") == "mips32le" \
                else "big-endian"
            raise ValueError(
                f"Replacement must be a valid ELF32 {endian} MIPS image") from exc
        program = self.root / self.target_rel
        before = sha(program)
        mappings, _ = executable_mappings_from_bytes(data)
        self._mappings = mappings
        if self.cgi_lifecycle:
            # The daemon re-executes the CGI for every request, so an atomic
            # file swap takes effect on the next request.  A CGI already
            # running keeps its old inode; the resident daemon stays up and
            # keeps its bound socket, which is what the vendor firmware does.
            before_target = ({key: value for key, value in self.target.items()
                              if key != "fault_log"}
                             if self.target else None)
            temporary = program.with_suffix(".replacement")
            temporary.write_bytes(data)
            temporary.chmod(0o755)
            os.replace(temporary, program)
            if self.target is not None:
                # Rebind the on-disk identity to the new bytes.  The resident
                # daemon keeps its pid/start id, so ``public_target`` stays
                # valid and every later CGI exit is attributed to the
                # candidate that is actually on disk.
                self.target["sha256"] = sha(program)
                self.target["launch_id"] = "on-disk-target"
            # The resident daemon still owns target-<launch_sequence>.log;
            # keep the signal offset so crashes of the previous bytes are
            # never re-attributed to the candidate.
            self.event("replace", target_rel=self.target_rel,
                       lifecycle="per-request-cgi",
                       before_sha256=before, after_sha256=sha(program),
                       resident_pid=(self.target or {}).get("pid"),
                       **({"before_target": before_target} if before_target else {}))
            return
        self.stop_target()
        temporary = program.with_suffix(".replacement")
        temporary.write_bytes(data)
        temporary.chmod(0o755)
        os.replace(temporary, program)
        self.start_target()
        self.event("replace", target_rel=self.target_rel,
                   before_sha256=before, after_sha256=sha(program))

    def restart(self) -> None:
        if self.cgi_lifecycle:
            # A CGI restart is a phase boundary, not a daemon restart: the
            # resident daemon keeps its socket, pid and log.  Only fold any
            # signal that is already in the log so the next phase starts from
            # a settled ledger; the offsets must NOT be reset because the
            # daemon log is shared across phases.
            self._collect_cgi_exits()
            self._collect_cgi_log_signals()
            self.event("restart", lifecycle="per-request-cgi",
                       resident_pid=(self.target or {}).get("pid"),
                       launch_sequence=self.launch_sequence)
            return
        self.start_target()
        self.event("restart", pid=self.process.pid if self.process else None)

    def _apply_fault_debug_settings(self, fault_debug: bool,
                                    fault_debug_port: int) -> None:
        if type(fault_debug) is not bool:
            raise ValueError("fault_debug must be boolean")
        if type(fault_debug_port) is not int \
                or not 0 <= fault_debug_port <= 65535:
            raise ValueError("fault_debug_port is outside the TCP port range")
        if fault_debug_port:
            fault_debug = True
        self.fault_debug = fault_debug
        self.fault_debug_port = fault_debug_port

    def restart_debug(self, fault_debug: bool, fault_debug_port: int) -> None:
        """Restart with an explicit diagnostic QEMU mode."""
        self._apply_fault_debug_settings(fault_debug, fault_debug_port)
        self.restart()
        self.event("restart_debug", fault_debug=fault_debug,
                   fault_debug_port=fault_debug_port)

    @staticmethod
    def _signal_process_group(process: subprocess.Popen,
                              signum: int) -> None:
        """Signal the dedicated PRoot/QEMU group created by start_new_session."""
        try:
            group = os.getpgid(process.pid)
        except ProcessLookupError:
            return
        try:
            os.killpg(group, signum)
        except ProcessLookupError:
            pass

    def stop_target(self) -> None:
        self._stop_prestart_daemons()
        fault_socket = getattr(self, "fault_socket", None)
        if fault_socket is not None:
            try:
                fault_socket.close()
            except OSError:
                pass
            self.fault_socket = None
        process = self.process
        if process is None:
            return
        if self.target is not None:
            self.target["intentional_stop"] = True
        try:
            if process.poll() is None:
                self._signal_process_group(process, signal.SIGTERM)
                try:
                    process.wait(timeout=CLEANUP_TERM_SECONDS)
                except subprocess.TimeoutExpired:
                    self._signal_process_group(process, signal.SIGKILL)
                    process.wait(timeout=CLEANUP_KILL_SECONDS)
                else:
                    # PRoot can exit before its QEMU child has consumed the
                    # group signal. A short follow-up group kill closes that
                    # race without touching the caller's process group.
                    time.sleep(0.05)
                    self._signal_process_group(process, signal.SIGKILL)
        finally:
            if process.poll() is not None and self.target is not None:
                self._record_exit(process.returncode)
            self.process = None
            self.target = None

    def _collect_cgi_exits(self) -> None:
        """Fold qemu-wrapper CGI exit lines into SHA-bound target exits.

        The daemon's own ``waitpid`` reaps the CGI, so the supervisor cannot
        observe that child directly.  The wrapper owns the QEMU child, writes
        one line per CGI exit, and re-raises the signal; this folds each new
        line into the shared exit ledger with the CGI identity attached.
        """
        if not self.cgi_lifecycle or self.target is None:
            return
        # The monitor thread, RPC restart and exit queries all reach this
        # routine; the offset scan and the ledger append must be one atomic
        # step or the same exit is filed twice.
        with self.exit_lock:
            self._collect_cgi_exits_locked()

    def _collect_cgi_exits_locked(self) -> None:
        if not self.cgi_lifecycle or self.target is None:
            return
        path = self.runtime / "log" / "cgi-exits.jsonl"
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        if len(lines) <= self._cgi_exit_offset:
            return
        new_lines = lines[self._cgi_exit_offset:]
        self._cgi_exit_offset = len(lines)
        cgi_sha = sha(self.root / self.target_rel)
        for line in new_lines:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if item.get("program") not in (self.cgi_target, *self.cgi_aliases):
                continue
            signum = item.get("code") if item.get("kind") == "signal" else None
            try:
                signal_name = signal.Signals(int(signum)).name if signum else None
            except ValueError:
                signal_name = None
            debug_context = None
            cgi_fault_log = self._cgi_fault_log(item.get("log"))
            if signal_name in FATAL_SIGNAL_NAMES and cgi_fault_log is not None:
                debug_context = self.parse_fault_context(cgi_fault_log)
            record = {
                "pid": 0,
                "actual_pid": item.get("pid"),
                "label": "cgi",
                "program": self.cgi_target,
                "sha256": cgi_sha,
                "exit_code": None if signum is not None else item.get("code"),
                "signal": signum,
                "signal_name": signal_name,
                "intentional": False,
                "phase": "running",
                "lifecycle": "per-request-cgi",
                "launch_id": "on-disk-target",
                "identity_confirmed": True,
                "host_returncode": item.get("code"),
                "source": "qemu-wrapper CGI child wait status",
                "fault_log_path": str(cgi_fault_log) if cgi_fault_log else None,
                "debug_context": debug_context,
                "observed_at": time.time(),
            }
            with (self.out / "target-exits.jsonl").open("a") as stream:
                stream.write(json.dumps(record) + "\n")
            self.event("target_exit", pid=0, actual_pid=item.get("pid"),
                       signal=signal_name, intentional=False,
                       lifecycle="per-request-cgi", launch_id="on-disk-target")

    def _collect_cgi_log_signals(self) -> None:
        """Attribute QEMU fatal signals that the daemon's log carries for CGIs.

        Fallback for CGI children that do not produce a wrapper exit line.
        The guest signal is still printed on the
        daemon's stdout/stderr (``qemu: uncaught target signal N``), which
        the supervisor already captures in ``target-<launch>.log``.  Each new
        fatal line is one crashed CGI invocation.
        """
        if not self.cgi_lifecycle or self.target is None:
            return
        log = self.out / f"target-{self.launch_sequence}.log"
        with self.exit_lock:
            self._collect_cgi_log_signals_locked()

    def _collect_cgi_log_signals_locked(self) -> None:
        if not self.cgi_lifecycle or self.target is None:
            return
        log = self.out / f"target-{self.launch_sequence}.log"
        try:
            data = log.read_bytes()
        except OSError:
            return
        signals = QEMU_TARGET_SIGNAL.findall(data)
        if len(signals) <= self._cgi_log_signal_offset:
            return
        new_signals = signals[self._cgi_log_signal_offset:]
        self._cgi_log_signal_offset = len(signals)
        cgi_sha = sha(self.root / self.target_rel)
        for raw in new_signals:
            try:
                signum = int(raw)
            except ValueError:
                continue
            try:
                signal_name = signal.Signals(signum).name
            except ValueError:
                continue
            self._cgi_exit_sequence += 1
            record = {
                "pid": 0,
                "actual_pid": self._cgi_exit_sequence,
                "label": "cgi",
                "program": self.cgi_target,
                "sha256": cgi_sha,
                "exit_code": None,
                "signal": signum,
                "signal_name": signal_name,
                "intentional": False,
                "phase": "running",
                "lifecycle": "per-request-cgi",
                "launch_id": "on-disk-target",
                "identity_confirmed": True,
                "host_returncode": signum,
                "source": "daemon log QEMU target signal",
                "debug_context": None,
                "observed_at": time.time(),
            }
            with (self.out / "target-exits.jsonl").open("a") as stream:
                stream.write(json.dumps(record) + "\n")
            self.event("target_exit", pid=0, actual_pid=record["actual_pid"],
                       signal=signal_name, intentional=False,
                       lifecycle="per-request-cgi", launch_id="on-disk-target")

    def _cgi_fault_log(self, guest_path: object) -> Path | None:
        """Map a guest /runtime-log CGI log back to its host path."""
        if not isinstance(guest_path, str) or not guest_path.startswith("/runtime-log/"):
            return None
        name = guest_path[len("/runtime-log/"):]
        if not name or "/" in name or "\\" in name or ".." in name.split("/"):
            return None
        path = self.runtime / "log" / name
        return path if path.is_file() else None

    def _load_exits(self) -> list[dict]:
        self._collect_cgi_exits()
        self._collect_cgi_log_signals()
        return self._read_exit_ledger()

    def _read_exit_ledger(self) -> list[dict]:
        """Read the ledger only; callers own the CGI collector lock if needed."""
        path = self.out / "target-exits.jsonl"
        if not path.exists():
            return []
        result = []
        for line in path.read_text(errors="replace").splitlines():
            try:
                result.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return result

    def start(self) -> None:
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        self.start_target()
        self.event("session_ready", target_pid=self.target["pid"],
                   transport_protocol="raw", port=self.port)

    def authorize_mutation(self, transaction: str | None):
        import fcntl
        lock = self.out / "repair.lock"
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return descriptor
        except BlockingIOError:
            os.close(descriptor)
        try:
            owner = json.loads(lock.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("Session lock owner is invalid") from exc
        if not isinstance(owner, dict) or transaction != owner.get("id"):
            raise RuntimeError("Session is owned by another repair transaction")
        return None

    def serve(self) -> None:
        self.start()
        path = self.out / "admin.sock"
        remove_socket_path(path)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(path))
            server.listen(4)
            server.settimeout(0.5)
            print("ADMIN=" + str(path), flush=True)
            while not self.stop_requested:
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                self._serve_connection(conn)
        self.close()

    def _serve_connection(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(120)
            raw = bytearray()
            while b"\n" not in raw and len(raw) <= 8192:
                block = conn.recv(1024)
                if not block:
                    break
                raw.extend(block)
            guard = None
            try:
                request = json.loads(raw.split(b"\n", 1)[0])
                command = request.get("command")
                if command in {"replace", "restart", "restart_debug", "stop"}:
                    guard = self.authorize_mutation(request.get("transaction"))
                if command == "status":
                    reply = {"ok": True,
                             "adapter": "generic-resident-http-daemon",
                             "transport_protocol": "raw",
                             "target": self.public_target()}
                elif command == "restart":
                    self.restart()
                    reply = {"ok": True, "target": self.public_target()}
                elif command == "restart_debug":
                    self.restart_debug(
                        fault_debug=request["fault_debug"],
                        fault_debug_port=request["fault_debug_port"])
                    identity = self.target_identity()
                    if not identity["valid"]:
                        raise RuntimeError("Diagnostic target identity is invalid")
                    reply = {"ok": True, "target": identity["target"]}
                elif command == "replace":
                    self.replace(Path(request["source"]))
                    expected_sha = sha(Path(request["source"]))
                    identity = self.target_identity()
                    if not identity["valid"]:
                        reply = {
                            "ok": False,
                            "error": "Replacement target identity is invalid",
                            "failure": {
                                "kind": "target_identity_invalid",
                                "phase": "replace_target",
                                "expected_sha256": expected_sha,
                                "checks": identity["checks"],
                                "last_target_exits":
                                    identity["last_target_exits"],
                            },
                        }
                    else:
                        reply = {"ok": True,
                                 "target": identity["target"]}
                elif command == "stop":
                    self.stop_requested = True
                    reply = {"ok": True}
                else:
                    raise ValueError(f"unknown command: {command}")
            except Exception as exc:  # noqa: BLE001 - RPC boundary
                reply = {"ok": False, "error": str(exc)}
                if isinstance(getattr(exc, "failure", None), dict):
                    reply["failure"] = exc.failure
            finally:
                if guard is not None:
                    os.close(guard)
            try:
                conn.sendall(json.dumps(reply).encode("ascii") + b"\n")
            except OSError:
                pass

    def close(self) -> None:
        if getattr(self, "_closed", False):
            return
        self._closed = True
        if self.tunnel:
            self.tunnel.close()
        self.stop_target()
        self.report["original_unchanged"] = all(
            sha(self.root / rel) == digest
            for rel, digest in self.original_sha.items())
        (self.out / "report.json").write_text(
            json.dumps(self.report, indent=2), encoding="utf-8")
        for socket_path in (self.out / "http.sock", self.out / "admin.sock"):
            remove_socket_path(socket_path)


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--fault-debug", action="store_true")
    parser.add_argument("--fault-debug-port", type=int, default=None)
    parser.add_argument("--qemu-user-dir", default=None,
                        help="directory holding the patched qemu-user build")
    args = parser.parse_args()
    supervisor = GenericDaemonSupervisor(
        Path(args.rootfs), Path(args.session), trace=args.trace,
        fault_debug=args.fault_debug,
        fault_debug_port=args.fault_debug_port,
        qemu_user_dir=args.qemu_user_dir)
    try:
        supervisor.serve()
    finally:
        supervisor.close()


if __name__ == "__main__":
    main()
