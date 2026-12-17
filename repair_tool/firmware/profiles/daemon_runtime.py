"""QEMU wrapper generation, GDB fault capture, vendor service chain, and CGI exit ledgers."""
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
import time
from pathlib import Path, PurePosixPath

from repair_tool.arch.platforms import platform
from repair_tool.firmware.profiles.daemon_config import (
    mathopd_server_blocks,
    resolve_guest_file,
)
from repair_tool.firmware.profiles.vendor_service import run_vendor_service_chain
from repair_tool.firmware.session.processes import sha

READY_POLL_SECONDS = 0.2
GDBSTUB_CONNECT_TIMEOUT_SECONDS = 10.0
GDBSTUB_CONNECT_POLL_SECONDS = 0.2
CLEANUP_TERM_SECONDS = 3.0
CLEANUP_KILL_SECONDS = 2.0
QEMU_TARGET_SIGNAL = re.compile(
    rb"qemu: uncaught target signal (\d+)", re.IGNORECASE)
FATAL_SIGNAL_NAMES = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"}
GDB_REGISTER_NAMES = ("pc", "ra", "sp", "gp", "a0", "a1", "a2", "a3")
QEMU_PC_PATTERN = re.compile(r"\bpc=(?:0x)?([0-9a-fA-F]{8,16})\b", re.IGNORECASE)
QEMU_GPR_LINE_PATTERN = re.compile(r"^\s*GPR(?:04|28):\s*(.*)$", re.IGNORECASE)
QEMU_REGISTER_PATTERN = re.compile(
    r"\b(a[0-3]|gp|sp|ra)\s+(?:0x)?([0-9a-fA-F]{8})\b", re.IGNORECASE)
QEMU_ARM_REG_PATTERN = re.compile(
    r"\bR(0[0-3]|1[3-5])=([0-9a-fA-F]{8})\b", re.IGNORECASE)
QEMU_AARCH64_REG_PATTERN = re.compile(
    r"\b(?:X(0[0-3]|29|30)|(SP|PC))=([0-9a-fA-F]{16})\b", re.IGNORECASE)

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
    name = platform(architecture).qemu_user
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
    compile_flags = platform(architecture).helper_compile_flags(wrapper=True)
    source_path = output.with_suffix(".S")
    source_path.write_text(UNALIGNED_PROBE_SOURCE, encoding="utf-8")
    result = subprocess.run(
        [clang, compile_flags[0], "-nostdlib", "-static",
         compile_flags[1], "-fuse-ld=lld", "-Wl,-e,__start",
         "-o", str(output), str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


def probe_unaligned_emulation(qemu: str, architecture: str,
                              runtime: Path) -> dict:
    """Run the probe under ``qemu`` and report whether it survived."""
    if not (architecture or "").startswith("mips"):
        return {"status": "not_applicable", "architecture": architecture}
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
    """Describe a failed target startup and preserve its diagnostic context."""
    def __init__(self, message: str, failure: dict):
        super().__init__(message)
        self.failure = failure


def gdb_checksum(packet: bytes) -> int:
    """GDB remote stub helper `gdb_checksum`."""
    return sum(packet) & 0xff


def encode_gdb_packet(payload: bytes) -> bytes:
    """GDB remote stub helper `encode_gdb_packet`."""
    return b"$" + payload + b"#" + f"{gdb_checksum(payload):02x}".encode()


def decode_gdb_packet(data: bytes) -> bytes | None:
    """GDB remote stub helper `decode_gdb_packet`."""
    if len(data) < 4 or data[:1] != b"$" or data[-3:-2] != b"#":
        return None
    try:
        checksum = int(data[-2:], 16)
    except ValueError:
        return None
    payload = data[1:-3]
    return payload if gdb_checksum(payload) == checksum else None


def parse_gdb_stop(payload: bytes) -> tuple[str, int] | None:
    """GDB remote stub helper `parse_gdb_stop`."""
    match = re.match(rb"[TS]([0-9a-fA-F]{2})", payload)
    if match is None:
        return None
    return "signal", int(match.group(1), 16)




def parse_gdb_registers(payload: bytes,
                         little_endian: bool = False,
                         *,
                         architecture: str | None = None) -> dict[str, int]:
    """GDB remote stub helper `parse_gdb_registers`."""
    raw = bytes.fromhex(payload.decode("ascii"))
    if architecture == "aarch64le":
        a64_names = {
            0: "x0", 1: "x1", 2: "x2", 3: "x3",
            29: "x29", 30: "x30", 31: "sp", 32: "pc",
        }
        parsed = {
            name: int.from_bytes(raw[index * 8:index * 8 + 8], "little")
            for index, name in a64_names.items()
            if len(raw) >= (index + 1) * 8
        }
        for src, alias in (("x0", "a0"), ("x1", "a1"), ("x2", "a2"),
                           ("x3", "a3"), ("x30", "ra")):
            if src in parsed:
                parsed[alias] = parsed[src]
        return parsed
    if architecture == "arm32le":
        arm_names = {
            0: "r0", 1: "r1", 2: "r2", 3: "r3",
            13: "sp", 14: "lr", 15: "pc",
        }
        parsed = {
            name: int.from_bytes(raw[index * 4:index * 4 + 4], "little")
            for index, name in arm_names.items()
            if len(raw) >= (index + 1) * 4
        }
        for src, alias in (("r0", "a0"), ("r1", "a1"), ("r2", "a2"),
                           ("r3", "a3"), ("lr", "ra")):
            if src in parsed:
                parsed[alias] = parsed[src]
        return parsed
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


class SpawnedProcess:
    """Minimal handle for a process started with ``os.posix_spawn``."""

    def __init__(self, pid: int):
        self.pid = pid
        self.returncode: int | None = None

    def poll(self) -> int | None:
        """Process-handle method `poll`."""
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
        """Process-handle method `wait`."""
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
        """Process-handle method `kill`."""
        try:
            os.kill(self.pid, 9)
        except ProcessLookupError:
            pass

    def terminate(self) -> None:
        """Process-handle method `terminate`."""
        try:
            os.kill(self.pid, 15)
        except ProcessLookupError:
            pass

_SpawnedProcess = SpawnedProcess
_decode_gdb_packet = decode_gdb_packet
_encode_gdb_packet = encode_gdb_packet
_gdb_checksum = gdb_checksum
_parse_gdb_registers = parse_gdb_registers
_parse_gdb_stop = parse_gdb_stop


class DaemonRuntimeMixin:
    """Mixin providing QEMU/GDB wrappers, vendor chain startup, and CGI exit ledgers."""

    def _collect_gdb_fault_context(self) -> dict | None:
        try:
            arch = self.profile.get("architecture")
            endian = platform(arch).endianness
            while True:
                payload = self._gdb_read_packet()
                if payload is None:
                    return None
                stop = parse_gdb_stop(payload)
                if stop is None:
                    continue
                if stop[1] not in {11, 7, 4, 10, 8}:
                    return None
                registers = parse_gdb_registers(
                    self._gdb_command(b"g"), little_endian=endian == "little",
                    architecture=arch)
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
        self.fault_socket.sendall(encode_gdb_packet(payload))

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
        payload = decode_gdb_packet(bytes(data))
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
        arm_snap: dict[str, int] = {}
        arm_map = {"00": "a0", "01": "a1", "02": "a2", "03": "a3",
                   "13": "sp", "14": "ra", "15": "pc"}
        a64_snap: dict[str, int] = {}
        a64_map = {"00": "a0", "01": "a1", "02": "a2", "03": "a3",
                   "29": "x29", "30": "ra"}
        for line in text.splitlines():
            a64_matches = QEMU_AARCH64_REG_PATTERN.findall(line)
            if a64_matches:
                for reg_num, special, hex_val in a64_matches:
                    val = int(hex_val, 16)
                    if reg_num == "00" and a64_snap.get("pc") is not None:
                        snapshots.append(a64_snap)
                        a64_snap = {}
                    if special:
                        a64_snap[special.lower()] = val
                    elif reg_num in a64_map:
                        a64_snap[a64_map[reg_num]] = val
                        if reg_num in ("00", "01", "02", "03"):
                            a64_snap[f"x{int(reg_num)}"] = val
                        elif reg_num == "30":
                            a64_snap["lr"] = val
                continue
            arm_matches = QEMU_ARM_REG_PATTERN.findall(line)
            if arm_matches:
                for reg_num, hex_val in arm_matches:
                    val = int(hex_val, 16)
                    if reg_num == "00" and arm_snap.get("pc") is not None:
                        snapshots.append(arm_snap)
                        arm_snap = {}
                    arm_snap[arm_map[reg_num]] = val
                    if reg_num in ("00", "01", "02", "03"):
                        arm_snap[f"r{int(reg_num)}"] = val
                    elif reg_num == "14":
                        arm_snap["lr"] = val
                continue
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
        if arm_snap:
            snapshots.append(arm_snap)
        if a64_snap:
            snapshots.append(a64_snap)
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

    def read_guest_word(self, stream: BinaryIO, address: int) -> str | None:
        """Read four mapped file bytes as hex, returning None for an unavailable word."""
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
        exec_mappings = [
            mapping for mapping in self._mappings
            if mapping["filesz"] and mapping["flags"] & 1
        ]
        if not exec_mappings or min(
                int(mapping["guest_vaddr"]) for mapping in exec_mappings) < 0x10000:
            return ""
        executable_ranges = ",".join(
            f"0x{mapping['guest_vaddr']:x}.."
            f"0x{mapping['guest_vaddr'] + mapping['filesz'] - 1:x}"
            for mapping in exec_mappings)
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

#ifndef REPAIR_SESSION_LOG
#error REPAIR_SESSION_LOG is required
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

/* Vendor daemons exec CGI children with a cleared environment, so the
   wrapper re-reads its configuration from a session file the controller
   owns.  The environment is only a fallback for the resident daemon. */
static const char *read_session_file(const char *path, const char *fallback,
                                     char *buffer, size_t size) {
    FILE *file;
    size_t length;
    if (!path || !path[0] || size < 2) return fallback;
    file = fopen(path, "r");
    if (!file) return fallback;
    length = fread(buffer, 1, size - 1, file);
    fclose(file);
    if (length == 0 || length >= size - 1) return fallback;
    buffer[length] = 0;
    while (length > 0 && (buffer[length - 1] == '\n'
                          || buffer[length - 1] == ' '
                          || buffer[length - 1] == '\t'
                          || buffer[length - 1] == '\r')) {
        buffer[--length] = 0;
    }
    if (length == 0) return fallback;
    return buffer;
}

int main(int argc, char **argv) {
    static char target_buffer[4096];
    static char options_buffer[4096];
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
    /* Vendor daemons exec CGI children with a cleared environment, so the
       wrapper must not rely on REPAIR_* variables for per-request programs.
       The session runtime directory is embedded at compile time; the
       controller writes the target list there.  Options are read from the
       session file only for CGI children (below): the resident daemon keeps
       the options frozen at its own launch, because a per-request lifecycle
       never restarts it and ``-d cpu`` on a resident daemon stalls every
       request (DIR-1960 lighttpd). */
    target_list = read_session_file(
        REPAIR_SESSION_LOG "/qemu-wrapper.target",
        target_list, target_buffer, sizeof(target_buffer));
    /* CGI bookkeeping paths are session constants; the target list decides
       whether this exec is a per-request program at all. */
    if (cgi_exit_log == NULL || !cgi_exit_log[0]) {
        cgi_exit_log = REPAIR_SESSION_LOG "/cgi-exits.jsonl";
    }
    if (cgi_log_template == NULL || !cgi_log_template[0]) {
        cgi_log_template = REPAIR_SESSION_LOG "/cgi";
    }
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
        if (cgi_match) {
            /* Only CGI children observe ``restart_debug``: their exec reads
               the current session options, while the resident daemon's own
               options stay frozen at launch. */
            options = read_session_file(
                REPAIR_SESSION_LOG "/qemu-wrapper.options",
                options, options_buffer, sizeof(options_buffer));
        }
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
        /* Fork so the daemon's waitpid sees the wrapper, while we own the
           QEMU child status and can record the guest signal ourselves.  A
           plain execv replacement lost the crash signal: PRoot attributes
           the terminated tracee to the daemon rather than to a CGI, and
           the daemon-log fallback never saw the QEMU message. */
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
        # The wrapper is a host ELF and is re-entered for every guest exec
        # the daemon makes; CGI children arrive with a cleared environment,
        # so the session log directory is embedded at compile time.
        # The wrapper runs under PRoot's path translation, and the session
        # runtime directory is bound at /tmp, so its guest path is /tmp/log.
        session_log = "/tmp/log"
        result = subprocess.run(
            [compiler, "-O2", "-Wall", "-Werror",
             f'-DREPAIR_QEMU_PATH="{qemu_path}"',
             f'-DREPAIR_SESSION_LOG="{session_log}"',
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
        # The wrapper splits this list on ':'; the resident daemon is the
        # first entry and every later entry is a per-request program.
        self.env["REPAIR_QEMU_WRAPPER_TARGET"] = (
            "/" + self.process_rel.lstrip("/"))
        if self.cgi_target:
            self.env["REPAIR_QEMU_WRAPPER_TARGET"] += ":" + self.cgi_target
        if self.cgi_aliases:
            self.env["REPAIR_QEMU_WRAPPER_TARGET"] += ":" + ":".join(
                self.cgi_aliases)
        self._write_session_file(
            "qemu-wrapper.target", self.env["REPAIR_QEMU_WRAPPER_TARGET"])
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
        self._write_session_file(
            "qemu-wrapper.options", self.env["REPAIR_QEMU_WRAPPER_OPTIONS"])
        return str(wrapper)

    def _write_session_file(self, name: str, content: str) -> None:
        """Persist wrapper configuration the guest re-reads on every exec."""
        log_dir = self.runtime / "log"
        log_dir.mkdir(parents=True, exist_ok=True)
        path = log_dir / name
        tmp = log_dir / f".{name}.tmp"
        # An empty file means "no value"; the wrapper then falls back to
        # its environment, so persist a single space instead of nothing.
        tmp.write_text(content if content.strip() else " ",
                       encoding="utf-8")
        os.replace(tmp, path)

    def _refresh_cgi_fault_debug(self) -> None:
        """Let a running per-request CGI daemon observe a new fault mode.

        A per-request CGI lifecycle never restarts the resident daemon, so
        ``restart_debug`` cannot reach CGI children through the daemon's
        environment.  The wrapper re-reads ``qemu-wrapper.options`` on every
        exec, so rewriting that file is the hand-off.
        """
        fault_log = (self.target or {}).get("fault_log")
        if fault_log is None:
            return
        options: list[str] = []
        if self.fault_debug_port:
            options.extend(("-g", str(self.fault_debug_port)))
        elif self.fault_debug:
            options.extend(self._fault_debug_qemu_options(fault_log).split())
        if self.trace:
            options.extend(("-d", "strace"))
        if self.cgi_target and not options:
            options.extend(("-D", f"/runtime-log/{fault_log.name}.cgi"))
        self._write_session_file(
            "qemu-wrapper.options", " ".join(options))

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
        """Run the configured vendor service initialization in this session."""
        return run_vendor_service_chain(self, TargetStartError)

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
        adapted_timeouts = re.sub(
            r"(?m)^(\s*(?:Script)?Timeout\s+)(\d+)(\s*)$",
            lambda m: f"{m.group(1)}{max(int(m.group(2)), 120)}{m.group(3)}",
            text,
        )
        if "Export" in text:
            if adapted_timeouts != text:
                path.write_text(adapted_timeouts, encoding="utf-8")
            return
        text = adapted_timeouts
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
                              log: Path) -> "SpawnedProcess":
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
        return SpawnedProcess(pid)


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
            cand = (self.runtime / "var").joinpath(*parts[1:])
            conf_host = cand if cand.is_file() else self.root.joinpath(*parts)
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
        has_udp_server = bool(
            re.search(r"^\s*UDPServer\s+On\s*$", text, re.MULTILINE))
        if has_udp_server and not names:
            names.append("br0")
        ports: set[int] = set()
        for port in re.findall(r"^\s*Port\s+(\d{1,5})\s*$", text, re.MULTILINE):
            if 1 <= int(port) <= 65535:
                ports.add(int(port))
        if ports and self.port not in ports:
            tcp_ports = [
                int(m.group(1))
                for block in mathopd_server_blocks(text)
                if not re.search(
                    r"^\s*(?:Datagrams|UDPServer)\s+On\s*$",
                    block, re.MULTILINE)
                for m in [re.search(r"^\s*Port\s+(\d{1,5})\s*$", block, re.MULTILINE)]
                if m is not None and 1 <= int(m.group(1)) <= 65535
            ]
            if tcp_ports:
                self.port = tcp_ports[0]
                self.report["readiness_port"] = self.port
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
            if has_udp_server:
                subprocess.run(
                    ["ip", "route", "replace", "224.0.0.0/4", "dev", names[0]],
                    check=False, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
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
        server_blocks = mathopd_server_blocks(conf_text)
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
            extra_args = list(
                getattr(self, "prestart_args", {}).get(relative, ()))
            wait_for_xmldb_sock = "/tmp/xmldb_sock" in extra_args
            if wait_for_xmldb_sock:
                (self.runtime / "xmldb_sock").unlink(missing_ok=True)
                var_run = self.root / "var" / "run"
                var_run.mkdir(parents=True, exist_ok=True)
                sock_link = var_run / "xmldb_sock"
                if not (sock_link.is_symlink()
                        and os.readlink(sock_link) == "/tmp/xmldb_sock"):
                    sock_link.unlink(missing_ok=True)
                    os.symlink("/tmp/xmldb_sock", sock_link)
                xmldbc = self.root / "usr" / "sbin" / "xmldbc"
                if xmldbc.is_symlink():
                    self._install_xmldbc_wrapper()
            log = self.out / f"prestart-{index}.log"
            self.event("prestart_start", program=relative,
                       log=str(log), launch_id=f"launch-{self.launch_sequence}")
            with log.open("wb") as handle:
                try:
                    process = self._daemon_attr("subprocess", subprocess).Popen(
                        self.prefix + [relative, *extra_args], stdout=handle,
                        stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                        start_new_session=True, env=self.env)
                except OSError as exc:
                    raise TargetStartError("Cannot launch prestart dependency", {
                        "kind": "dependency_start_failed",
                        "reason": str(exc)}) from exc
            if wait_for_xmldb_sock:
                sock_deadline = time.monotonic() + 5.0
                while time.monotonic() < sock_deadline:
                    if process.poll() is not None or (self.runtime / "xmldb_sock").exists():
                        break
                    time.sleep(0.1)
            else:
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
            if wait_for_xmldb_sock and (self.runtime / "xmldb_sock").exists():
                from .env_synthesis import seed_xmldb_default_config
                seed_info = seed_xmldb_default_config(
                    self.root, self.runtime, self.prefix, self.env)
                if seed_info is not None:
                    self.event("xmldb_default_seeded", **seed_info)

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
        cgi_sha = self._daemon_attr("sha", sha)(self.root / self.target_rel)
        for line in new_lines:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if item.get("program") not in (self.cgi_target, *self.cgi_aliases):
                continue
            if item.get("kind") != "signal":
                # A CGI that exited normally is not a target exit; filing it
                # made every benign request look like a service termination.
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
        cgi_sha = self._daemon_attr("sha", sha)(self.root / self.target_rel)
        for raw in new_signals:
            try:
                signum = int(raw)
            except ValueError:
                continue
            try:
                signal_name = signal.Signals(signum).name
            except ValueError:
                continue
            cgi_log = self._shared_cgi_fault_log()
            debug_context = (
                self.parse_fault_context(cgi_log)
                if cgi_log is not None else None)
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
                "debug_context": debug_context,
                "fault_log_path": str(cgi_log) if cgi_log else None,
                "observed_at": time.time(),
            }
            if cgi_log is not None:
                # The shared CGI log is append-only across requests; keep
                # only the tail so a long session cannot grow it without
                # bound, and so the next crash reads its own snapshot.
                self._truncate_fault_log_tail(cgi_log)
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

    def _shared_cgi_fault_log(self) -> Path | None:
        """Newest non-empty qemu log written by a CGI child."""
        log_dir = self.runtime / "log"
        try:
            candidates = [
                p for p in log_dir.glob("cgi-*.qemu.log")
                if p.is_file() and p.stat().st_size > 0]
        except OSError:
            return None
        if not candidates:
            return None
        path = max(candidates, key=lambda p: p.stat().st_mtime)
        try:
            return path if path.stat().st_size > 0 else None
        except OSError:
            return None

    @staticmethod
    def _truncate_fault_log_tail(path: Path, keep: int = 256 * 1024) -> None:
        try:
            size = path.stat().st_size
            if size <= keep:
                return
            with path.open("rb") as stream:
                stream.seek(size - keep)
                tail = stream.read()
            newline = tail.find(b"\n")
            with path.open("wb") as stream:
                stream.write(tail[newline + 1:] if newline >= 0 else tail)
        except OSError:
            pass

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
