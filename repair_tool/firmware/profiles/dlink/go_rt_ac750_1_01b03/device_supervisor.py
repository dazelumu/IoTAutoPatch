"""PID-1 supervisor for a per-request HNAP CGI target.

The repair target is ``htdocs/cgibin`` and exits after each
request.  This adapter therefore exposes a bounded CGI HTTP bridge and binds
target identity to the on-disk target SHA plus per-request exit evidence; it
never presents the Python bridge or ``sbin/httpd`` as the vulnerable process.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.etree import ElementTree

from repair_tool.firmware.session.http_tunnel import isolated_http_tunnel
from repair_tool.firmware.profiles.registry import CGI_ADAPTER, CGI_SERVER_SOFTWARE
from repair_tool.firmware.protocol import MAX_XML_BODY_BYTES
from repair_tool.firmware.session.processes import (
    copy_tree,
    remove_socket_path,
    sha,
)
from repair_tool.firmware.runtimes.native_proot_mips32be.loader import (
    executable_mappings_from_bytes,
)


TARGET_REL = "htdocs/cgibin"
DISPATCH_TARGET = "/usr/sbin/hnap"
XMLDB_TARGET = "/usr/sbin/xmldb"
HNAP_PATH = "/HNAP1"
MAX_SOAP_ACTION_BYTES = 4096
MAX_CGI_OUTPUT_BYTES = 256 * 1024
CGI_TIMEOUT_SECONDS = 30.0
PER_REQUEST_CGI = "per-request-cgi"
QEMU_SIGNAL_RE = re.compile(
    rb"qemu: uncaught target signal ([0-9]+) \(([A-Za-z0-9 ]+)\)")
QEMU_PC_PATTERN = re.compile(r"\bpc=0x([0-9a-fA-F]{8})\b", re.IGNORECASE)
QEMU_GPR_LINE_PATTERN = re.compile(
    r"^\s*GPR(?:04|28):\s*(.*)$", re.IGNORECASE)
QEMU_REGISTER_PATTERN = re.compile(
    r"\b(a[0-3]|gp|sp|ra)\s+(?:0x)?([0-9a-fA-F]{8})\b", re.IGNORECASE)
FATAL_SIGNALS = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"}


def _signal_name(returncode: int) -> str | None:
    if returncode < 0:
        try:
            return signal.Signals(-returncode).name
        except ValueError:
            return None
    if returncode > 128:
        try:
            return signal.Signals(returncode - 128).name
        except ValueError:
            return None
    return None


def _target_signal(returncode: int,
                   stderr_path: Path | None = None) -> tuple[str | None, str]:
    """Recover the guest signal when proot masks it as a plain exit code."""
    name = _signal_name(returncode)
    if name is not None:
        return name, "process_returncode"
    if stderr_path is None:
        return None, "unavailable"
    try:
        data = stderr_path.read_bytes()[:64 * 1024]
    except OSError:
        return None, "unavailable"
    match = QEMU_SIGNAL_RE.search(data)
    if match is None:
        return None, "unavailable"
    try:
        expected = signal.Signals(int(match.group(1))).name
    except ValueError:
        return None, "unavailable"
    reported = match.group(2).decode("ascii", "ignore")
    strsignal = getattr(signal, "strsignal", None)
    descriptor = (strsignal(int(match.group(1)))
                  if strsignal is not None else {
                      signal.SIGABRT: "Aborted",
                      signal.SIGBUS: "Bus error",
                      signal.SIGFPE: "Floating point exception",
                      signal.SIGILL: "Illegal instruction",
                      signal.SIGSEGV: "Segmentation fault",
                  }.get(signal.Signals(int(match.group(1)))))
    if reported not in {expected, descriptor}:
        return None, "unavailable"
    return expected, "qemu_stderr"


def cgi_environment(request_method: str, soap_action: str, *,
                    content_type: str = "text/xml",
                    content_length: int = 0,
                    http_host: str = "192.168.0.1") -> dict[str, str]:
    """Build the narrow CGI environment consumed by hnap_main."""
    return {
        "GATEWAY_INTERFACE": "CGI/1.1",
        "REQUEST_METHOD": request_method,
        "SCRIPT_NAME": HNAP_PATH,
        "SCRIPT_FILENAME": DISPATCH_TARGET,
        "PATH_INFO": "",
        "QUERY_STRING": "",
        "REQUEST_URI": HNAP_PATH,
        "DOCUMENT_ROOT": "/htdocs",
        "CONTENT_TYPE": content_type,
        "CONTENT_LENGTH": str(content_length),
        "HTTP_SOAPACTION": soap_action,
        "HTTP_HOST": http_host,
        "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_NAME": http_host,
        "SERVER_ADDR": "192.168.0.1",
        "SERVER_SOFTWARE": CGI_SERVER_SOFTWARE,
        "SERVER_PORT": "80",
        "REMOTE_ADDR": "127.0.0.1",
    }


def web_cgi_environment(request_method: str, script_name: str, *,
                        query_string: str = "",
                        content_type: str = "",
                        content_length: int = 0,
                        http_host: str = "192.168.0.1",
                        http_cookie: str = "",
                        http_referer: str = "") -> dict[str, str]:
    """Build standard CGI/1.1 environment for ``/htdocs/web/*.cgi`` handlers."""
    request_uri = script_name + (f"?{query_string}" if query_string else "")
    env = {
        "GATEWAY_INTERFACE": "CGI/1.1",
        "REQUEST_METHOD": request_method,
        "SCRIPT_NAME": script_name,
        "SCRIPT_FILENAME": "/htdocs/web" + script_name,
        "PATH_INFO": "",
        "QUERY_STRING": query_string,
        "REQUEST_URI": request_uri,
        "DOCUMENT_ROOT": "/htdocs/web",
        "CONTENT_TYPE": content_type,
        "CONTENT_LENGTH": str(content_length),
        "HTTP_HOST": http_host,
        "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_NAME": http_host,
        "SERVER_ADDR": "192.168.0.1",
        "SERVER_SOFTWARE": CGI_SERVER_SOFTWARE,
        "SERVER_PORT": "80",
        "REMOTE_ADDR": "127.0.0.1",
    }
    if http_cookie:
        env["HTTP_COOKIE"] = http_cookie
    if http_referer:
        env["HTTP_REFERER"] = http_referer
    return env


def response_from_cgi(output: bytes, *, method: str = "GET") -> bytes:
    """Wrap CGI headers in an HTTP response without altering target bytes."""
    strip_body = method == "HEAD"
    if output.startswith(b"HTTP/"):
        for separator in (b"\r\n\r\n", b"\n\n"):
            if separator not in output:
                continue
            headers, body = output.split(separator, 1)
            headers = headers.replace(b"\r\n", b"\n").replace(
                b"\n", b"\r\n")
            effective_body = b"" if strip_body else body
            if b"content-length:" in headers.lower():
                return headers + b"\r\n\r\n" + effective_body
            # The vendor CGI omits Content-Length; add transport framing only.
            return (
                headers + b"\r\nContent-Length: " + str(len(body)).encode(
                    "ascii") + b"\r\nConnection: close\r\n\r\n" + effective_body)
        return output
    for separator in (b"\r\n\r\n", b"\n\n"):
        if separator not in output:
            continue
        raw_headers, body = output.split(separator, 1)
        effective_body = b"" if strip_body else body
        lines = [line for line in raw_headers.replace(b"\r\n", b"\n").split(b"\n") if line]
        status_line = b"HTTP/1.1 200 OK"
        kept_lines: list[bytes] = []
        has_location = False
        has_content_length = False
        has_connection = False
        for line in lines:
            lower = line.lower()
            if lower.startswith(b"status:"):
                val = line.split(b":", 1)[1].strip()
                if val:
                    status_line = b"HTTP/1.1 " + val
                continue
            if lower.startswith(b"location:"):
                has_location = True
            elif lower.startswith(b"content-length:"):
                has_content_length = True
            elif lower.startswith(b"connection:"):
                has_connection = True
            kept_lines.append(line)
        if has_location and status_line == b"HTTP/1.1 200 OK":
            status_line = b"HTTP/1.1 302 Found"
        out_lines = [status_line, *kept_lines]
        if not has_content_length:
            out_lines.append(b"Content-Length: " + str(len(body)).encode("ascii"))
        if not has_connection:
            out_lines.append(b"Connection: close")
        return b"\r\n".join(out_lines) + b"\r\n\r\n" + effective_body
    effective_body = b"" if strip_body else output
    return (b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/xml\r\n"
            b"Content-Length: " + str(len(output)).encode("ascii") +
            b"\r\nConnection: close\r\n\r\n" + effective_body)


def complete_cgi_response(output: bytes) -> bool:
    """Recognize a complete CGI response even if a post-action shell fails."""
    return output.startswith(b"HTTP/") and (
        b"\r\n\r\n" in output or b"\n\n" in output)


def validated_xml_body(body: bytes) -> bytes:
    """Enforce the closed XML body contract before the target sees it."""
    try:
        body.decode("ascii", "strict")
    except UnicodeDecodeError as exc:
        raise ValueError("XML body must be ASCII") from exc
    if len(body) > MAX_XML_BODY_BYTES:
        raise ValueError("XML body exceeds the protocol bound")
    if body and (b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper()):
        raise ValueError("XML body cannot contain DTD or entities")
    if body:
        try:
            ElementTree.fromstring(body)
        except ElementTree.ParseError as exc:
            raise ValueError("XML body must be well-formed XML") from exc
    return body


class GoRtAc750Supervisor:
    """Session adapter for one private rootfs copy."""

    def __init__(self, rootfs: Path, session: Path | None = None,
                 trace: bool = False):
        if os.getpid() != 1:
            raise RuntimeError("Supervisor must be PID 1 inside an isolated namespace")
        os.umask(0o077)
        self.trace = trace
        self.out = session or Path(tempfile.mkdtemp(prefix=CGI_ADAPTER + "-"))
        self.out.mkdir(parents=True, exist_ok=True)
        self.root = self.out / "rootfs"
        self.runtime = self.out / "runtime"
        copy_tree(rootfs, self.root)
        for name in ("etc", "run", "log", "tmp", "servd"):
            (self.runtime / name).mkdir(parents=True, exist_ok=True)
        # The vendor init normally creates these transient HNAP paths.
        (self.runtime / "run").mkdir(parents=True, exist_ok=True)
        (self.runtime / "hnap").mkdir(parents=True, exist_ok=True)
        self._mappings, _ = executable_mappings_from_bytes(
            (self.root / TARGET_REL).read_bytes())
        self.original_sha = {TARGET_REL: sha(self.root / TARGET_REL)}
        self.processes: list[subprocess.Popen] = []
        self.current_process: subprocess.Popen | None = None
        self.request_lock = threading.Lock()
        self.target_lock = threading.Lock()
        self.report_lock = threading.Lock()
        self.http_server = None
        self.tunnel = None
        self.stop_requested = False
        self.launch_sequence = 0
        self.report = {"session": str(self.out), "adapter": CGI_ADAPTER,
                       "target_rel": TARGET_REL,
                       "target_lifecycle": PER_REQUEST_CGI, "events": []}
        proot = shutil.which("proot") or "proot"
        qemu_mips = shutil.which("qemu-mips") or "qemu-mips"
        self.prefix = [
            proot, "-v", "1", "-r", str(self.root), "-q", qemu_mips,
            "-b", str(self.runtime) + ":/tmp",
            "-b", str(self.runtime) + ":/runtime",
            "-b", str(self.runtime) + ":/var",
            "-b", "/proc:/proc", "-b", "/dev/null:/dev/null",
            "-b", "/dev/random:/dev/random", "-b", "/dev/urandom:/dev/urandom",
            "-w", "/htdocs",
        ]
        self.env = dict(os.environ,
                        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")

    def event(self, name: str, **details) -> None:
        """Append a timestamped event to the session report."""
        record = {"event": name, "time": time.time(), **details}
        with self.report_lock:
            self.report["events"].append(record)
            (self.out / "report.json").write_text(
                json.dumps(self.report, indent=2), encoding="utf-8")
        print(name + ": " + json.dumps(details), flush=True)

    def public_target(self) -> dict | None:
        """Return the externally visible target identity when it is available."""
        program = self.root / TARGET_REL
        try:
            digest = sha(program)
        except OSError:
            return None
        return {
            "pid": 0,
            "sha256": digest,
            "program": "/" + TARGET_REL,
            "lifecycle": PER_REQUEST_CGI,
            "launch_id": "on-disk-target",
        }

    def _record_exit(self, process: subprocess.Popen, returncode: int,
                     *, soap_action_sha: str,
                     stderr_path: Path | None = None,
                     fault_log: Path | None = None) -> None:
        name, signal_source = _target_signal(returncode, stderr_path)
        if name is None or name in {"SIGTERM", "SIGKILL"}:
            return None
        debug_context = (
            self.parse_fault_context(fault_log)
            if name in FATAL_SIGNALS and fault_log is not None else None)
        record = {
            "pid": 0,
            "actual_pid": process.pid,
            "program": "/" + TARGET_REL,
            "sha256": sha(self.root / TARGET_REL),
            "signal_name": name,
            "signal_source": signal_source,
            "returncode": returncode,
            "intentional": False,
            "lifecycle": PER_REQUEST_CGI,
            "soap_action_sha256": soap_action_sha,
            "fault_log_path": str(fault_log) if fault_log else None,
            "debug_context": debug_context,
            "observed_at": time.time(),
        }
        with (self.out / "target-exits.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record) + "\n")
        self.event("target_exit", **record)
        return record

    def parse_fault_context(self, fault_log: Path) -> dict | None:
        """Extract a bounded QEMU MIPS snapshot for one fatal CGI request."""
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
        return {
            "source": "qemu execution log tail",
            "log_path": str(fault_log),
            **{name: registers[name]
               for name in ("pc", "ra", "sp", "gp", "a0", "a1", "a2", "a3")
               if name in registers}
        }

    def run_cgi(self, request_method: str, soap_action: str, *,
                body: bytes = b"",
                http_host: str = "192.168.0.1") -> tuple[bytes, int]:
        """Execute exactly one target invocation and return CGI output."""
        import hashlib

        if request_method != "POST" or not soap_action:
            raise ValueError("HNAP target requires POST and SOAPAction")
        encoded = soap_action.encode("ascii", "strict")
        if not 1 <= len(encoded) <= MAX_SOAP_ACTION_BYTES or any(
                byte <= 0x20 or byte >= 0x7f for byte in encoded):
            raise ValueError("SOAPAction is outside the closed protocol")
        body_bytes = validated_xml_body(body)

        environment = self.env | cgi_environment(
            request_method, soap_action, content_length=len(body),
            http_host=http_host)
        with self.request_lock:
            program = self.root / TARGET_REL
            expected_sha = sha(program)
            stderr_path = self.out / f"cgi-{len(self.processes):04d}.stderr"
            log_handle = stderr_path.open("wb")
            fault_descriptor, fault_name = tempfile.mkstemp(
                prefix="cgibin-", suffix=".qemu.log", dir=self.runtime / "log")
            os.close(fault_descriptor)
            fault_log = Path(fault_name)
            guest_fault_log = f"/tmp/log/{fault_log.name}"
            ranges = ",".join(
                f"0x{mapping['guest_vaddr']:x}.."
                f"0x{mapping['guest_vaddr'] + mapping['filesz'] - 1:x}"
                for mapping in self._mappings
                if mapping["filesz"] and mapping["flags"] & 1)
            prefix = list(self.prefix)
            qemu_index = prefix.index("-q") + 1
            prefix[qemu_index] += (
                f" -d cpu -dfilter {ranges} -D {guest_fault_log}")
            # cgibin dispatches on basename(argv[0]); the original HNAP alias
            # selects hnap_main while TARGET_REL remains the patched ELF.
            argv = prefix + [DISPATCH_TARGET]
            try:
                process = subprocess.Popen(
                    argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=log_handle, env=environment,
                    start_new_session=True, cwd="/")
            finally:
                log_handle.close()
            self.processes.append(process)
            self.current_process = process
            timed_out = False
            try:
                output, _ = process.communicate(
                    input=body_bytes, timeout=CGI_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                output, _ = process.communicate()
            finally:
                self.current_process = None
            exit_record = self._record_exit(
                process, process.returncode,
                soap_action_sha=hashlib.sha256(encoded).hexdigest(),
                stderr_path=stderr_path,
                fault_log=fault_log)
            if exit_record is None or exit_record.get("debug_context") is None:
                fault_log.unlink(missing_ok=True)
            if timed_out:
                raise TimeoutError("HNAP CGI target timed out")
            if process.returncode != 0:
                if not complete_cgi_response(output):
                    raise RuntimeError(
                        f"HNAP CGI target exited with {process.returncode}")
                self.event(
                    "cgi_nonzero_exit_with_response",
                    returncode=process.returncode,
                    output_bytes=len(output),
                    soap_action_sha256=hashlib.sha256(encoded).hexdigest())
            if len(output) > MAX_CGI_OUTPUT_BYTES:
                raise RuntimeError("HNAP CGI output exceeded capability bound")
            del expected_sha
            return response_from_cgi(output), process.returncode

    def resolve_web_cgi_script(self, raw_path: str) -> str | None:
        """Resolve a `/<name>.cgi` URI to `/htdocs/web/<name>.cgi` when backed by cgibin."""
        script_path = raw_path.split("?", 1)[0]
        if not re.fullmatch(r"/[A-Za-z0-9_.-]+\.cgi", script_path):
            return None
        name = script_path.lstrip("/")
        if name in {".", ".."}:
            return None
        link_path = self.root / "htdocs" / "web" / name
        target_path = self.root / TARGET_REL
        try:
            if not (link_path.exists() or link_path.is_symlink()):
                return None
            if link_path.is_symlink():
                target_link = os.readlink(link_path)
                if not target_link.startswith("/"):
                    resolved = (link_path.parent / target_link).resolve()
                else:
                    resolved = (self.root / target_link.lstrip("/")).resolve()
            else:
                resolved = link_path.resolve()
            if resolved != target_path.resolve():
                return None
        except OSError:
            return None
        return "/htdocs/web/" + name

    def run_web_cgi(self, request_method: str, raw_path: str, *,
                    body: bytes = b"",
                    content_type: str = "",
                    http_host: str = "192.168.0.1",
                    http_cookie: str = "",
                    http_referer: str = "") -> tuple[bytes, int]:
        """Execute a symlinked `/htdocs/web/*.cgi` handler invoking `htdocs/cgibin`."""
        import hashlib

        dispatch_target = self.resolve_web_cgi_script(raw_path)
        if dispatch_target is None:
            raise ValueError("Unsupported CGI target path")
        if request_method not in {"GET", "HEAD", "POST"}:
            raise ValueError("Unsupported HTTP method for web CGI")
        if len(body) > MAX_XML_BODY_BYTES:
            raise ValueError("CGI request body exceeds the protocol bound")
        script_name, _, query_string = raw_path.partition("?")
        environment = self.env | web_cgi_environment(
            request_method, script_name, query_string=query_string,
            content_type=content_type, content_length=len(body),
            http_host=http_host, http_cookie=http_cookie,
            http_referer=http_referer)
        action_digest = hashlib.sha256(raw_path.encode("ascii", "replace")).hexdigest()
        with self.request_lock:
            stderr_path = self.out / f"cgi-{len(self.processes):04d}.stderr"
            log_handle = stderr_path.open("wb")
            fault_descriptor, fault_name = tempfile.mkstemp(
                prefix="cgibin-", suffix=".qemu.log", dir=self.runtime / "log")
            os.close(fault_descriptor)
            fault_log = Path(fault_name)
            guest_fault_log = f"/tmp/log/{fault_log.name}"
            ranges = ",".join(
                f"0x{mapping['guest_vaddr']:x}.."
                f"0x{mapping['guest_vaddr'] + mapping['filesz'] - 1:x}"
                for mapping in self._mappings
                if mapping["filesz"] and mapping["flags"] & 1)
            prefix = list(self.prefix)
            qemu_index = prefix.index("-q") + 1
            prefix[qemu_index] += (
                f" -d cpu -dfilter {ranges} -D {guest_fault_log}")
            argv = prefix + [dispatch_target]
            try:
                process = subprocess.Popen(
                    argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=log_handle, env=environment,
                    start_new_session=True, cwd="/")
            finally:
                log_handle.close()
            self.processes.append(process)
            self.current_process = process
            timed_out = False
            try:
                output, _ = process.communicate(
                    input=body, timeout=CGI_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                output, _ = process.communicate()
            finally:
                self.current_process = None
            exit_record = self._record_exit(
                process, process.returncode,
                soap_action_sha=action_digest,
                stderr_path=stderr_path,
                fault_log=fault_log)
            if exit_record is None or exit_record.get("debug_context") is None:
                fault_log.unlink(missing_ok=True)
            if timed_out:
                raise TimeoutError("Web CGI target timed out")
            if process.returncode != 0 and not output:
                raise RuntimeError(
                    f"Web CGI target exited with {process.returncode}")
            if len(output) > MAX_CGI_OUTPUT_BYTES:
                raise RuntimeError("Web CGI output exceeded capability bound")
            return response_from_cgi(output, method=request_method), process.returncode

    def replace(self, source: Path) -> None:
        """Replace the managed target from the supplied source file."""
        source = Path(source)
        data = source.read_bytes()
        try:
            executable_mappings_from_bytes(data)
        except RuntimeError as exc:
            raise ValueError(
                "Replacement must be a valid ELF32 big-endian MIPS image") from exc
        # A per-request CGI invocation keeps the old inode after an atomic
        # replacement, while the next invocation opens the new file.  Do not
        # wait behind request_lock: a timed-out HTTP client can leave one CGI
        # call draining for its full bounded lifetime and block rollback.
        with self.target_lock:
            program = self.root / TARGET_REL
            before = sha(program)
            temporary = program.with_suffix(".replacement")
            temporary.write_bytes(data)
            temporary.chmod(0o755)
            os.replace(temporary, program)
            self.event("replace", before_sha256=before, after_sha256=sha(program))

    def restart(self) -> None:
        """A per-request CGI has no resident service; mutation clears state."""
        with self.target_lock:
            self.launch_sequence += 1
            self.event("restart", lifecycle=PER_REQUEST_CGI,
                       launch_sequence=self.launch_sequence)

    def authorize_mutation(self, transaction: str | None):
        """Check transaction ownership before changing session state."""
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
            raise RuntimeError(
                "Session lock is held but its owner record is invalid") from exc
        if not isinstance(owner, dict) or transaction != owner.get("id"):
            raise RuntimeError(
                "Session is owned by a repair transaction; mutation refused")
        return None

    def _start_runtime_services(self) -> None:
        """Start the vendor XMLDB service needed by HNAP PHP templates."""
        sign_path = self.root / "etc/config/image_sign"
        dbload_path = self.root / "etc/scripts/dbload.sh"
        if not sign_path.is_file() or not dbload_path.is_file():
            raise RuntimeError("CGI runtime requires image_sign and dbload")

        socket_path = self.runtime / "run/xmldb_sock"
        try:
            socket_path.unlink()
        except FileNotFoundError:
            pass

        xmldb_log = self.out / "xmldb.log"
        with xmldb_log.open("wb") as log_handle:
            process = subprocess.Popen(
                self.prefix + [
                    XMLDB_TARGET, "-d", "-n", sign_path.read_text(
                        encoding="ascii").strip(), "-t"],
                stdout=log_handle, stderr=log_handle, env=self.env,
                start_new_session=True, cwd="/")
        self.processes.append(process)

        deadline = time.monotonic() + 10.0
        while not socket_path.is_socket():
            if process.poll() is not None:
                raise RuntimeError("XMLDB service exited during startup")
            if time.monotonic() >= deadline:
                process.kill()
                raise RuntimeError("XMLDB service socket was not ready")
            time.sleep(0.1)

        dbload_log = self.out / "dbload.log"
        with dbload_log.open("wb") as log_handle:
            try:
                result = subprocess.run(
                    self.prefix + ["/bin/sh", "/etc/scripts/dbload.sh"],
                    stdout=log_handle, stderr=log_handle, env=self.env,
                    timeout=30.0, check=False, cwd="/")
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError("XMLDB default data load timed out") from exc
        if result.returncode != 0:
            raise RuntimeError(
                f"XMLDB default data load exited with {result.returncode}")
        self.event("runtime_services_ready", xmldb_pid=process.pid)

    def start(self) -> None:
        """Initialize the session and publish its readiness state."""
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        self._start_runtime_services()
        supervisor = self

        class HnapHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle_web_cgi(self, method: str, body: bytes) -> None:
                output, _ = supervisor.run_web_cgi(
                    method, self.path, body=body,
                    content_type=self.headers.get("Content-Type", ""),
                    http_host=self.headers.get("Host", "192.168.0.1"),
                    http_cookie=self.headers.get("Cookie", ""),
                    http_referer=self.headers.get("Referer", ""))
                self.wfile.write(output)
                self.close_connection = True

            def do_GET(self) -> None:  # noqa: N802 - stdlib API
                try:
                    if supervisor.resolve_web_cgi_script(self.path) is None:
                        self.send_error(404)
                        return
                    self._handle_web_cgi("GET", b"")
                except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
                    supervisor.event(
                        "http_request_failed",
                        error_type=type(exc).__name__)
                    self.close_connection = True

            def do_HEAD(self) -> None:  # noqa: N802 - stdlib API
                try:
                    if supervisor.resolve_web_cgi_script(self.path) is None:
                        self.send_error(404)
                        return
                    self._handle_web_cgi("HEAD", b"")
                except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
                    supervisor.event(
                        "http_request_failed",
                        error_type=type(exc).__name__)
                    self.close_connection = True

            def do_POST(self) -> None:  # noqa: N802 - stdlib API
                try:
                    if self.path == HNAP_PATH:
                        action = self.headers.get("SOAPAction", "")
                        content_length = self.headers.get("Content-Length")
                        if (self.headers.get("Content-Type", "").split(";", 1)[0]
                                != "text/xml" or content_length is None
                                or not content_length.isdigit()
                                or int(content_length) > MAX_XML_BODY_BYTES):
                            self.send_error(400)
                            return
                        body = self.rfile.read(int(content_length))
                        if len(body) != int(content_length):
                            self.send_error(400)
                            return
                        output, _ = supervisor.run_cgi(
                            "POST", action, body=body,
                            http_host=self.headers.get("Host", "192.168.0.1"))
                        self.wfile.write(output)
                        self.close_connection = True
                        return
                    if supervisor.resolve_web_cgi_script(self.path) is None:
                        self.send_error(404)
                        return
                    content_length = self.headers.get("Content-Length", "0")
                    if (not content_length.isdigit()
                            or int(content_length) > MAX_XML_BODY_BYTES):
                        self.send_error(400)
                        return
                    length = int(content_length)
                    body = self.rfile.read(length) if length else b""
                    if len(body) != length:
                        self.send_error(400)
                        return
                    self._handle_web_cgi("POST", body)
                except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
                    supervisor.event(
                        "http_request_failed",
                        error_type=type(exc).__name__)
                    self.close_connection = True

            def log_message(self, fmt: str, *args) -> None:
                return

        self.http_server = ThreadingHTTPServer(("127.0.0.1", 80), HnapHandler)
        threading.Thread(target=self.http_server.serve_forever,
                         kwargs={"poll_interval": 0.2}, daemon=True).start()
        remove_socket_path(self.out / "http.sock")
        self.tunnel = isolated_http_tunnel(self.out / "http.sock")
        self.event("session_ready", target_pid=0,
                   target_lifecycle=PER_REQUEST_CGI,
                   transport_protocol="framed-v1")

    def serve(self) -> None:
        """Handle control requests until the session shuts down."""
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
                threading.Thread(
                    target=self._serve_admin_connection, args=(conn,),
                    daemon=True).start()
        self.close()

    def _serve_admin_connection(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10)
            raw = bytearray()
            while b"\n" not in raw and len(raw) <= 8192:
                block = conn.recv(1024)
                if not block:
                    break
                raw.extend(block)
            mutation_guard = None
            try:
                if len(raw) > 8192:
                    raise ValueError("oversized request")
                request = json.loads(raw.split(b"\n", 1)[0])
                command = request.get("command")
                if command in {"replace", "restart", "stop"}:
                    mutation_guard = self.authorize_mutation(
                        request.get("transaction"))
                if command == "status":
                    reply = {"ok": True, "adapter": CGI_ADAPTER,
                             "transport_protocol": "framed-v1",
                             "target": self.public_target()}
                elif command == "restart":
                    self.restart()
                    reply = {"ok": True, "target": self.public_target()}
                elif command == "replace":
                    self.replace(Path(request["source"]))
                    reply = {"ok": True, "target": self.public_target()}
                elif command == "stop":
                    self.stop_requested = True
                    reply = {"ok": True}
                else:
                    raise ValueError(f"unknown command: {command}")
            except (OSError, RuntimeError, ValueError, TypeError, LookupError,
                    AttributeError, OverflowError, subprocess.SubprocessError) as exc:
                reply = {"ok": False, "error": str(exc)}
            finally:
                if mutation_guard is not None:
                    os.close(mutation_guard)
            try:
                conn.sendall(json.dumps(reply).encode("ascii") + b"\n")
            except OSError:
                pass

    def close(self) -> None:
        """Release the supervisor’s session resources."""
        if getattr(self, "_closed", False):
            return
        self._closed = True
        self.stop_requested = True
        if self.http_server is not None:
            self.http_server.shutdown()
            self.http_server.server_close()
        if self.tunnel is not None:
            self.tunnel.close()
        process = getattr(self, "current_process", None)
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        self.report["original_unchanged"] = all(
            sha(self.root / rel) == digest
            for rel, digest in self.original_sha.items())
        (self.out / "report.json").write_text(
            json.dumps(self.report, indent=2), encoding="utf-8")
        for socket_path in (self.out / "http.sock", self.out / "admin.sock"):
            try:
                remove_socket_path(socket_path)
            except RuntimeError as exc:
                self.event("socket_cleanup_refused", path=str(socket_path),
                           error=str(exc))


def main() -> None:
    """Run the supervisor from its command-line configuration."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--trace", action="store_true")
    args = parser.parse_args()
    supervisor = GoRtAc750Supervisor(
        Path(args.rootfs), Path(args.session), trace=args.trace)
    try:
        supervisor.serve()
    finally:
        supervisor.close()


if __name__ == "__main__":
    main()
