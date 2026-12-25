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
from typing import BinaryIO

from .boot_plan_extensions import filter_writable_target_read_only_paths, stage_init_mnt_copy
from .csman_shim import compile_csman_shim
from .env_synthesis import graft_readonly_base_rootfs
from .nor_shim import compile_nor_shim, ensure_nor_backing_files, seed_tinydb_runtime
from .daemon_config import (fastcgi_subpath_routing, lighttpd_config,
                            lighttpd_vendor_config, mathopd_server_blocks,
                            resolve_guest_file)
_mathopd_server_blocks = mathopd_server_blocks
from .daemon_toolchain import (compile_ipv6_disable_shim,
                               compile_nvram_shim as compile_nvram_shim_source,
                               compile_ppp_shim,
                               compile_runtime_nvram_wrapper,
                               compile_sched_shim)

from repair_tool.firmware.profiles.vendor_service import run_vendor_service_chain

from repair_tool.firmware.session.http_tunnel import isolated_http_tunnel
from repair_tool.firmware.session.processes import (
    copy_tree,
    descendant_pids,
    listener_pids,
    process_start_id,
    remove_socket_path,
    sha,
)
from repair_tool.arch.platforms import platform
from repair_tool.firmware.generic_protocols import (
    RTSP_ASCII_PORT554,
    UDP_SNMP_V2C_GET_PORT161,
    UDP_SNMP_V2C_GET_PORT161_DRIVER,
)
from repair_tool.firmware.runtimes.native_proot_mips32be.loader import (
    executable_mappings,
    executable_mappings_from_bytes,
)

READY_TIMEOUT_SECONDS = 120.0
READINESS_HTTP_INTERVAL_SECONDS = 1.0
# Vendor modules may invoke slow external NVRAM helpers while handling the
# first request.  Two seconds was shorter than a real DAP-1620 boot under
# WSL/QEMU even though the service had bound port 80 and would return HTTP 200.
READY_HTTP_TIMEOUT_SECONDS = 5.0
TARGET_SERVICE_NAME = "generic-resident-http-daemon"
DEFAULT_FAULT_DEBUG_PORT = 12345
RUNTIME_PROBE_GATE_GUEST_PATH = "/tmp/.repair_runtime_probe_active"
from .daemon_runtime import (
    CLEANUP_KILL_SECONDS,
    CLEANUP_TERM_SECONDS,
    DEFAULT_QEMU_USER_DIR,
    FATAL_SIGNAL_NAMES,
    GDB_REGISTER_NAMES,
    GDBSTUB_CONNECT_POLL_SECONDS,
    GDBSTUB_CONNECT_TIMEOUT_SECONDS,
    NVRAM_SHIM_SOURCE,
    QEMU_GPR_LINE_PATTERN,
    QEMU_PC_PATTERN,
    QEMU_REGISTER_PATTERN,
    QEMU_TARGET_SIGNAL,
    READY_POLL_SECONDS,
    UNALIGNED_PROBE_SOURCE,
    DaemonRuntimeMixin,
    SpawnedProcess,
    TargetStartError,
    compile_unaligned_probe,
    decode_gdb_packet,
    encode_gdb_packet,
    gdb_checksum,
    parse_gdb_registers,
    parse_gdb_stop,
    probe_unaligned_emulation,
    qemu_user_candidates,
    resolve_qemu_user_dir,
)
_SpawnedProcess = SpawnedProcess
_gdb_checksum = gdb_checksum
_encode_gdb_packet = encode_gdb_packet
_decode_gdb_packet = decode_gdb_packet
_parse_gdb_stop = parse_gdb_stop
_parse_gdb_registers = parse_gdb_registers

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
    return compile_nvram_shim_source(architecture, output, NVRAM_SHIM_SOURCE)


import sys


class GenericDaemonSupervisor(DaemonRuntimeMixin):
    # Session-wide handles that lifecycle methods read before ``__init__``
    # has run in tests that build a bare instance with ``object.__new__``.
    """Own the target process and the session control interface."""
    tunnel = None
    stop_requested = False
    working_directory = None
    cgi_lifecycle = False
    cgi_target = ""
    cgi_aliases: tuple[str, ...] = ()
    prestart_args: dict[str, list[str]] = {}
    vendor_service = None
    _RPC = {
        "status": "_rpc_status",
        "restart": "_rpc_restart",
        "restart_debug": "_rpc_restart_debug",
        "replace": "_rpc_replace",
        "stop": "_rpc_stop",
    }

    @classmethod
    def _daemon_attr(cls, name: str, default):
        """Resolve a possibly monkeypatched symbol from the supervisor module."""
        module = sys.modules.get(cls.__module__)
        return getattr(module, name, default) if module is not None else default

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
        self.protocol = str(self.profile.get("protocol", ""))
        self.transport = (
            "udp"
            if (config.get("transport") == "udp" or self.protocol.startswith("udp-"))
            else "tcp"
        )
        self.readiness_path = str(config.get("readiness_path", "/"))
        self.readiness_statuses = set(config.get("readiness_statuses", (200,)))
        self.prestart, self.prestart_skipped_for_shim = (
            self._effective_prestarts(config))
        raw_prestart_args = config.get("prestart_args") or {}
        self.prestart_args = (
            {str(k): [str(x) for x in v]
             for k, v in raw_prestart_args.items()
             if isinstance(k, str) and isinstance(v, list)}
            if isinstance(raw_prestart_args, dict) else {})
        self.read_only_paths = filter_writable_target_read_only_paths(
            [str(item) for item in config.get("read_only_paths", ())],
            self.target_rel,
            self.process_rel,
            str(config.get("cgi_target") or ""),
        )
        self.vendor_service = self._parse_vendor_service(
            config.get("vendor_service"))
        self.root = self.out / "rootfs"
        self.runtime = self.out / "runtime"
        copy_tree(Path(rootfs), self.root)
        graft_src = config.get("base_rootfs") or self.profile.get("base_rootfs")
        self._graft_result: dict | None = None
        if isinstance(graft_src, str) and graft_src.strip():
            self._graft_result = graft_readonly_base_rootfs(self.root, Path(graft_src))
        stage_init_mnt_copy(self.root)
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
        if (self.root / "tmp").is_dir() and not (self.root / "tmp").is_symlink():
            shutil.copytree(self.root / "tmp", self.runtime,
                            symlinks=True, dirs_exist_ok=True)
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
        # ``fastcgi.server`` with ``bin-path`` keeps a resident worker pool
        # that lighttpd spawns once and reuses across requests.  Replacing the
        # on-disk binary does not change the running workers (DIR-1960: every
        # probe replay executed the baseline bytes and never produced a
        # marker).  Such a target needs the daemon restarted on every phase
        # boundary so lighttpd respawns the worker from the current bytes.
        lighttpd_conf = self.runtime / "lighttpd.conf"
        self.cgi_fastcgi_resident = bool(
            self.cgi_lifecycle
            and self._lighttpd_uses_fastcgi_binpath(lighttpd_conf))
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
        # Per-instance evidence windows.  These used to exist only as
        # class-level defaults, so ``self._cgi_exit_sequence += 1`` read a
        # shared counter before creating the instance attribute.
        self._cgi_log_signal_offset = 0
        self._cgi_exit_sequence = 0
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
        self._minissdpd_sock: socket.socket | None = None
        self._minissdpd_sock_path: Path | None = None
        self.read_only_mounted = False
        self.report = {
            "session": str(self.out),
            "adapter": "generic-resident-http-daemon",
            "profile": self.profile.get("profile_name"),
            "target_rel": self.target_rel,
            "process_target_rel": self.process_rel,
            "guest_path_bindings": {"/tmp": str(self.runtime)},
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
        if self._graft_result is not None:
            self.event("base_rootfs_grafted", **self._graft_result)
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
        library_path = config.get("library_path")
        if isinstance(library_path, list) and library_path:
            joined_libs = ":".join(str(item) for item in library_path if item)
            if joined_libs:
                self.env["LD_LIBRARY_PATH"] = joined_libs
                self.env["QEMU_SET_ENV"] = f"LD_LIBRARY_PATH={joined_libs}"
        if config.get("nvram_shim"):
            shim = self.runtime / "librepair-nvram.so"
            if not compile_nvram_shim(self.profile.get("architecture"), shim):
                raise RuntimeError("Cannot compile the guest NVRAM shim")
            guest_lib_dir = self.root / "lib"
            guest_shim = guest_lib_dir / "librepair-nvram.so"
            guest_lib_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(shim, guest_shim)
            existing = self.env.get("QEMU_SET_ENV", "")
            self.env["QEMU_SET_ENV"] = (
                (existing + "," if existing else "")
                + "LD_PRELOAD=/lib/librepair-nvram.so,Debug_Trace_Level=99"
            )
            nvramd_pid = self.root / "var/run/nvramd.pid"
            nvramd_pid.parent.mkdir(parents=True, exist_ok=True)
            nvramd_pid.write_text("1\n", encoding="utf-8")
        if config.get("csman_shim"):
            c_shim = self.runtime / "librepair-csman.so"
            if not compile_csman_shim(
                    self.profile.get("architecture"), self.root, c_shim):
                raise RuntimeError("Cannot compile the guest CSMan shim")
            self._install_preload_shim(c_shim, "librepair-csman.so")
        if config.get("sched_shim"):
            s_shim = self.runtime / "librepair-sched.so"
            if not compile_sched_shim(self.profile.get("architecture"), s_shim):
                raise RuntimeError("Cannot compile the guest sched shim")
            self._install_preload_shim(s_shim, "librepair-sched.so")
        self._nor_shim_enabled = bool(config.get("nor_shim"))
        if self._nor_shim_enabled:
            ensure_nor_backing_files(self.runtime)
            n_shim = self.runtime / "librepair-nor.so"
            if not compile_nor_shim(self.profile.get("architecture"), n_shim):
                raise RuntimeError("Cannot compile the guest NOR/TinyDB shim")
            self._install_preload_shim(n_shim, "librepair-nor.so")
        if config.get("ipv6_disable_shim"):
            v6_shim = self.runtime / "librepair-ipv6.so"
            if not compile_ipv6_disable_shim(self.profile.get("architecture"), v6_shim):
                raise RuntimeError("Cannot compile the guest IPv6 disable shim")
            self._install_preload_shim(v6_shim, "librepair-ipv6.so")
            self._start_minissdpd_stub()
        if config.get("ppp_shim"):
            p_shim = self.runtime / "librepair-ppp.so"
            if not compile_ppp_shim(self.profile.get("architecture"), p_shim):
                raise RuntimeError("Cannot compile the guest PPP shim")
            self._install_preload_shim(p_shim, "librepair-ppp.so")
            (self.root / "dev" / "pts").mkdir(parents=True, exist_ok=True)
            (self.root / "dev" / "ptmx").touch(exist_ok=True)
            pty_binds = ["-b", "/dev/ptmx:/dev/ptmx", "-b", "/dev/pts:/dev/pts"]
            if "-w" in self.prefix:
                idx = self.prefix.index("-w")
                self.prefix[idx:idx] = pty_binds
            else:
                self.prefix.extend(pty_binds)
        self.client_mode = bool(config.get("client_mode", False))

    def _install_preload_shim(self, shim_path: Path, lib_name: str) -> None:
        guest_lib_dir = self.root / "lib"
        guest_lib_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(shim_path, guest_lib_dir / lib_name)
        existing = self.env.get("QEMU_SET_ENV", "")
        if "LD_PRELOAD=" in existing:
            self.env["QEMU_SET_ENV"] = existing.replace(
                "LD_PRELOAD=", f"LD_PRELOAD=/lib/{lib_name}:", 1)
        else:
            self.env["QEMU_SET_ENV"] = (
                (existing + "," if existing else "")
                + f"LD_PRELOAD=/lib/{lib_name}"
            )

    def _start_minissdpd_stub(self) -> None:
        sock_path = Path(f"/tmp/repair-minissdpd-{os.getpid()}.sock")
        remove_socket_path(sock_path)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(4)
        self._minissdpd_sock = server
        self._minissdpd_sock_path = sock_path
        bind_args = ["-b", f"{sock_path}:/var/run/minissdpd.sock"]
        if "-w" in self.prefix:
            idx = self.prefix.index("-w")
            self.prefix[idx:idx] = bind_args
        else:
            self.prefix.extend(bind_args)

        def _serve_stub() -> None:
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    break
                with conn:
                    while True:
                        try:
                            if not conn.recv(4096):
                                break
                        except OSError:
                            break

        threading.Thread(target=_serve_stub, name="minissdpd-stub",
                         daemon=True).start()

    def event(self, name: str, **details) -> None:
        """Append a timestamped event to the session report."""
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

    @staticmethod
    def _lighttpd_uses_fastcgi_binpath(path: Path) -> bool:
        """Whether the session lighttpd config spawns resident FastCGI
        workers (``fastcgi.server`` with ``bin-path``)."""
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        return re.search(r'"bin-path"\s*=>', text) is not None

    def _lighttpd_config(self, runtime_config) -> str:
        return lighttpd_config(self, runtime_config)

    @staticmethod
    def _lighttpd_vendor_config(root: Path, runtime_config: dict) -> str:
        return lighttpd_vendor_config(
            root, runtime_config, route=GenericDaemonSupervisor._fastcgi_subpath_routing)

    @staticmethod
    def _fastcgi_subpath_routing(root: Path, text: str) -> str:
        return fastcgi_subpath_routing(
            root, text, resolve_guest_file=resolve_guest_file)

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
        transport = getattr(self, "transport", "tcp")
        protocol = getattr(self, "protocol", "")
        for address in self._readiness_addresses():
            if transport == "udp":
                if protocol == UDP_SNMP_V2C_GET_PORT161:
                    payload = UDP_SNMP_V2C_GET_PORT161_DRIVER.encode_request({
                        "method": "GET",
                        "oids": ["1.3.6.1.2.1.1.1.0"],
                        "port": self.port,
                    })
                    try:
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                            udp.settimeout(READY_HTTP_TIMEOUT_SECONDS)
                            udp.sendto(payload, (address, self.port))
                            reply, _ = udp.recvfrom(4096)
                            if reply[:1] == b"\x30":
                                return True
                    except OSError:
                        continue
                elif self._listener_exists():
                    return True
                continue
            if protocol == RTSP_ASCII_PORT554:
                rtsp_target = "*" if self.readiness_path in ("", "/") else self.readiness_path
                request = (
                    f"OPTIONS {rtsp_target} RTSP/1.0\r\n"
                    "CSeq: 1\r\n\r\n"
                ).encode("ascii")
                try:
                    with socket.create_connection((address, self.port),
                                                  timeout=READY_HTTP_TIMEOUT_SECONDS) as stream:
                        stream.settimeout(READY_HTTP_TIMEOUT_SECONDS)
                        stream.sendall(request)
                        status = stream.recv(128)
                        if not status or not status.startswith(b"RTSP/"):
                            continue
                        code = int(status.split(b" ", 2)[1])
                        if code in (self.readiness_statuses | {200, 401, 403, 404}):
                            return True
                except (OSError, ValueError, IndexError):
                    continue
                continue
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
        """Check the isolated namespace TCP/UDP table without resolving fd owners."""
        port = f"{self.port:04X}"
        transport = getattr(self, "transport", "tcp")
        if transport == "udp":
            tables = (Path("/proc/net/udp"), Path("/proc/net/udp6"))
            state_code = "07"
        else:
            tables = (Path("/proc/net/tcp"), Path("/proc/net/tcp6"))
            state_code = "0A"
        for table in tables:
            try:
                lines = table.read_text().splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                fields = line.split()
                if (len(fields) >= 4 and fields[3] == state_code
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
            fault_log_ref = self.target.get("fault_log")
            if qemu_target_signal is None and fault_log_ref:
                fault_log_path = Path(fault_log_ref)
                if not fault_log_path.is_absolute():
                    fault_log_path = self.out / fault_log_path
                attempts = 3 if not self.target.get("intentional_stop") else 1
                for attempt in range(attempts):
                    try:
                        signals = QEMU_TARGET_SIGNAL.findall(
                            fault_log_path.read_bytes())
                        if signals:
                            qemu_target_signal = int(signals[-1])
                            break
                    except (OSError, ValueError):
                        pass
                    if attempt + 1 < attempts:
                        time.sleep(0.05)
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
        """Stop the previous target and start the configured service for this session."""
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
        if getattr(self, "_nor_shim_enabled", False):
            nor_seed = seed_tinydb_runtime(self.root, self.runtime, self.prefix, self.env)
            if nor_seed is not None:
                self.event("nor_tinydb_seeded", **nor_seed)
        self._run_vendor_service_chain()
        if (getattr(self, "vendor_service", None) is None
                and os.getpid() == 1
                and any(arg in ("-f", "--config")
                        for arg in getattr(self, "argv", ()))):
            self._bind_vendor_interfaces(self.argv)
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
        start_time = time.monotonic()
        deadline = start_time + READY_TIMEOUT_SECONDS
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
            now = time.monotonic()
            if getattr(self, "client_mode", False):
                listener = now >= start_time + 0.5
                http_ready = listener
            else:
                listener = self._listener_exists()
                http_ready = False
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


    def public_target(self) -> dict | None:
        """Return the externally visible target identity when it is available."""
        if self.target is None or self.process is None or self.process.poll() is not None:
            return None
        if (process_start_id(self.process.pid)
                != self.target.get("process_start_id")
                or sha(self.root / self.process_rel) != self.target["process_sha256"]
                or sha(self.root / self.target_rel) != self.target["sha256"]
                or not 1 <= int(self.port) <= 65535):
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
                **({"fastcgi_respawn_required": True}
                   if getattr(self, "cgi_fastcgi_resident", False) else {}),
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
            "port_valid": 1 <= int(self.port) <= 65535,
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
        """Replace the managed target from the supplied source file."""
        source = Path(source)
        data = source.read_bytes()
        arch = platform(self.profile.get("architecture"))
        try:
            mappings, header = executable_mappings_from_bytes(data)
            if (isinstance(header, dict) and "machine" in header
                    and header["machine"] != arch.elf_machine_code):
                raise RuntimeError(f"unexpected ELF machine {header['machine']}")
        except RuntimeError as exc:
            raise ValueError(
                f"Replacement must be a valid {arch.elf_class} "
                f"{arch.endianness}-endian {arch.elf_machine} image") from exc
        program = self.root / self.target_rel
        before = sha(program)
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
            if getattr(self, "cgi_fastcgi_resident", False):
                # lighttpd keeps FastCGI ``bin-path`` workers resident, so an
                # atomic swap never reaches a running worker.  Fold the exits
                # of the old bytes, then respawn the daemon so lighttpd
                # re-execs the worker from the new bytes.  ``start_target``
                # re-registers the on-disk identity afterwards.
                self._collect_cgi_exits()
                self._collect_cgi_log_signals()
                self.stop_target()
                self.start_target()
                self.event("replace", target_rel=self.target_rel,
                           lifecycle="per-request-cgi",
                           fastcgi_respawn=True,
                           before_sha256=before, after_sha256=sha(program))
                return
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
        """Refresh the managed target process and its recorded identity."""
        if self.cgi_lifecycle:
            if getattr(self, "cgi_fastcgi_resident", False):
                # FastCGI workers outlive the on-disk replacement; fold
                # their exits first so the last crash stays in the ledger,
                # then restart the daemon so lighttpd respawns the worker
                # from the current bytes.  The CGI identity is preserved in
                # the event so the controller still treats this as a
                # per-request target.
                self._collect_cgi_exits()
                self._collect_cgi_log_signals()
                self.stop_target()
                self.start_target()
                self.event("restart", lifecycle="per-request-cgi",
                           fastcgi_respawn=True,
                           resident_pid=(self.target or {}).get("pid"),
                           launch_sequence=self.launch_sequence)
                return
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
        self._refresh_cgi_fault_debug()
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

    @staticmethod
    def _signal_pids(pids: set[int], signum: int) -> None:
        """Signal each valid process ID safely, ignoring already-exited PIDs."""
        self_pid = os.getpid()
        for pid in pids:
            if not pid or pid <= 1 or pid == self_pid:
                continue
            try:
                os.kill(pid, signum)
            except (ProcessLookupError, PermissionError):
                pass

    @staticmethod
    def _reap_zombies() -> None:
        """Reap any daemonized child zombies adopted by PID 1 without blocking."""
        if os.getpid() != 1:
            return
        while True:
            try:
                reaped, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if reaped <= 0:
                break

    def stop_target(self) -> None:
        """Stop the target process and release its associated resources."""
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
        descendants = descendant_pids(process.pid)
        try:
            if process.poll() is None:
                self._signal_process_group(process, signal.SIGTERM)
                self._signal_pids(descendants, signal.SIGTERM)
                try:
                    process.wait(timeout=CLEANUP_TERM_SECONDS)
                except subprocess.TimeoutExpired:
                    descendants.update(descendant_pids(process.pid))
                    self._signal_process_group(process, signal.SIGKILL)
                    self._signal_pids(descendants, signal.SIGKILL)
                    process.wait(timeout=CLEANUP_KILL_SECONDS)
                else:
                    # PRoot can exit before its QEMU child has consumed the
                    # group signal. A short follow-up group kill closes that
                    # race without touching the caller's process group.
                    time.sleep(0.05)
                    descendants.update(descendant_pids(process.pid))
                    self._signal_process_group(process, signal.SIGKILL)
                    self._signal_pids(descendants, signal.SIGKILL)
            else:
                self._signal_pids(descendants, signal.SIGKILL)
            transport = getattr(self, "transport", "tcp")
            orphans = {pid for pid in listener_pids(self.port, transport=transport)
                       if pid > 1 and pid != os.getpid()}
            if orphans:
                self._signal_pids(orphans, signal.SIGTERM)
                time.sleep(0.05)
                self._signal_pids(orphans, signal.SIGKILL)
                deadline = time.monotonic() + 1.0
                while self._listener_exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
            self._reap_zombies()
        finally:
            if process.poll() is not None and self.target is not None:
                self._record_exit(process.returncode)
            self.process = None
            self.target = None

    def start(self) -> None:
        """Initialize the session and publish its readiness state."""
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        if self.profile.get("supervisor_config", {}).get("csman_shim"):
            subprocess.run(["ip", "addr", "add", "192.168.0.1/24", "dev", "lo"],
                           check=False, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        if self.profile.get("supervisor_config", {}).get("ipv6_disable_shim"):
            for ip_cmd in (
                ["ip", "-6", "addr", "add", "fd00::1/64", "dev", "lo"],
                ["ip", "-6", "route", "add", "ff02::/16", "dev", "lo"],
                ["ip", "link", "add", "dummy0", "type", "dummy"],
                ["ip", "addr", "add", "192.168.0.1/24", "dev", "dummy0"],
                ["ip", "-6", "addr", "add", "fd00:1::1/64", "dev", "dummy0"],
                ["ip", "link", "set", "dummy0", "up"],
            ):
                subprocess.run(ip_cmd, check=False,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        self.start_target()
        self.event("session_ready", target_pid=self.target["pid"],
                   transport_protocol="raw", port=self.port)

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
            raise RuntimeError("Session lock owner is invalid") from exc
        if not isinstance(owner, dict) or transaction != owner.get("id"):
            raise RuntimeError("Session is owned by another repair transaction")
        return None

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
                self._serve_connection(conn)
        self.close()

    def _rpc_status(self, request: dict) -> dict:
        return {"ok": True, "adapter": "generic-resident-http-daemon",
                "transport_protocol": "raw", "target": self.public_target()}

    def _rpc_restart(self, request: dict) -> dict:
        self.restart()
        return {"ok": True, "target": self.public_target()}

    def _rpc_restart_debug(self, request: dict) -> dict:
        self.restart_debug(fault_debug=request["fault_debug"],
                           fault_debug_port=request["fault_debug_port"])
        identity = self.target_identity()
        if not identity["valid"]:
            raise RuntimeError("Diagnostic target identity is invalid")
        return {"ok": True, "target": identity["target"]}

    def _rpc_replace(self, request: dict) -> dict:
        self.replace(Path(request["source"]))
        expected_sha = sha(Path(request["source"]))
        identity = self.target_identity()
        if identity["valid"]:
            return {"ok": True, "target": identity["target"]}
        return {
            "ok": False,
            "error": "Replacement target identity is invalid",
            "failure": {
                "kind": "target_identity_invalid",
                "phase": "replace_target",
                "expected_sha256": expected_sha,
                "checks": identity["checks"],
                "last_target_exits": identity["last_target_exits"],
            },
        }

    def _rpc_stop(self, request: dict) -> dict:
        self.stop_requested = True
        return {"ok": True}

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
                handler = self._RPC.get(command)
                if handler is None:
                    raise ValueError(f"unknown command: {command}")
                reply = getattr(self, handler)(request)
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
        """Release the supervisor’s session resources."""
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
        if getattr(self, "_minissdpd_sock", None) is not None:
            try:
                self._minissdpd_sock.close()
            except OSError:
                pass
            self._minissdpd_sock = None
        if getattr(self, "_minissdpd_sock_path", None) is not None:
            remove_socket_path(self._minissdpd_sock_path)
            self._minissdpd_sock_path = None


def main() -> None:
    """Run the supervisor from its command-line configuration."""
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
