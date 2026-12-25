"""Read-only inference of a generic firmware boot plan.

The result is a proposal for humans and tooling, never an authorization to run
an unknown device. A plan is promoted only after a closed profile binds it to
a verified runtime, architecture and protocol.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath

from ...arch.platforms import (ARCHITECTURE_PLATFORMS, ELF_MACHINE_NAMES,
                               classify_elf_identity)
from ...storage import sha as _sha256
from .boot_plan_extensions import (
    csman_httpd_launch_evidence,
    expand_lighttpd_config_text,
    filter_writable_target_read_only_paths,
    find_lighttpd_module_dir,
    lighttpd_extra_runtime_dirs,
    lighttpd_static_readiness_path,
    mini_httpd_cgi_map,
    mini_httpd_launch_evidence,
    missing_lighttpd_cgi_symlinks,
    pfrm_lighttpd_launch_evidence,
    resolve_lighttpd_cgi_paths,
    rgdb_mathopd_cgi_map,
    rgdb_mathopd_launch_evidence,
)
from .boot_plan_rules import (
    CONFIG_RULES,
    HTTPD_INI_CANDIDATES,
    HTTPD_USAGE,
    INIT_CANDIDATES,
    INIT_DIRECTORIES,
    LIGHTTPD_MODULE_DIR,
    MAX_SERVICE_SCRIPT_BYTES,
    PRESTART_RULES,
    SERVICE_SCRIPT_DIRECTORIES,
    TARGET_RULES,
    THHTTPD_FOREGROUND_USAGE,
    TargetRule,
    config_directives,
    daemon_config_template,
    flatten_php_string,
    init_runtime_dirs,
    l2tpd_launch_evidence,
    linked_cgi_targets,
    miniupnpd_launch_evidence,
    nmbd_launch_evidence,
    owned_rootfs_directory,
    php_string_assignments,
    pppd_l2tp_launch_evidence,
    regular_rootfs_file,
    rootfs_directory,
    rtsp_launch_evidence,
    safe_relative_path,
    service_script_launches,
    snmpd_launch_evidence,
    substitute_placeholders,
    thttpd_config_from_template,
    udhcpd_launch_evidence,
    vendor_prerequisites,
    vendor_runtime_seed,
    vendor_service_chain,
)
BOOT_PLAN_SCHEMA = "candidate-boot-plan-v1"
MAX_HINTS = 16
MAX_INIT_FILES = 256
MAX_INIT_FILE_BYTES = 256 * 1024

_HTTPD_INI_CANDIDATES = HTTPD_INI_CANDIDATES
_HTTPD_USAGE = HTTPD_USAGE
_TARGET_RULES = TARGET_RULES
_INIT_CANDIDATES = INIT_CANDIDATES
_INIT_DIRECTORIES = INIT_DIRECTORIES
_CONFIG_RULES = CONFIG_RULES
_LIGHTTPD_MODULE_DIR = LIGHTTPD_MODULE_DIR
_PRESTART_RULES = PRESTART_RULES
_SERVICE_SCRIPT_DIRECTORIES = SERVICE_SCRIPT_DIRECTORIES
_MAX_SERVICE_SCRIPT_BYTES = MAX_SERVICE_SCRIPT_BYTES
_THHTTPD_FOREGROUND_USAGE = THHTTPD_FOREGROUND_USAGE
_safe_relative = safe_relative_path
_regular_file = regular_rootfs_file
_directory = rootfs_directory
_owned_directory = owned_rootfs_directory
_flatten_php_string = flatten_php_string
_substitute_placeholders = substitute_placeholders
_php_string_assignments = php_string_assignments
_service_script_launches = service_script_launches
_daemon_config_template = daemon_config_template
_config_directives = config_directives
_thttpd_config_from_template = thttpd_config_from_template
_vendor_prerequisites = vendor_prerequisites
_vendor_runtime_seed = vendor_runtime_seed
_vendor_service_chain = vendor_service_chain
_linked_cgi_targets = linked_cgi_targets
_init_runtime_dirs = init_runtime_dirs


def _elf_identity(path: Path) -> dict:
    try:
        with path.open("rb") as stream:
            header = stream.read(64)
    except OSError as exc:
        return {"valid": False, "reason": f"cannot read ELF header: {exc}"}
    if len(header) < 52 or header[:4] != b"\x7fELF":
        return {"valid": False, "reason": "target is not a readable ELF image"}
    elf_class = {1: "ELF32", 2: "ELF64"}.get(header[4])
    endianness = {1: "little", 2: "big"}.get(header[5])
    if elf_class is None or endianness is None:
        return {"valid": False, "reason": "target has an unsupported ELF identity encoding"}
    byte_order = "big" if endianness == "big" else "little"
    machine_code = int.from_bytes(header[18:20], byte_order)
    machine = ELF_MACHINE_NAMES.get(machine_code, str(machine_code))
    flags_offset = 36 if elf_class == "ELF32" else 48
    e_flags = int.from_bytes(header[flags_offset:flags_offset + 4], byte_order)
    classified = classify_elf_identity(
        elf_class=elf_class, endianness=endianness,
        machine_code=machine_code, e_flags=e_flags)
    candidate = classified["candidate"]
    abi = classified["abi"]
    if candidate is None and machine_code == 40 and elf_class == "ELF32":
        candidate = "arm32"
    elif candidate is None and machine_code == 183 and elf_class == "ELF64":
        candidate = "aarch64"
    result = {
        "valid": True,
        "class": elf_class,
        "endianness": endianness,
        "machine": machine,
        "machine_code": machine_code,
        "abi": abi,
        "candidate": candidate,
    }
    if machine_code == 8 and candidate is not None:
        result["e_flags"] = e_flags
    return result


def _init_evidence(rootfs: Path) -> tuple[list[dict], dict[str, list[str]]]:
    available: list[dict] = []
    references: dict[str, list[str]] = {}
    scanned = 0
    bytes_read = 0
    for relative in _INIT_CANDIDATES:
        path = _regular_file(rootfs, Path(relative))
        if path is not None:
            available.append({
                "path": relative,
                "kind": "known-init-path",
                "executable_bit": bool(path.stat().st_mode & stat.S_IXUSR),
            })
    for directory_name in _INIT_DIRECTORIES:
        directory = _owned_directory(rootfs, Path(directory_name))
        if directory is None:
            continue
        try:
            entries = sorted(directory.iterdir(), key=lambda item: item.name)
        except OSError:
            continue
        for entry in entries:
            if scanned >= MAX_INIT_FILES or bytes_read >= MAX_INIT_FILE_BYTES:
                return available, references
            relative = Path(directory_name) / entry.name
            path = _regular_file(rootfs, relative)
            if path is None or path.stat().st_size + bytes_read > MAX_INIT_FILE_BYTES:
                continue
            scanned += 1
            try:
                data = path.read_bytes()
            except OSError:
                continue
            bytes_read += len(data)
            available.append({
                "path": relative.as_posix(),
                "kind": "init-directory-entry",
                "executable_bit": bool(path.stat().st_mode & stat.S_IXUSR),
            })
            for rule in _TARGET_RULES:
                needle = rule.service.encode("ascii", "ignore")
                if needle and needle in data:
                    references.setdefault(rule.path, []).append(relative.as_posix())
    return available, references


def _target_candidate(rootfs: Path, relative: Path, source: str,
                      rule: TargetRule | None, init_refs: list[str],
                      declared_protocol: str | None = None,
                      cgi_map: dict[str, str] | None = None) -> dict | None:
    path = _regular_file(rootfs, relative)
    if path is None:
        return None
    identity = _elf_identity(path)
    if not identity["valid"]:
        return None
    if rule is not None and rule.service == "pppd_l2tp":
        try:
            binary_bytes = path.read_bytes()
        except OSError:
            return None
        if b"l2tp_peer" not in binary_bytes and b"module_l2tp_init" not in binary_bytes:
            return None
    reasons = [f"source: {source}"]
    confidence = 0.30 if source == "explicit-hint" else 0.22
    if rule is not None:
        reasons.append(f"common service path: {rule.path}")
        confidence = max(confidence, rule.confidence)
    if init_refs:
        reasons.append("referenced by init scripts: " + ", ".join(init_refs[:3]))
        confidence += 0.16
    if _owned_directory(rootfs, Path("www")) is not None:
        reasons.append("rootfs contains a www directory")
        confidence += 0.05
    try:
        info = path.stat()
        executable_bit = bool(info.st_mode & stat.S_IXUSR)
    except OSError:
        return None
    result = {
        "path": relative.as_posix(),
        "source": source,
        "service": rule.service if rule is not None else relative.stem,
        "protocol": (declared_protocol
                     if declared_protocol is not None
                     else (rule.protocol if rule is not None else None)),
        "sha256": _sha256(path),
        "size": info.st_size,
        "executable_bit": executable_bit,
        "architecture": identity,
        "confidence": round(min(confidence, 0.95), 2),
        "reasons": reasons,
        "init_references": init_refs,
        **_launch_evidence(rootfs, relative, rule),
    }
    served_by = (cgi_map or {}).get(relative.as_posix())
    if served_by is not None:
        result["served_by"] = served_by
        result["reasons"] = list(reasons) + [
            f"CGI spawned per request by {served_by} (vendor url map)"]
        result["confidence"] = round(min(result["confidence"] + 0.20, 0.95), 2)
        # The daemon execs the path its own config names, which is often a
        # symlink to this file (``prog.fcgi -> /bin/prog.cgi``).  Runtime
        # identity matching must accept those exec paths as well.
        served_as = _cgi_exec_aliases(rootfs, relative)
        if served_as:
            result["served_as"] = served_as
    return result


def _cgi_exec_aliases(rootfs: Path, relative: Path) -> list[str]:
    """Guest paths a web server may ``exec`` to run ``relative``.

    Returns in-rootfs symlinks that resolve to the file.  Only paths named
    by a vendor configuration matter in practice, but scanning symlinks
    keeps this independent of every server's configuration syntax.
    """
    aliases: list[str] = []
    target = rootfs / relative
    try:
        target_stat = target.stat()
    except OSError:
        return aliases
    for directory in ("etc", "etc_ro", "web", "www", "sbin", "bin", "usr"):
        base = rootfs / directory
        if not base.is_dir() or base.is_symlink():
            continue
        for path in base.rglob("*"):
            if not path.is_symlink():
                continue
            resolved = _resolve_guest_program(
                rootfs, "/" + path.relative_to(rootfs).as_posix())
            if resolved is None or resolved != target:
                continue
            try:
                resolved_stat = resolved.stat()
            except OSError:
                continue
            if (resolved_stat.st_ino, resolved_stat.st_dev) != \
                    (target_stat.st_ino, target_stat.st_dev):
                continue
            alias = "/" + path.relative_to(rootfs).as_posix()
            if alias not in aliases:
                aliases.append(alias)
            if len(aliases) >= 16:
                return aliases
    return aliases


def _httpd_cgi_map(rootfs: Path) -> dict[str, str]:
    """Map CGI executables to the resident httpd that spawns them.

    D-Link style ``httpd.ini`` declares ``[url]`` lines of the form
    ``/HNAP1=/hnap/hnap_service``. The right side is relative to the
    directory that holds ``httpd``, and is executed per request.

    thttpd-style vendor templates declare the same edge as
    ``External { /htdocs/cgibin { cgi } }`` inside a ``Control`` block.
    Both shapes record which resident daemon re-executes the CGI, which
    is what lets a case target the CGI instead of the daemon.
    """
    mapping: dict[str, str] = {}
    for candidate in _HTTPD_INI_CANDIDATES:
        config = _regular_file(rootfs, Path(candidate))
        if config is None:
            continue
        try:
            text = config.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        httpd = _httpd_for_config(rootfs, Path(candidate))
        if httpd is None:
            continue
        base = httpd.parent
        in_url_section = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                in_url_section = stripped.lower() == "[url]"
                continue
            if not in_url_section or "=" not in stripped:
                continue
            _, _, value = stripped.partition("=")
            cgi = _safe_relative(value.strip().lstrip("/"))
            if cgi is None:
                continue
            for prefix in (Path(), Path("cgi-bin")):
                resolved = (base / prefix / cgi).relative_to(rootfs)
                candidate_path = _regular_file(rootfs, resolved)
                if candidate_path is not None:
                    key = resolved.as_posix()
                    mapping.setdefault(key, httpd.relative_to(rootfs).as_posix())
                    break
    mapping.update(_thttpd_external_cgi_map(rootfs))
    mapping.update(_lighttpd_cgi_map(rootfs))
    mapping.update(mini_httpd_cgi_map(rootfs))
    mapping.update(rgdb_mathopd_cgi_map(rootfs))
    for httpd in _resident_httpd_binaries(rootfs):
        mapping.update(_builtin_prefix_cgi_map(rootfs, httpd))
    for cgi, daemon, _link in _runtime_link_cgi_edges(rootfs):
        mapping.setdefault(cgi, daemon)
    return mapping


_LIGHTTPD_BINARIES = (
    "bin/lighttpd", "sbin/lighttpd", "usr/sbin/lighttpd", "usr/bin/lighttpd",
)
_LIGHTTPD_BIN_PATH = re.compile(r'"bin-path"\s*=>\s*"([^"]+)"')
_LIGHTTPD_CGI_ASSIGN = re.compile(
    r'"[^"]*"\s*=>\s*"(/[^"]+\.(?:cgi|fcgi|sh|php))"')
_MAX_SYMLINK_HOPS = 8


def _resolve_guest_program(rootfs: Path, value: str) -> Path | None:
    """Resolve a guest program path, following in-rootfs symlinks.

    Vendor ``bin-path`` values are often symlinks (``prog.fcgi ->
    /bin/prog.cgi``).  Every hop must stay inside the rootfs and end at a
    regular file; otherwise the path is ignored.
    """
    relative = _safe_relative(value.strip().lstrip("/"))
    if relative is None:
        return None
    current = Path(relative)
    for _ in range(_MAX_SYMLINK_HOPS + 1):
        candidate = rootfs / current
        try:
            mode = candidate.lstat().st_mode
        except OSError:
            return None
        if stat.S_ISLNK(mode):
            target = os.readlink(candidate)
            target_path = Path(target)
            if target_path.is_absolute():
                nxt = _safe_relative(target.lstrip("/"))
            else:
                nxt = _safe_relative(
                    os.path.normpath(str(current.parent / target_path)))
            if nxt is None or nxt in ("", "."):
                return None
            current = Path(nxt)
            continue
        if not stat.S_ISREG(mode):
            return None
        return candidate
    return None


def _lighttpd_cgi_map(rootfs: Path) -> dict[str, str]:
    """Map CGI binaries to the lighttpd that spawns them.

    ``fastcgi.server`` entries carry a ``bin-path``; ``cgi.assign`` maps
    extensions to interpreter paths.  Either way the resident lighttpd
    re-executes the named program per request, which is the edge a case
    needs to target the CGI.  Symlinked paths (``prog.fcgi -> /bin/prog.cgi``)
    are resolved inside the rootfs.
    """
    mapping: dict[str, str] = {}
    daemon: Path | None = None
    for candidate in _LIGHTTPD_BINARIES:
        path = _regular_file(rootfs, Path(candidate))
        if path is not None and _elf_identity(path)["valid"]:
            daemon = path
            break
    if daemon is None:
        return mapping
    daemon_rel = daemon.relative_to(rootfs).as_posix()
    for _guest_config, rootfs_config in _CONFIG_RULES["lighttpd"]:
        config = _regular_file(rootfs, Path(rootfs_config))
        if config is None:
            continue
        try:
            text = expand_lighttpd_config_text(
                rootfs, rootfs_config, config.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        for value in [*_LIGHTTPD_BIN_PATH.findall(text),
                      *_LIGHTTPD_CGI_ASSIGN.findall(text),
                      *resolve_lighttpd_cgi_paths(rootfs, text)]:
            resolved = _resolve_guest_program(rootfs, value)
            if resolved is None:
                continue
            key = resolved.relative_to(rootfs).as_posix()
            mapping.setdefault(key, daemon_rel)
    return mapping


_BUILTIN_CGI_PREFIX = re.compile(rb"(?<=\x00)/([A-Za-z0-9_-]{1,32})/(?=\x00)")


def _resident_httpd_binaries(rootfs: Path) -> list[Path]:
    """ELF files that look like a vendor resident web server."""
    found: list[Path] = []
    for candidate in ("web/httpd", "bin/httpd", "sbin/httpd", "usr/sbin/httpd"):
        path = _regular_file(rootfs, Path(candidate))
        if path is not None and _elf_identity(path)["valid"] \
                and path not in found:
            found.append(path)
    return found


def _builtin_prefix_cgi_map(rootfs: Path, httpd: Path) -> dict[str, str]:
    """Recover ``/name/`` -> ``web/cgi-bin/name/`` edges compiled into httpd.

    Some vendor web servers do not ship an ``httpd.ini``; the URI prefixes
    they dispatch through ``runcgi`` are plain ``/name/`` strings inside the
    daemon binary.  When the firmware also ships an executable under
    ``<httpd dir>/cgi-bin/name/``, that prefix is the dispatch edge.  Only
    prefixes whose target directory actually exists are accepted, so
    unrelated path literals in the binary cannot create a binding.
    """
    try:
        data = httpd.read_bytes()
    except OSError:
        return {}
    if b"runcgi" not in data:
        return {}
    base = httpd.parent.relative_to(rootfs)
    daemon = httpd.relative_to(rootfs).as_posix()
    mapping: dict[str, str] = {}
    for match in _BUILTIN_CGI_PREFIX.finditer(data):
        name = match.group(1).decode("ascii")
        directory = base / "cgi-bin" / name
        if not (rootfs / directory).is_dir():
            continue
        for child in sorted((rootfs / directory).iterdir()):
            if child.is_file() and _elf_identity(child)["valid"]:
                mapping.setdefault(
                    child.relative_to(rootfs).as_posix(), daemon)
    return mapping


_RUNTIME_CGI_LINK = re.compile(
    r"ln\s+-s\s+(/\S+)\s+(\S+)")
# Interface names are runtime values (``$name``).  A fixed placeholder keeps
# the vendor layout ``/var/htdocs/upnp/<iface>/soap.cgi`` while staying
# inside the private session.
_CGI_LINK_INTERFACE = "LAN-1"


def _runtime_link_cgi_edges(rootfs: Path) -> list[tuple[str, str, str]]:
    """Return ``(cgi, daemon, link_path)`` for vendor ``ln -s`` CGI links.

    DIR-865L style service scripts do not declare the CGI in the daemon
    config.  They create it at boot with
    ``startcmd("ln -s /htdocs/cgibin ".$vdir."/soap.cgi")`` where
    ``$vdir`` is ``/var/htdocs/upnp/<interface>``.  The target is a real
    file, the link is a vendor path; both are read from the script.
    """
    edges: list[tuple[str, str, str]] = []
    daemon_by_service = {
        rule.service: rule.path for rule in _TARGET_RULES
        if _regular_file(rootfs, Path(rule.path)) is not None}
    launched = [daemon for service, daemon in daemon_by_service.items()
                if _service_script_launches(rootfs, service)]
    if not launched:
        return edges
    for directory_name in _SERVICE_SCRIPT_DIRECTORIES:
        directory = _owned_directory(rootfs, Path(directory_name))
        if directory is None:
            continue
        try:
            entries = sorted(
                (item for item in directory.rglob("*") if item.is_file()
                 and not item.is_symlink()),
                key=lambda item: item.as_posix())
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.stat().st_size > _MAX_SERVICE_SCRIPT_BYTES:
                    continue
                text = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "ln -s" not in text and "ln\t-s" not in text:
                continue
            assignments = _php_string_assignments(text)
            # ``$vdir = "/var/htdocs/upnp/".$name;`` is a concatenation,
            # not a plain assignment, so recover its literal prefix.
            prefixes = {m.group(1): m.group(2) for m in re.finditer(
                r'\$(\w+)\s*=\s*"(/[^"]*)/"\s*\.\s*\$(\w+)', text)}
            for raw_line in text.splitlines():
                if "ln" not in raw_line:
                    continue
                line = (_substitute_placeholders(
                    _flatten_php_string(raw_line), assignments)
                    if '"' in raw_line else raw_line)
                # Resolve ``/var/htdocs/upnp/.$name`` style prefixes.
                for var, prefix in prefixes.items():
                    line = re.sub(
                        rf"/?\x00{var}\x00/?|/\.?\$?{var}\b",
                        prefix.rstrip("/") + "/" + _CGI_LINK_INTERFACE + "/",
                        line)
                line = re.sub(r"\x00\w+\x00", _CGI_LINK_INTERFACE, line)
                match = _RUNTIME_CGI_LINK.search(line)
                if match is None:
                    continue
                target = _safe_relative(match.group(1).lstrip("/"))
                link = match.group(2).rstrip(";")
                if target is None or _regular_file(rootfs, target) is None:
                    continue
                link_guest = "/" + link.lstrip("/")
                if not link_guest.lower().endswith(".cgi"):
                    continue
                for daemon in launched:
                    edges.append((target.as_posix(), daemon, link_guest))
    return edges


def _thttpd_external_cgi_map(rootfs: Path) -> dict[str, str]:
    """Record CGI programs a thttpd-style ``External`` block executes.

    The resident daemon is the one the vendor start script launches with
    ``-f``; the template it renders names the CGI handlers.  Both facts
    come from the same service-script scan used for the launch itself.
    """
    mapping: dict[str, str] = {}
    daemon_by_service = {
        rule.service: rule.path for rule in _TARGET_RULES
        if _regular_file(rootfs, Path(rule.path)) is not None}
    for service, daemon in daemon_by_service.items():
        for launch in _service_script_launches(rootfs, service):
            template = _daemon_config_template(
                rootfs, launch["generated_from"])
            if template is None:
                continue
            for _alias, _location, handler, _extensions in _config_directives(
                    template):
                if not handler:
                    continue
                cgi = _safe_relative(handler.lstrip("/"))
                if cgi is not None and _regular_file(rootfs, cgi) is not None:
                    mapping.setdefault(cgi.as_posix(), daemon)
    return mapping



def _httpd_for_config(rootfs: Path, config: Path) -> Path | None:
    """Locate the resident httpd binary served by an httpd.ini file."""
    candidates = [Path("web/httpd"), config.parent.parent / "web" / "httpd"]
    seen: set[str] = set()
    for candidate in candidates:
        path = _regular_file(rootfs, candidate)
        if path is None:
            continue
        key = candidate.as_posix()
        if key in seen:
            continue
        seen.add(key)
        if _elf_identity(path)["valid"]:
            return path
    return None


def _httpd_launch_evidence(rootfs: Path, httpd: Path) -> dict:
    """Infer ``httpd [Port] [AuthType]`` from the binary's own usage text."""
    relative = (httpd.relative_to(rootfs) if httpd.is_absolute()
                else httpd).as_posix()
    argv = ["/" + relative]
    evidence = ["resident web daemon; CGI programs are spawned per request"]
    binary = httpd if httpd.is_absolute() else rootfs / httpd
    try:
        data = binary.read_bytes()
    except OSError:
        data = b""
    if _HTTPD_USAGE.search(data.decode("latin-1")):
        argv += ["80", "0"]
        evidence.append("usage string requires a port and an auth mode")
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": argv,
            "cwd": "/" + "/".join(relative.split("/")[:-1]),
            "port": 80,
            "readiness_path": "/",
            "readiness_statuses": [200, 301, 302, 401, 403, 404],
        },
        "launch_evidence": evidence + [
            "started from the daemon's own directory, matching the vendor "
            "init script that runs it as ./httpd"],
    }


def _lighttpd_module_dir(rootfs: Path) -> str | None:
    """Read the vendor module directory from its lighttpd init script."""
    for directory in _SERVICE_SCRIPT_DIRECTORIES:
        base = _directory(rootfs, Path(directory))
        if base is None:
            continue
        try:
            entries = sorted(base.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_file() or entry.is_symlink() \
                    or entry.stat().st_size > _MAX_SERVICE_SCRIPT_BYTES:
                continue
            try:
                text = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "lighttpd" not in text:
                continue
            match = _LIGHTTPD_MODULE_DIR.search(text)
            if match is None:
                continue
            value = match.group(2).rstrip("/")
            if not value.startswith("/"):
                continue
            directory_path = _directory(rootfs, Path(value.lstrip("/")))
            if directory_path is not None:
                return value + "/"
    return find_lighttpd_module_dir(rootfs)


def _lighttpd_vendor_config_launch(rootfs: Path, relative: Path) -> dict | None:
    """Run lighttpd on its own config when that config carries CGI routing.

    The controlled ``lighttpd-minimal`` configuration only serves static
    files.  A vendor config that loads ``mod_fastcgi`` or ``mod_cgi`` routes
    requests to CGI binaries, so the minimal configuration would make the
    vulnerability unreachable.  In that case the vendor config is used as
    shipped, with the module directory the vendor's init script passes with
    ``-m``.  Paths are taken from the vendor files; nothing is device specific.
    """
    for _guest_config, rootfs_config in _CONFIG_RULES["lighttpd"]:
        path = _regular_file(rootfs, Path(rootfs_config))
        if path is None:
            continue
        try:
            text = expand_lighttpd_config_text(
                rootfs, rootfs_config, path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        module_blocks = re.findall(r"server\.modules\s*\+?=\s*\(([^)]*)\)", text, re.DOTALL)
        module_names = {
            name
            for block in module_blocks
            for name in re.findall(r'"(mod_[A-Za-z0-9_]+)"', block)
        }
        if not module_names & {"mod_fastcgi", "mod_cgi", "mod_scgi"}:
            continue
        module_dir = _lighttpd_module_dir(rootfs)
        if module_dir is None:
            # Without the vendor module path lighttpd cannot load its
            # modules; fall back to the controlled configuration.
            continue
        port = 80
        match = re.search(r'^\s*server\.port\s*=\s*(\d+)\s*$', text, re.MULTILINE)
        if match:
            port = int(match.group(1))
        bin_paths = sorted(set(re.findall(r'"bin-path"\s*=>\s*"([^"]+)"', text)))
        sockets = sorted(set(re.findall(r'"socket"\s*=>\s*"([^"]+)"', text)))
        readiness = _lighttpd_static_readiness_path(rootfs, text)
        # Vendor runtime paths (pid-file, upload dirs, error log, FastCGI
        # sockets) only exist after vendor init, which the session does not
        # run.  Their parent directories are created in the private copy.
        runtime_paths = list(sockets)
        pid_match = re.search(r'^\s*server\.pid-file\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if pid_match:
            runtime_paths.append(pid_match.group(1))
        err_match = re.search(r'^\s*server\.errorlog\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if err_match:
            runtime_paths.append(err_match.group(1))
        upload_match = re.search(r'^\s*server\.upload-dirs\s*=\s*\(([^)]*)\)', text, re.MULTILINE)
        if upload_match:
            runtime_paths.extend(re.findall(r'"([^"]+)"', upload_match.group(1)))
        socket_dirs = sorted({
            parent
            for item in runtime_paths
            if item.startswith("/") and item != "/"
            for parent in [str(PurePosixPath(item).parent)]
            if parent != "/"
        })
        # The daemon only names its own sockets; CGI/FastCGI children
        # expect the directories vendor init creates (``/var/log``,
        # ``/var/lock``, ...).  Merge the init-script evidence here too.
        socket_dirs = sorted(
            set(socket_dirs)
            | set(_init_runtime_dirs(rootfs))
            | set(lighttpd_extra_runtime_dirs(text))
            | {"/tmp/log"}
        )
        symlinks = missing_lighttpd_cgi_symlinks(rootfs, text)
        return {
            "launch": {
                "mode": "daemon-with-config",
                # The session runs a private copy of the vendor config with
                # its TLS server blocks removed (no certificate material
                # exists in an image); everything else is kept verbatim.
                "argv": ["/" + relative.as_posix(), "-f", "/tmp/lighttpd.conf",
                         "-m", module_dir, "-D"],
                "config": "/" + rootfs_config,
                "port": port,
                "readiness_path": readiness,
                **({"runtime_dirs": socket_dirs} if socket_dirs else {}),
                **({"runtime_symlinks": symlinks} if symlinks else {}),
                "runtime_config": {"vendor_config": "/" + rootfs_config},
            },
            "launch_evidence": [
                f"vendor lighttpd configuration {rootfs_config} loads "
                + ", ".join(sorted(module_names & {"mod_fastcgi", "mod_cgi", "mod_scgi"}))
                + "; the controlled minimal configuration cannot route CGI",
                "the session copy of the vendor configuration drops TLS server "
                "blocks because the image carries no certificate material",
                f"module directory {module_dir} taken from the vendor init script",
                *(["FastCGI binaries: " + ", ".join(bin_paths)] if bin_paths else []),
                *(["FastCGI sockets: " + ", ".join(sockets)] if sockets else []),
                *(["session runtime directories: " + ", ".join(socket_dirs)]
                  if socket_dirs else []),
                f"readiness path {readiness}: a static file no CGI/FastCGI "
                "extension mapping takes over",
                "foreground mode -D is required for PID-bound supervision",
            ],
        }
    return None


def _lighttpd_static_readiness_path(rootfs: Path, text: str) -> str:
    """Resolve a static non-CGI readiness path under the lighttpd document root."""
    return lighttpd_static_readiness_path(rootfs, text)


def _launch_evidence(rootfs: Path, relative: Path,
                     rule: TargetRule | None) -> dict:
    """Extract bounded, textual launch evidence for supported HTTP daemons."""
    read_only_paths = [
        "/" + candidate
        for candidate in ("etc_ro/web", "www", "var/www")
        if _directory(rootfs, Path(candidate)) is not None
    ]
    if rule is None:
        return {
            **({"launch": {"read_only_paths": read_only_paths}}
               if read_only_paths else {}),
        }
    if rule.service == "rtsp":
        result = rtsp_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "snmpd":
        result = snmpd_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "miniupnpd":
        result = miniupnpd_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "nmbd":
        result = nmbd_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "udhcpd":
        result = udhcpd_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "l2tpd":
        result = l2tpd_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "pppd_l2tp":
        result = pppd_l2tp_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "httpd" and relative.as_posix() == "web/httpd":
        result = _httpd_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "lighttpd":
        scripted = _scripted_config_launch(rootfs, relative, rule.service)
        if scripted is not None:
            if read_only_paths:
                scripted["launch"]["read_only_paths"] = read_only_paths
            return scripted
        rgdb_launch = rgdb_mathopd_launch_evidence(rootfs, relative)
        if rgdb_launch is not None:
            if read_only_paths:
                rgdb_launch["launch"]["read_only_paths"] = read_only_paths
            return rgdb_launch
        vendor = _lighttpd_vendor_config_launch(rootfs, relative)
        if vendor is not None:
            if read_only_paths:
                vendor["launch"]["read_only_paths"] = read_only_paths
            return vendor
        pfrm = pfrm_lighttpd_launch_evidence(rootfs, relative)
        if pfrm is not None:
            if read_only_paths:
                pfrm["launch"]["read_only_paths"] = read_only_paths
            return pfrm
        return {
            "launch": {
                "mode": "daemon-with-generated-config",
                "argv": ["/" + relative.as_posix(), "-f",
                         "/tmp/lighttpd.conf", "-D"],
                "port": 80,
                "readiness_path": "/",
                "runtime_config": "lighttpd-minimal",
            },
            "launch_evidence": [
                "controlled minimal lighttpd configuration generated in private /tmp",
                "vendor init scripts are not executed",
            ],
        }
    if rule.service == "mini_httpd":
        result = mini_httpd_launch_evidence(rootfs, relative)
        if read_only_paths:
            result["launch"]["read_only_paths"] = read_only_paths
        return result
    if rule.service == "httpd" and relative.as_posix() != "web/httpd":
        csman_launch = csman_httpd_launch_evidence(rootfs, relative)
        if csman_launch is not None:
            if read_only_paths:
                csman_launch["launch"]["read_only_paths"] = read_only_paths
            return csman_launch
        scripted = _scripted_config_launch(rootfs, relative, rule.service)
        if scripted is not None:
            if read_only_paths:
                scripted["launch"]["read_only_paths"] = read_only_paths
            return scripted
        rgdb_launch = rgdb_mathopd_launch_evidence(rootfs, relative)
        if rgdb_launch is not None:
            if read_only_paths:
                rgdb_launch["launch"]["read_only_paths"] = read_only_paths
            return rgdb_launch
    config_rule = _CONFIG_RULES.get(rule.service)
    if config_rule is None:
        launch = {
            "mode": "direct-daemon",
            "argv": ["/" + relative.as_posix()],
            "port": 80,
            "readiness_path": "/home.htm" if rule.service == "alphapd" else "/",
        }
        if read_only_paths:
            launch["read_only_paths"] = read_only_paths
        evidence = [f"bounded default for common daemon {rule.service}"]
        if read_only_paths:
            evidence.append(
                "firmware content directories mounted read-only in the "
                "private session: " + ", ".join(read_only_paths))
        prestart = [
            "/" + dependency
            for dependency in _PRESTART_RULES.get(rule.path, ())
            if _regular_file(rootfs, Path(dependency)) is not None
        ]
        if prestart:
            launch["prestart"] = prestart
            evidence.append(
                "required session daemons started before the target: "
                + ", ".join(prestart))
            launch["nvram_shim"] = True
            evidence.append(
                "in-memory NVRAM shim injected because the target's NVRAM "
                "client expects a flash-backed daemon")
        return {
            "launch": launch,
            "launch_evidence": evidence,
        }
    for guest_config, rootfs_config in config_rule:
        path = _regular_file(rootfs, Path(rootfs_config))
        if path is None:
            continue
        try:
            text = expand_lighttpd_config_text(
                rootfs, rootfs_config, path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        port = 80
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("server.port"):
                _, separator, value = stripped.partition("=")
                if separator:
                    try:
                        port = int(value.strip().strip('"'))
                    except ValueError:
                        pass
                    break
        argv = ["/" + relative.as_posix(), "-f", "/" + guest_config, "-D"]
        return {
            "launch": {
                "mode": "daemon-with-config",
                "argv": argv,
                "config": "/" + guest_config,
                "port": port,
                "readiness_path": "/",
            },
            "launch_evidence": [
                f"daemon configuration: {rootfs_config}",
                "foreground mode -D is required for PID-bound supervision",
            ],
        }
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": ["/" + relative.as_posix()],
            "port": 80,
            "readiness_path": "/",
        },
        "launch_evidence": [
            f"bounded default for common daemon {rule.service}; "
            "no textual configuration found",
        ],
    }
    return {}


def _scripted_config_launch(rootfs: Path, relative: Path,
                            service: str) -> dict | None:
    """Launch a daemon exactly the way its vendor start script does.

    Two shapes are supported.  A config that already exists in the rootfs
    is passed through unchanged.  A config the vendor renders at boot into
    ``/var/run`` is regenerated from its template by the controller and
    written into the private session copy through ``runtime_state``.
    """
    binary = _regular_file(rootfs, relative)
    if binary is None:
        return None
    launches = _service_script_launches(rootfs, service)
    if not launches:
        return None
    symlinks = [
        {"link": link, "target": "/" + cgi}
        for cgi, daemon, link in _runtime_link_cgi_edges(rootfs)
        if daemon == relative.as_posix()]
    foreground_flags: list[str] = []
    try:
        usage = binary.read_bytes().decode("latin-1")
    except OSError:
        usage = ""
    foreground = _THHTTPD_FOREGROUND_USAGE.search(usage)
    if foreground is not None:
        foreground_flags = ["-n"]
    # The vendor's own ``service`` helper is the authoritative way to
    # render and start this daemon.  When the rootfs carries it, the
    # supervisor runs that chain and reads the launch line from the
    # rendered script; the static render below is only the fallback for
    # images without the helper.
    vendor = _vendor_service_chain(rootfs, service, _linked_cgi_targets(rootfs))
    if vendor is not None:
        argv = ["/" + relative.as_posix(), "-n"]
        return {
            "launch": {
                "mode": "vendor-service-chain",
                "argv": argv,
                "port": 80,
                "readiness_path": "/",
                "vendor_service": vendor,
                **({"runtime_dirs": _init_runtime_dirs(rootfs)}
                   if _init_runtime_dirs(rootfs) else {}),
                **({"runtime_symlinks": symlinks} if symlinks else {}),
            },
            "launch_evidence": [
                "vendor helper etc/services/svchlper renders "
                f"etc/services/{service}.php and runs its start script",
                f"vendor database {vendor['database']['program']} started "
                "with the init script's arguments",
                f"vendor default node tree {vendor['default_value']}",
                "the daemon is started by this supervisor in the foreground "
                "with the launch line read from the rendered script",
            ],
        }
    for launch in launches:
        config = launch["config"]
        if launch["generated_from"] is None:
            rootfs_config = Path(config.lstrip("/"))
            if _regular_file(rootfs, rootfs_config) is None:
                continue
            return {
                "launch": {
                    "mode": "daemon-with-config",
                    "argv": ["/" + relative.as_posix(), "-f", config,
                             *foreground_flags],
                    "config": config,
                    "port": 80,
                    "readiness_path": "/",
                },
                "launch_evidence": [
                    f"vendor service script {launch['script']} starts "
                    f"{service} with -f {config}",
                ],
            }
        template = _daemon_config_template(rootfs, launch["generated_from"])
        if template is None:
            continue
        rendered = _thttpd_config_from_template(rootfs, template)
        if rendered is None:
            continue
        return {
            "launch": {
                "mode": "daemon-with-rendered-config",
                "argv": ["/" + relative.as_posix(), "-f", config,
                         *foreground_flags],
                "config": config,
                "port": 80,
                "readiness_path": "/",
                "runtime_state": [
                    {"path": config.lstrip("/"), "content": rendered}],
                **({"runtime_symlinks": symlinks} if symlinks else {}),
                **({"runtime_dirs": _init_runtime_dirs(rootfs)}
                   if _init_runtime_dirs(rootfs) else {}),
            },
            "launch_evidence": [
                f"vendor service script {launch['script']} renders "
                f"{template.relative_to(rootfs).as_posix()} into {config}",
                "configuration is rendered statically from the vendor "
                "template; PHP is not evaluated",
                "aliases and External CGI handlers are kept only when their "
                "target exists in the rootfs",
            ],
        }
    return None


def infer_boot_plan(rootfs: str | Path,
                    target_hints: tuple[str, ...] | list[str] = (),
                    declared_protocols: dict[str, str] | None = None) -> dict:
    """Infer bounded, static boot evidence from a materialized rootfs."""
    root = Path(rootfs)
    if not root.is_dir():
        raise ValueError(f"rootfs is not a directory: {root}")
    hints = tuple(dict.fromkeys(target_hints))
    if len(hints) > MAX_HINTS:
        raise ValueError(f"at most {MAX_HINTS} target hints are allowed")
    init_candidates, init_refs = _init_evidence(root)
    cgi_map = _httpd_cgi_map(root)
    protocols = dict(declared_protocols or {})
    try:
        from ...arch.registry import architecture_names
        from ..protocol import protocol_names
        registered_architectures = set(architecture_names())
        registered_protocols = set(protocol_names())
    except (ImportError, OSError):
        registered_architectures = set(ARCHITECTURE_PLATFORMS)
        registered_protocols = {"http-ascii-get-head-port80",
                                "http-ascii-auth-form-multi-step-port80"}

    by_path = {rule.path: rule for rule in _TARGET_RULES}
    relatives: list[tuple[Path, str, TargetRule | None]] = []
    for hint in hints:
        relative = _safe_relative(hint)
        if relative is None:
            raise ValueError(f"target hint must be a safe rootfs-relative path: {hint!r}")
        relatives.append((relative, "explicit-hint", by_path.get(relative.as_posix())))
    explicit_paths = {relative.as_posix() for relative, _, _ in relatives}
    for rule in _TARGET_RULES:
        if rule.path not in explicit_paths:
            relatives.append((Path(rule.path), "common-service-path", rule))

    targets = []
    seen: set[str] = set()
    for relative, source, rule in relatives:
        key = relative.as_posix()
        if key in seen:
            continue
        candidate = _target_candidate(
            root, relative, source, rule, init_refs.get(key, []),
            declared_protocol=protocols.get(key), cgi_map=cgi_map)
        if candidate is not None:
            candidate["architecture"]["registered"] = (
                candidate["architecture"]["candidate"] in registered_architectures)
            candidate["protocol_registered"] = (
                candidate["protocol"] in registered_protocols
                if candidate["protocol"] is not None else False)
            targets.append(candidate)
            seen.add(key)
    targets.sort(key=lambda item: (-item["confidence"], item["path"]))
    status = "candidates_found" if targets else "insufficient_evidence"
    return {
        "schema": BOOT_PLAN_SCHEMA,
        "status": status,
        "rootfs": str(root.resolve()),
        "targets": targets,
        "init_candidates": init_candidates,
        "launch_modes": [
            {"mode": "direct-target", "requires_validation": True,
             "reason": "generic runtime can try the target without a vendor init script"},
            {"mode": "init-then-target", "requires_validation": True,
             "reason": "vendor init may populate runtime state before the service"},
        ],
        "authorization": "candidate-only; unknown plans cannot start authoritative repair",
        "warnings": [
            "A candidate boot plan is static evidence, not a successful boot or repair result.",
            "Private NVRAM backends, daemon wrappers or non-HTTP protocols may still need a profile.",
        ],
    }
