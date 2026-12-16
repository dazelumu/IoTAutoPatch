"""Read-only inference of a generic firmware boot plan.

The result is a proposal for humans and tooling, never an authorization to run
an unknown device. A plan is promoted only after a closed profile binds it to
a verified runtime, architecture and protocol.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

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
BOOT_PLAN_SCHEMA = "candidate-boot-plan-v1"
MAX_HINTS = 16
MAX_INIT_FILES = 256
MAX_INIT_FILE_BYTES = 256 * 1024


_HTTPD_INI_CANDIDATES = ("etc/httpd.ini", "server/httpd.ini")
_HTTPD_USAGE = re.compile(r"%s\s*\[Port\]\s*\[AuthType\]", re.IGNORECASE)


@dataclass(frozen=True)
class TargetRule:
    """Describe the selection criteria for a target in a boot plan."""
    path: str
    service: str
    protocol: str
    confidence: float


_TARGET_RULES = (
    TargetRule("sbin/httpd", "httpd", "http-ascii-get-head-port80", 0.72),
    TargetRule("usr/sbin/httpd", "httpd", "http-ascii-get-head-port80", 0.68),
    TargetRule("bin/httpd", "httpd", "http-ascii-get-head-port80", 0.66),
    TargetRule("bin/alphapd", "alphapd",
               "http-ascii-auth-form-multi-step-port80", 0.66),
    TargetRule("sbin/lighttpd", "lighttpd", "http-ascii-get-head-port80", 0.68),
    TargetRule("usr/sbin/lighttpd", "lighttpd", "http-ascii-get-head-port80", 0.64),
    TargetRule("bin/lighttpd", "lighttpd", "http-ascii-get-head-port80", 0.66),
    TargetRule("usr/bin/lighttpd", "lighttpd", "http-ascii-get-head-port80", 0.65),
    TargetRule("pfrm2.0/bin/lighttpd", "lighttpd", "http-ascii-get-head-port80", 0.65),
    TargetRule("usr/sbin/mini_httpd", "mini_httpd", "http-ascii-get-head-port80", 0.66),
    TargetRule("usr/sbin/nginx", "nginx", "http-ascii-get-head-port80", 0.64),
    TargetRule("usr/sbin/uhttpd", "uhttpd", "http-ascii-get-head-port80", 0.64),
    TargetRule("web/httpd", "httpd", "http-ascii-get-head-port80", 0.60),
    TargetRule("userfs/bin/boa", "boa", "http-ascii-get-head-port80", 0.62),
    TargetRule("bin/boa", "boa", "http-ascii-get-head-port80", 0.62),
)
_INIT_CANDIDATES = ("sbin/rc", "etc/init.d/rcS", "etc/init.d/rc", "etc/rc.d/rcS",
                    "etc/init.d/boot", "etc/rc.d/boot")
_INIT_DIRECTORIES = ("etc/init.d", "etc/rc.d")
_CONFIG_RULES = {
    "lighttpd": (
        ("etc_ro/lighttpd/lighttpd.conf", "etc_ro/lighttpd/lighttpd.conf"),
        ("etc/lighttpd_base.conf", "etc/lighttpd_base.conf"),
        ("mnt/lighttpd/lighttpd.conf", "mnt/lighttpd/lighttpd.conf"),
        ("etc/lighttpd/lighttpd.conf", "etc/lighttpd/lighttpd.conf"),
        ("etc/lighttpd.conf", "tmp/lighttpd/lighttpd.conf"),
        ("etc/lighttpd.conf", "etc/lighttpd.conf"),
        ("ghtmp/lighttpd/lighttpd.conf", "ghtmp/lighttpd/lighttpd.conf"),
        ("tmp/lighttpd/lighttpd.conf", "tmp/lighttpd/lighttpd.conf"),
    ),
}
_LIGHTTPD_MODULE_DIR = re.compile(
    r"^\s*(?:PATH_LIB|LIGHTTPD_LIB|MODULE_PATH|MODULE_DIR)\s*=\s*([\"']?)([\w./-]+)\1",
    re.MULTILINE)
_PRESTART_RULES = {
    "bin/alphapd": ("bin/nvram_daemon",),
}
_SERVICE_SCRIPT_DIRECTORIES = (
    "etc/services", "etc/scripts", "etc/init.d", "etc/rc.d",
)
_MAX_SERVICE_SCRIPT_BYTES = 256 * 1024
# ``httpd -f /var/run/httpd.conf`` in a vendor start script, optionally
# written through a PHP-style ``startcmd("...")`` or ``fwrite(..., "...")``
# wrapper.
_DAEMON_CONFIG_LAUNCH = re.compile(
    r"(?<![\w./-])((?:\./|/)?[\w./-]+/)?(httpd|lighttpd|nginx|uhttpd)"
    r"((?:\s+-{1,2}[\w-]+(?:\s+[\w./-]+)?){0,3})\s+-f\s+(\S+)")
_GENERATED_CONFIG_TARGET = re.compile(
    r">\s*([\w$./-]+\.conf|\$\w+)\b")
_THHTTPD_FOREGROUND_USAGE = re.compile(
    r"usage:\s*%s\s*\[\s*-([a-z]*)n([a-z]*)\s*\]", re.IGNORECASE)


def _safe_relative(value: str) -> Path | None:
    if (not isinstance(value, str) or not value.strip() or "\\" in value
            or "\x00" in value):
        return None
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(
            part in {"", ".", ".."} for part in path.parts):
        return None
    return Path(*path.parts)


def _regular_file(rootfs: Path, relative: Path) -> Path | None:
    try:
        current = rootfs
        for part in relative.parts[:-1]:
            current = current / part
            mode = current.lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                return None
        candidate = current / relative.parts[-1]
        mode = candidate.lstat().st_mode
    except OSError:
        return None
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        return None
    return candidate


def _directory(rootfs: Path, relative: Path) -> Path | None:
    path = rootfs / relative
    try:
        mode = path.lstat().st_mode
    except OSError:
        return None
    if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        return None
    return path


def _owned_directory(rootfs: Path, relative: Path) -> Path | None:
    path = rootfs / relative
    try:
        mode = path.lstat().st_mode
    except OSError:
        return None
    if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        return None
    return path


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


_SVCHLPER_RENDER = re.compile(
    r"xmldbc\s+-P\s+/etc/services/\$2\.php\s+-V\s+START=(\S+)")
_XMDB_LAUNCH = re.compile(
    r"^\s*(?:/\S+/)?xmldb\s+(-n\s+\S+(?:\s+-\w+)*)"
    r"(?:\s*>+\s*\S+(?:\s+2>&1)?)?\s*&?\s*$")
_IMAGE_SIGN_ASSIGN = re.compile(r"image_sign\s*=\s*`cat\s+(\S+)`")
_DBLOAD_DEFAULT = re.compile(r"xmldbc\s+-L\s+(\S+)")


def _rootfs_regular_or_link(rootfs: Path, relative: Path) -> bool:
    """True for a regular file or a symlink resolving to one inside rootfs."""
    path = rootfs / relative
    try:
        if path.is_symlink():
            resolved = path.resolve()
            root = rootfs.resolve()
            return (resolved.is_relative_to(root) and resolved.is_file()
                    and not resolved.is_symlink())
        return path.is_file()
    except OSError:
        return False


def _vendor_service_for_daemon(rootfs: Path, daemon: str) -> str | None:
    """Name the vendor service whose start script launches ``daemon``.

    ``/etc/services/<NAME>.php`` is rendered into a shell script; the
    script that starts ``httpd -f ...`` is the HTTP service.  The name is
    read from the service script itself, so ``HTTP`` (not ``httpd``) is
    what ``service HTTP start`` expects.
    """
    directory = _owned_directory(rootfs, Path("etc/services"))
    if directory is None:
        return None
    for entry in sorted(directory.glob("*.php")):
        path = _regular_file(rootfs, entry.relative_to(rootfs))
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for raw_line in text.splitlines():
            line = (_substitute_placeholders(
                _flatten_php_string(raw_line), _php_string_assignments(text))
                if '"' in raw_line else raw_line)
            match = _DAEMON_CONFIG_LAUNCH.search(line)
            if match is not None and match.group(2) == daemon:
                return entry.stem
    return None


def _vendor_service_chain(rootfs: Path, service: str,
                          cgis: list[Path] | None = None) -> dict | None:
    """Describe the vendor ``service <name> start`` chain from the rootfs.

    Evidence, all read from the image itself:

    * ``etc/services/svchlper`` renders ``/etc/services/$2.php`` with
      ``xmldbc -P ... -V START=<path> -V STOP=<path>`` and runs START;
    * an init script starts ``xmldb -n <sign> -t`` where ``<sign>`` is read
      from a file by an ``image_sign`` shell assignment;
    * ``etc/scripts/dbload.sh`` loads the default node tree with
      ``xmldbc -L <file>``.

    Nothing here is device specific; the whole D-Link PHP service
    framework uses the same helper.
    """
    helper_path = _regular_file(rootfs, Path("etc/services/svchlper"))
    if helper_path is None:
        return None
    try:
        helper_text = helper_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if _SVCHLPER_RENDER.search(helper_text) is None:
        return None
    service = _vendor_service_for_daemon(rootfs, service) or service
    if _regular_file(rootfs, Path(f"etc/services/{service}.php")) is None:
        return None
    if not _regular_file(rootfs, Path(f"etc/services/{service}.php")):
        return None
    xmldb = next((candidate for candidate in ("usr/sbin/xmldb", "sbin/xmldb")
                  if _regular_file(rootfs, Path(candidate)) is not None), None)
    # ``xmldbc`` is a symlink to ``xmldb``; the binary dispatches on
    # argv[0].  Accept a link whose resolved target is a regular file
    # inside the rootfs.
    xmldbc = next((candidate for candidate in ("usr/sbin/xmldbc", "sbin/xmldbc")
                   if _rootfs_regular_or_link(rootfs, Path(candidate))), None)
    if xmldb is None or xmldbc is None:
        return None
    database_argv: list[str] | None = None
    root_name_file: str | None = None
    default_value: str | None = None
    # rcS runs every etc/init.d/S??* script, so the database launch line
    # lives in one of those numbered scripts rather than in rcS itself.
    init_scripts: list[Path] = []
    for directory_name in _INIT_DIRECTORIES:
        directory = _owned_directory(rootfs, Path(directory_name))
        if directory is None:
            continue
        init_scripts.extend(
            entry for entry in sorted(directory.iterdir())
            if _regular_file(rootfs, entry.relative_to(rootfs)) is not None)
    for path in init_scripts:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if database_argv is None:
                match = _XMDB_LAUNCH.match(line)
                if match is not None:
                    database_argv = match.group(1).split()
            if root_name_file is None:
                match = _IMAGE_SIGN_ASSIGN.search(line)
                if match is not None:
                    root_name_file = match.group(1)
        if root_name_file is not None and not _regular_file(
                rootfs, Path(root_name_file.lstrip("/"))):
            root_name_file = None
    for relative in ("etc/scripts/dbload.sh", "etc/init.d/rcS"):
        path = _regular_file(rootfs, Path(relative))
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = _DBLOAD_DEFAULT.search(text)
        if match is not None and _regular_file(
                rootfs, Path(match.group(1).lstrip("/"))) is not None:
            default_value = match.group(1)
            break
    if not database_argv or root_name_file is None or default_value is None:
        return None
    seed = _vendor_runtime_seed(rootfs)
    interface = (seed.get("runtime_seed") or {}).get("interface")
    return {
        "database": {
            "program": "/" + xmldb,
            "argv": database_argv,
            "root_name_file": root_name_file,
        },
        "default_value": default_value,
        "name": service,
        "start_script": f"/var/servd/{service}_start.sh",
        "stop_script": f"/var/servd/{service}_stop.sh",
        "console_log": "/var/servd/vendor-console.log",
        **_vendor_prerequisites(rootfs, service, interface, cgis),
        **seed,
    }


def _vendor_prerequisites(rootfs: Path, service: str,
                          interface: str | None = None,
                          cgis: list[Path] | None = None) -> dict:
    """Vendor services that must start before ``service`` and re-render it.

    A service such as ``UPNP.LAN-1`` registers runtime nodes and creates
    the CGI symlinks, then ends with ``service HTTP restart`` so the
    daemon configuration is re-rendered with a new server block.  The
    restart line may live in the service script itself or in one helper
    it includes (``etc/services/HTTP/httpsvcs.php``).  Only services that
    link the target CGI into the served tree are kept: a service that
    merely restarts the daemon (port layout, remote access) does not make
    the target reachable.  A script that itself launches ``service``'s
    daemon is a sibling instance, not a prerequisite.
    """
    directory = _owned_directory(rootfs, Path("etc/services"))
    if directory is None:
        return {}
    daemon = next((rule.path for rule in _TARGET_RULES
                   if rule.service == service
                   and _regular_file(rootfs, Path(rule.path)) is not None), None)
    restart = re.compile(rf"service\s+{re.escape(service)}\s+restart")
    prerequisites: list[str] = []

    def restarts_service(text: str) -> bool:
        if restart.search(text):
            return not cgis or _links_cgi(text, cgis)
        for match in re.finditer(r'include\s+"(/[^"]+)"', text):
            helper = _regular_file(rootfs, Path(match.group(1).lstrip("/")))
            if helper is None:
                continue
            try:
                helper_text = helper.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if restart.search(helper_text):
                return not cgis or _links_cgi(helper_text, cgis) \
                    or _links_cgi(text, cgis)
        return False

    for entry in sorted(directory.glob("*.php")):
        if entry.stem == service:
            continue
        # ``HTTP.LAN-1`` renders another server block of the same daemon;
        # it is a sibling instance, not something that must run first.
        if entry.stem.startswith(service + "."):
            continue
        if interface is not None and "." in entry.stem \
                and entry.stem.rsplit(".", 1)[1] != interface:
            continue
        path = _regular_file(rootfs, entry.relative_to(rootfs))
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if daemon is not None and _service_script_launches_daemon(text, daemon):
            continue
        if restarts_service(text) and entry.stem not in prerequisites:
            prerequisites.append(entry.stem)
    return {"prerequisites": prerequisites} if prerequisites else {}


def _links_cgi(text: str, cgis: list[Path]) -> bool:
    """True when a service script links ``cgi`` into the served tree."""
    needles = {"/" + cgi.as_posix() for cgi in cgis}
    for raw_line in text.splitlines():
        if "ln" not in raw_line:
            continue
        line = raw_line.replace('"', " ").replace("'", " ").replace(",", " ")
        if any(needle in line for needle in needles):
            return True
    return False


def _linked_cgi_targets(rootfs: Path) -> list[Path]:
    """CGI executables that some vendor service links into the served tree."""
    targets: list[Path] = []
    directory = _owned_directory(rootfs, Path("etc/services"))
    if directory is None:
        return targets
    for entry in sorted(directory.rglob("*.php")):
        path = _regular_file(rootfs, entry.relative_to(rootfs))
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if "ln" not in line:
                continue
            for word in re.findall(r"[/\w.-]+/[/\w.-]+", line):
                relative = _safe_relative(word.lstrip("/"))
                if relative is not None and _regular_file(rootfs, relative) is not None \
                        and relative not in targets:
                    targets.append(relative)
    return targets


def _service_script_launches_daemon(text: str, daemon: str) -> bool:
    """True when a rendered service script would run ``daemon`` itself."""
    name = daemon.rsplit("/", 1)[-1]
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        words = line.replace('"', " ").replace("'", " ").split()
        if words and (words[0] == name or words[0].endswith("/" + name)):
            return True
    return False


def _vendor_runtime_seed(rootfs: Path) -> dict:
    """Runtime nodes the vendor service scripts read but init never wrote.

    ``upnpsetup`` and ``httpsetup`` query ``/runtime/inf`` and
    ``/runtime/upnp/dev`` for the physical interface, its address and the
    UPnP device type; on the device the interface scripts create them.
    The static ``defaultvalue.xml`` carries the same facts under ``/inf``
    and ``/inet``, so the seed is derived from it: the web interface that
    declares UPnP devices and has a static IPv4 address, its ``phyinf``,
    that address, and the UPnP entries it declares.
    """
    for candidate in ("etc/defnodes/defaultvalue.xml",
                      "etc/config/defaultvalue.xml"):
        path = _regular_file(rootfs, Path(candidate))
        if path is None:
            continue
        try:
            tree = ElementTree.parse(path)
        except (OSError, ElementTree.ParseError):
            continue
        root = tree.getroot()
        static_addresses: dict[str, str] = {}
        for entry in root.iter("entry"):
            uid = entry.findtext("uid")
            address = entry.findtext("ipv4/ipaddr")
            if uid and address and address.strip() \
                    and entry.findtext("addrtype") == "ipv4" \
                    and entry.findtext("ipv4/static") == "1":
                static_addresses[uid.strip()] = address.strip()
        templates = sorted(
            item.name[:-len(".php")] if item.name.endswith(".php")
            else item.name
            for item in (rootfs / "htdocs" / "upnpdevdesc").glob("*")
            if item.is_file() and not item.is_symlink()) \
            if (rootfs / "htdocs" / "upnpdevdesc").is_dir() else []
        for inf in root.iter("inf"):
            uid = inf.findtext("uid")
            phyinf = inf.findtext("phyinf")
            web = inf.findtext("web")
            upnp_count = inf.findtext("upnp/count")
            if not uid or not phyinf or not web or not upnp_count \
                    or not upnp_count.strip().isdigit() \
                    or int(upnp_count.strip()) <= 0:
                continue
            address = static_addresses.get((inf.findtext("inet") or "").strip())
            if not address:
                continue
            entries = [item.text.strip() for item in inf.iter("entry")
                       if item.text and item.text.strip()
                       and item.findtext("uid") is None]
            seed = {
                "interface": uid.strip(),
                "phyinf": phyinf.strip(),
                "address": address,
                "nodes": [
                    {"path": "/runtime/phyinf:1/uid", "value": phyinf.strip()},
                    {"path": "/runtime/phyinf:1/valid", "value": "1"},
                    {"path": "/runtime/phyinf:1/name", "value": "br0"},
                    {"path": "/runtime/inf:1/uid", "value": uid.strip()},
                    {"path": "/runtime/inf:1/phyinf", "value": phyinf.strip()},
                    {"path": "/runtime/inf:1/inet/addrtype", "value": "ipv4"},
                    {"path": "/runtime/inf:1/inet/ipv4/ipaddr", "value": address},
                ],
            }
            for index, entry in enumerate(entries, start=1):
                seed["nodes"].append({
                    "path": f"/runtime/upnp/dev:{index}/deviceType",
                    "value": entry})
                for doc_index, template in enumerate(templates, start=1):
                    seed["nodes"].append({
                        "path": f"/runtime/upnp/dev:{index}/xmldoc:{doc_index}",
                        "value": template})
            if seed["nodes"]:
                return {"runtime_seed": seed}
    return {}


_MKDIR_P_LINE = re.compile(r"^\s*mkdir\s+-p\s*(.*)$")


def _init_runtime_dirs(rootfs: Path) -> list[str]:
    """Directories that vendor init scripts create but the image lacks.

    ``S19init.sh`` runs ``mkdir -p /var/htdocs/upnp ...`` at boot.  A
    rehosted session does not run vendor init, so the service script that
    later links ``soap.cgi`` under ``/var/htdocs/upnp`` would fail.  Only
    absolute, rootfs-safe paths from an init ``mkdir -p`` line that are
    still missing are returned; nothing outside the rootfs is touched.
    """
    missing: list[str] = []
    seen: set[str] = set()
    for relative in _INIT_CANDIDATES:
        path = _regular_file(rootfs, Path(relative))
        if path is None:
            continue
        try:
            if path.stat().st_size > _MAX_SERVICE_SCRIPT_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # ``mkdir -p`` is routinely split across lines (``mkdir -p`` then
        # the path on the next line), so join a dangling command first.
        joined: list[str] = []
        for line in text.splitlines():
            if joined and _MKDIR_P_LINE.match(joined[-1]) \
                    and not _MKDIR_P_LINE.match(joined[-1]).group(1).strip():
                joined[-1] += " " + line.strip()
                continue
            joined.append(line)
        for line in joined:
            match = _MKDIR_P_LINE.match(line)
            if match is None:
                continue
            for candidate in match.group(1).replace("\\", " ").split():
                candidate = candidate.strip('"\'')
                if not candidate.startswith("/"):
                    continue
                if not candidate.startswith("/"):
                    continue
                parts = PurePosixPath(candidate).parts[1:]
                if (not parts or any(part in {"", ".", ".."} for part in parts)
                        or candidate in seen):
                    continue
                seen.add(candidate)
                if _owned_directory(rootfs, Path(*parts)) is None \
                        and (rootfs.joinpath(*parts)).exists() is False:
                    missing.append(candidate)
    return missing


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


def _flatten_php_string(expression: str) -> str:
    """Flatten one PHP string expression into the text it would output.

    String literals are decoded in order; every ``$variable`` reference
    becomes a ``NUL`` placeholder so the caller can substitute it from the
    script's own assignments.  Anything that is not a string literal or a
    variable (function calls, operators) is dropped, which is what makes a
    ``fwrite("a",$START, "httpd -f ".$conf."\\n")`` line readable as the
    shell command it emits.
    """
    pieces: list[str] = []
    literal = re.compile(r'"((?:[^"\\]|\\.)*)"')
    position = 0
    for match in literal.finditer(expression):
        for variable in re.findall(r"\$(\w+)", expression[position:match.start()]):
            pieces.append(f"\x00{variable}\x00")
        pieces.append(match.group(1).replace("\\t", "\t").replace(
            "\\n", "\n").replace('\\"', '"').replace("\\\\", "\\"))
        position = match.end()
    for variable in re.findall(r"\$(\w+)", expression[position:]):
        pieces.append(f"\x00{variable}\x00")
    return "".join(pieces)


def _substitute_placeholders(text: str, assignments: dict[str, str]) -> str:
    """Resolve known variables; keep unknown ones as named placeholders.

    A variable built by concatenation (``$vdir = "/a/".$name``) has no
    plain string assignment.  It must survive this pass as ``NUL name
    NUL`` so a later, shape-specific rule can still resolve it.
    """
    def replace(match: re.Match) -> str:
        value = assignments.get(match.group(1))
        return f"\x00{match.group(1)}\x00" if value is None else value
    return re.sub("\x00(\\w+)\x00", replace, text)


def _render_php_text(text: str) -> str:
    """Flatten PHP that echoes configuration into plain configuration text.

    Vendor templates are PHP whose ``echo`` statements print a config file.
    Only string literals inside ``echo`` are known statically; each PHP
    variable is replaced by a NUL placeholder so the caller can tell
    "runtime value" apart from a literal.  Lines outside ``echo`` are kept
    verbatim, so a template that is plain text needs no special handling.
    """
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        echo = re.compile(r"\becho\b").search(text, index)
        if echo is None:
            out.append(text[index:])
            break
        out.append(text[index:echo.start()])
        index = echo.end()
        statement_end = text.find(";", index)
        if statement_end == -1:
            statement_end = length
        out.append(_flatten_php_string(text[index:statement_end]))
        index = statement_end + 1
    return "".join(out)


def _shell_word_value(word: str, assignments: dict[str, str]) -> str:
    """Resolve a shell/PHP word that may be ``$var`` or ``$var."..."``."""
    word = word.strip().strip('"\'')
    if word.startswith("$"):
        return assignments.get(word[1:].split(".")[0], "")
    return word


def _php_string_assignments(text: str) -> dict[str, str]:
    """Collect ``$name = "value";`` pairs from a vendor start script."""
    return {
        match.group(1): match.group(2)
        for match in re.finditer(
            r'\$(\w+)\s*=\s*"([^"\n]*)"\s*;', text)}


def _service_script_launches(rootfs: Path, service: str) -> list[dict]:
    """Collect ``daemon -f <config>`` lines from vendor service scripts.

    Vendor start scripts under ``etc/services`` and ``etc/init.d`` are the
    authoritative record of how a web daemon is started.  Only a bounded,
    textual scan is performed; scripts are never executed.  A config path
    held in a PHP variable is resolved through the script's own string
    assignments, so ``httpd -f $conf`` is understood.
    """
    launches: list[dict] = []
    seen_configs: set[str] = set()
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
            relative = entry.relative_to(rootfs)
            if _regular_file(rootfs, relative) is None:
                continue
            try:
                if entry.stat().st_size > _MAX_SERVICE_SCRIPT_BYTES:
                    continue
                text = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            assignments = _php_string_assignments(text)
            # Flattened text keyed by every config path it writes, so the
            # ``-f`` line can find the line that renders its config.
            script_text: dict[str, str] = {}
            for raw_line in text.splitlines():
                if '"' in raw_line:
                    flat = _substitute_placeholders(
                        _flatten_php_string(raw_line), assignments)
                else:
                    flat = raw_line
                for written in re.findall(r">\s*(/[\w./-]+)", flat):
                    script_text["/" + written.lstrip("/")] = flat
            for raw_line in text.splitlines():
                if not re.search(rf"\b{re.escape(service)}\b", raw_line):
                    continue
                # A plain shell line is used as written.  A PHP line that
                # emits a shell command through string literals is
                # flattened so it reads like the command the vendor runs.
                if '"' in raw_line:
                    line = _substitute_placeholders(
                        _flatten_php_string(raw_line), assignments)
                else:
                    line = raw_line
                match = _DAEMON_CONFIG_LAUNCH.search(line)
                if match is None or match.group(2) != service:
                    continue
                config = _shell_word_value(match.group(4), assignments)
                config_guest = "/" + config.lstrip("./")
                if not config or config_guest in seen_configs:
                    continue
                # The config is rendered on an earlier line of the same
                # script: ``... -P template > /var/run/httpd.conf``.
                generated = _GENERATED_CONFIG_TARGET.search(
                    script_text.get(config_guest, ""))
                generated_from = (
                    _shell_word_value(generated.group(1), assignments)
                    if generated is not None else None)
                launches.append({
                    "script": relative.as_posix(),
                    "config": config_guest,
                    "generated_from": generated_from,
                })
                seen_configs.add(config_guest)
            if len(launches) >= 8:
                return launches
    return launches


def _daemon_config_template(rootfs: Path, generated_config: str | None
                            ) -> Path | None:
    """Locate the vendor template that produces a generated configuration.

    ``HTTP.php`` renders ``/etc/services/HTTP/httpcfg.php`` into
    ``/var/run/httpd.conf``.  The template name is derived from the script
    line that writes the config; nothing is device specific.
    """
    if not generated_config:
        return None
    for directory_name in ("etc/services", "etc/scripts"):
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
            if generated_config not in text:
                continue
            for candidate in re.findall(r"xmldbc\s+-P\s+(/\S+)", text):
                path = _regular_file(rootfs, Path(candidate.lstrip("/")))
                if path is not None:
                    return path
    return None


def _called_server_function(text: str) -> str | None:
    """Name the server template function a config template actually calls.

    A vendor ``httpcfg.php`` defines several ``*_server()`` renderers and
    selects one at the bottom with ``if ($mode == "HTTP") http_server(...)``
    or a fallback call.  Rendering every definition would emit duplicate
    ``Alias /`` blocks, so only the function reached by a call is used.
    """
    # The dispatch lives in the last top-level ``<? ... ?>`` block, after
    # every ``function ..._server()`` definition.  A definition is not a
    # call, so skip it and look for an invocation in that block.
    blocks = list(re.finditer(r"<\?(?!xml)(.*?)(?:\?>|$)", text, re.DOTALL))
    if not blocks:
        return None
    # Definitions are not calls.  Among real calls the last one is the
    # unconditional fallback the vendor uses when no mode matches, which
    # is the plain HTTP server this runtime needs.
    calls = [
        match.group(1)
        for match in re.finditer(
            r"(?<!function\s)(?<![\w$])(\w+_server)\s*\(", blocks[-1].group(1))
        if not re.search(r"function\s+$", blocks[-1].group(1)[:match.start(1)])
    ]
    return calls[-1] if calls else None


def _function_source(text: str, name: str) -> str:
    """Return the body of a PHP function definition by name."""
    match = re.search(rf"function\s+{re.escape(name)}\s*\([^)]*\)\s*\{{", text)
    if match is None:
        return ""
    depth = 0
    for index in range(match.end() - 1, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[match.end():index]
    return ""


def _config_directives(
        template: Path) -> list[tuple[str, str, str, str]]:
    """Yield ``(alias, location, external_handler, extensions)``.

    The template is flattened to plain text first.  A ``Control`` block is
    walked line by line; nested braces are tracked so the PHP ``"."``
    concatenation noise never reaches the parser.  Only aliases whose
    ``Location`` or ``External`` handler exists in the rootfs are returned,
    and a NUL placeholder (a runtime-only value) makes the block unusable.
    """
    try:
        source = template.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    called = _called_server_function(source)
    if called is not None:
        body = _function_source(source, called)
        if body:
            source = body
    text = _render_php_text(source)
    directives: list[tuple[str, str, str, str]] = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        if not re.match(r"\s*Control\s*\{?\s*$", lines[index]):
            index += 1
            continue
        block, index = _brace_block(lines, index)
        alias = location = handler = extensions = ""
        for line in block:
            if "\x00" in line:
                continue
            stripped = line.strip()
            if stripped.startswith("Alias "):
                alias = stripped.split(None, 1)[1]
            elif stripped.startswith("Location "):
                location = stripped.split(None, 1)[1]
            elif stripped.startswith("External"):
                handler, extensions = _first_external_handler(block)
        if alias and (location or handler):
            directives.append((alias, location, handler, extensions))
    return directives


def _first_external_handler(block: list[str]) -> tuple[str, str]:
    """Return ``(handler, extensions)`` named after an ``External`` keyword.

    thttpd syntax is ``External { /path/handler { ext1 ext2 } }``.  An
    empty extension list is rendered as ``*`` so every request under the
    alias reaches the handler.
    """
    seen_external = False
    for line in block:
        if "\x00" in line:
            continue
        stripped = line.strip()
        if not seen_external:
            seen_external = stripped.startswith("External")
            continue
        match = re.match(r"(\S+)\s*\{([^}]*)\}", stripped)
        if match is not None:
            return match.group(1), " ".join(match.group(2).split())
    return "", ""


def _brace_block(lines: list[str], start: int) -> tuple[list[str], int]:
    """Return the body lines of the brace block starting at ``start``."""
    depth = 0
    body: list[str] = []
    index = start
    while index < len(lines):
        line = lines[index]
        for char in line:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return body, index + 1
        body.append(line)
        index += 1
    return body, index


def _global_control_block(text: str) -> list[str]:
    """Return the file-level ``Control { ... }`` block as plain lines.

    Mathopd needs the global block: it carries ``Types``, the ``Specials``
    that map the ``cgi`` extension to CGI execution, and any ``External``
    interpreters.  Without it a ``.cgi`` file under a ``Location`` is
    served as a download instead of being executed.  The block is taken
    from the top of the template, before the first PHP function, and is
    flattened so the vendor's ``<? echo "PathInfo Off" ?>`` becomes text.
    """
    head_end = text.find("function ")
    head = text if head_end == -1 else text[:head_end]
    flat = _render_php_text(head)
    flat_lines = flat.split("\n")
    for index, line in enumerate(flat_lines):
        if re.match(r"\s*Control\s*\{?\s*$", line):
            body, _stop = _brace_block(flat_lines, index)
            cleaned = [item for item in body
                       if item.strip() and "\x00" not in item]
            return ["Control", "{", *cleaned, "}"]
    return []


def _thttpd_config_from_template(rootfs: Path, template: Path) -> str | None:
    """Render a bounded Mathopd/thttpd-style config from a vendor template.

    The file-level part of the template (PID file, tuning, the global
    ``Control`` with its CGI ``Specials``) is copied.  For the ``Server``
    block only the ``*_server()`` function the template dispatches to is
    rendered, and each ``Control`` alias is kept only when its
    ``Location`` directory or ``External`` handler exists in the rootfs.
    PHP is never evaluated.
    """
    try:
        text = template.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if "Tuning" not in text or "Control" not in text:
        return None
    lines = ["Umask 026", "PIDFile /var/run/httpd.pid"]
    tuning = re.search(r"Tuning\s*\{[^}]*\}", text, re.DOTALL)
    if tuning is not None:
        lines.append(tuning.group(0))
    global_control = _global_control_block(text)
    if not global_control:
        return None
    lines.extend(["", *global_control])
    server = [
        "",
        "Server",
        "{",
        '\tServerName "repair"',
        '\tServerId "LAN-1"',
        "\tFamily inet",
        "\tAddress 0.0.0.0",
        "\tPort 80",
        "\tVirtual",
        "\t{",
        "\t\tAnyHost",
        "\t\tPriority 1",
    ]
    alias_lines: list[str] = []
    for alias, location, handler, extensions in _config_directives(template):
        body: list[str] = []
        if location:
            target = Path(location.lstrip("/"))
            if _directory(rootfs, target) is None \
                    and _regular_file(rootfs, target) is None:
                continue
            body.append(f"\t\t\tLocation {location}")
        if handler:
            handler_path = Path(handler.lstrip("/"))
            if _regular_file(rootfs, handler_path) is None:
                continue
            body.extend([
                "\t\t\tPathInfo On",
                "\t\t\tExternal",
                "\t\t\t{",
                f"\t\t\t\t{handler} {{ {extensions or '*'} }}",
                "\t\t\t}",
            ])
        if not body:
            continue
        alias_lines.extend([
            "\t\tControl",
            "\t\t{",
            f"\t\t\tAlias {alias}",
            *body,
            "\t\t}",
        ])
    if not alias_lines:
        return None
    return "\n".join(lines + server + alias_lines + ["\t}", "}"]) + "\n"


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
