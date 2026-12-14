"""Configuration helpers for the generic daemon profile."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .boot_plan_extensions import expand_lighttpd_config_text


def resolve_guest_file(root: Path, guest_path: str) -> Path | None:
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


def mathopd_server_blocks(conf_text: str) -> list[str]:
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


def lighttpd_config(self, runtime_config) -> str:
    """Build a minimal or vendor lighttpd configuration file for the session."""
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


def lighttpd_vendor_config(root: Path, runtime_config: dict, *, route) -> str:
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
    text = expand_lighttpd_config_text(
        Path(root), relative, source.read_text(encoding="utf-8", errors="replace"))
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
    result = re.sub(r'(?m)^(\s*server\.pid-file\s*=\s*).*$', r'\1"/tmp/lighttpd.pid"', result)
    result = re.sub(r'(?m)^(\s*server\.errorlog\s*=\s*).*$', r'\1"/tmp/error.log"', result)
    result = re.sub(r'(?m)^(\s*accesslog\.filename\s*=\s*).*$', r'\1"/tmp/access.log"', result)
    result = re.sub(r'(?m)^(\s*server\.upload-dirs\s*=\s*)\([^)]*\)', r'\1("/tmp")', result)
    result = re.sub(r'(?m)^(\s*var\.log_root\s*=\s*)"[^"]*"', r'\1"/tmp/log"', result)
    result = re.sub(r'(?m)^(\s*var\.cache_dir\s*=\s*)"[^"]*"', r'\1"/tmp"', result)
    result = re.sub(r'(?m)^(\s*var\.state_dir\s*=\s*)"[^"]*"', r'\1"/tmp"', result)
    result = re.sub(r'(?m)^\s*include_shell\s+.*$', "", result)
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
    result = route(root, result)
    if not result.strip():
        raise RuntimeError("Vendor lighttpd configuration became empty")
    return result


def fastcgi_subpath_routing(root: Path, text: str, *, resolve_guest_file) -> str:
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
        target = resolve_guest_file(root, bin_match.group(1))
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


_resolve_guest_file = resolve_guest_file
_mathopd_server_blocks = mathopd_server_blocks
_lighttpd_config = lighttpd_config
_lighttpd_vendor_config = lighttpd_vendor_config
_fastcgi_subpath_routing = fastcgi_subpath_routing
