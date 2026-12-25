"""Static service rules, vendor template renderers, and protocol launch helpers for boot-plan inference."""
from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

from ..protocol import (
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_GET_HEAD_PORT80,
    HTTP_ASCII_SOAP_MULTI_PORT,
    RTSP_ASCII_PORT554,
    UDP_DHCP_PORT67,
    UDP_L2TP_PORT1701,
    UDP_NETBIOS_PORT137,
    UDP_SNMP_V2C_GET_PORT161,
)

HTTPD_INI_CANDIDATES = ("etc/httpd.ini", "server/httpd.ini")
HTTPD_USAGE = re.compile(r"%s\s*\[Port\]\s*\[AuthType\]", re.IGNORECASE)


@dataclass(frozen=True)
class TargetRule:
    """Describe the selection criteria for a target in a boot plan."""

    path: str
    service: str
    protocol: str
    confidence: float


TARGET_RULES = (
    TargetRule("sbin/httpd", "httpd", HTTP_ASCII_GET_HEAD_PORT80, 0.72),
    TargetRule("usr/sbin/httpd", "httpd", HTTP_ASCII_GET_HEAD_PORT80, 0.68),
    TargetRule("bin/httpd", "httpd", HTTP_ASCII_GET_HEAD_PORT80, 0.66),
    TargetRule("bin/alphapd", "alphapd", HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80, 0.66),
    TargetRule("sbin/lighttpd", "lighttpd", HTTP_ASCII_GET_HEAD_PORT80, 0.68),
    TargetRule("usr/sbin/lighttpd", "lighttpd", HTTP_ASCII_GET_HEAD_PORT80, 0.64),
    TargetRule("bin/lighttpd", "lighttpd", HTTP_ASCII_GET_HEAD_PORT80, 0.66),
    TargetRule("usr/bin/lighttpd", "lighttpd", HTTP_ASCII_GET_HEAD_PORT80, 0.65),
    TargetRule("pfrm2.0/bin/lighttpd", "lighttpd", HTTP_ASCII_GET_HEAD_PORT80, 0.65),
    TargetRule("usr/sbin/mini_httpd", "mini_httpd", HTTP_ASCII_GET_HEAD_PORT80, 0.66),
    TargetRule("usr/sbin/nginx", "nginx", HTTP_ASCII_GET_HEAD_PORT80, 0.64),
    TargetRule("usr/sbin/uhttpd", "uhttpd", HTTP_ASCII_GET_HEAD_PORT80, 0.64),
    TargetRule("web/httpd", "httpd", HTTP_ASCII_GET_HEAD_PORT80, 0.60),
    TargetRule("userfs/bin/boa", "boa", HTTP_ASCII_GET_HEAD_PORT80, 0.62),
    TargetRule("bin/boa", "boa", HTTP_ASCII_GET_HEAD_PORT80, 0.62),
    TargetRule("sbin/rtspd", "rtsp", RTSP_ASCII_PORT554, 0.64),
    TargetRule("usr/sbin/rtspd", "rtsp", RTSP_ASCII_PORT554, 0.64),
    TargetRule("bin/rtspd", "rtsp", RTSP_ASCII_PORT554, 0.64),
    TargetRule("usr/sbin/snmpd", "snmpd", UDP_SNMP_V2C_GET_PORT161, 0.64),
    TargetRule("sbin/snmpd", "snmpd", UDP_SNMP_V2C_GET_PORT161, 0.64),
    TargetRule("bin/snmpd", "snmpd", UDP_SNMP_V2C_GET_PORT161, 0.62),
    TargetRule("sbin/miniupnpd", "miniupnpd", HTTP_ASCII_SOAP_MULTI_PORT, 0.58),
    TargetRule("usr/sbin/miniupnpd", "miniupnpd", HTTP_ASCII_SOAP_MULTI_PORT, 0.58),
    TargetRule("sbin/nmbd", "nmbd", UDP_NETBIOS_PORT137, 0.50),
    TargetRule("usr/sbin/nmbd", "nmbd", UDP_NETBIOS_PORT137, 0.50),
    TargetRule("usr/sbin/udhcpd", "udhcpd", UDP_DHCP_PORT67, 0.56),
    TargetRule("sbin/udhcpd", "udhcpd", UDP_DHCP_PORT67, 0.56),
    TargetRule("usr/sbin/l2tpd", "l2tpd", UDP_L2TP_PORT1701, 0.54),
    TargetRule("sbin/l2tpd", "l2tpd", UDP_L2TP_PORT1701, 0.54),
    TargetRule("usr/sbin/openl2tpd", "l2tpd", UDP_L2TP_PORT1701, 0.54),
    TargetRule("usr/sbin/xl2tpd", "l2tpd", UDP_L2TP_PORT1701, 0.54),
    TargetRule("usr/sbin/pppd", "pppd_l2tp", UDP_L2TP_PORT1701, 0.48),
)

INIT_CANDIDATES = (
    "sbin/rc",
    "etc/init.d/rcS",
    "etc/init.d/rc",
    "etc/rc.d/rcS",
    "etc/init.d/boot",
    "etc/rc.d/boot",
)
INIT_DIRECTORIES = ("etc/init.d", "etc/rc.d")
CONFIG_RULES = {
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
LIGHTTPD_MODULE_DIR = re.compile(
    r"^\s*(?:PATH_LIB|LIGHTTPD_LIB|MODULE_PATH|MODULE_DIR)\s*=\s*([\"']?)([\w./-]+)\1",
    re.MULTILINE,
)
PRESTART_RULES = {
    "bin/alphapd": ("bin/nvram_daemon",),
}
SERVICE_SCRIPT_DIRECTORIES = (
    "etc/services",
    "etc/scripts",
    "etc/init.d",
    "etc/rc.d",
)
MAX_SERVICE_SCRIPT_BYTES = 256 * 1024
DAEMON_CONFIG_LAUNCH = re.compile(
    r"(?<![\w./-])((?:\./|/)?[\w./-]+/)?(httpd|lighttpd|nginx|uhttpd)"
    r"((?:\s+-{1,2}[\w-]+(?:\s+[\w./-]+)?){0,3})\s+-f\s+(\S+)"
)
GENERATED_CONFIG_TARGET = re.compile(r">\s*([\w$./-]+\.conf|\$\w+)\b")
THHTTPD_FOREGROUND_USAGE = re.compile(
    r"usage:\s*%s\s*\[\s*-([a-z]*)n([a-z]*)\s*\]", re.IGNORECASE
)
SVCHLPER_RENDER = re.compile(
    r"xmldbc\s+-P\s+/etc/services/\$2\.php\s+-V\s+START=(\S+)"
)
XMDB_LAUNCH = re.compile(
    r"^\s*(?:/\S+/)?xmldb\s+(-n\s+\S+(?:\s+-\w+)*)"
    r"(?:\s*>+\s*\S+(?:\s+2>&1)?)?\s*&?\s*$"
)
IMAGE_SIGN_ASSIGN = re.compile(r"image_sign\s*=\s*`cat\s+(\S+)`")
DBLOAD_DEFAULT = re.compile(r"xmldbc\s+-L\s+(\S+)")
MKDIR_P_LINE = re.compile(r"^\s*mkdir\s+-p\s*(.*)$")


def safe_relative_path(value: str) -> Path | None:
    """Validate and return a rootfs-relative Path, or None when unsafe."""
    if not isinstance(value, str) or not value.strip() or "\\" in value or "\x00" in value:
        return None
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(
        part in {"", ".", ".."} for part in path.parts
    ):
        return None
    return Path(*path.parts)


def regular_rootfs_file(rootfs: Path, relative: Path) -> Path | None:
    """Resolve a regular file inside rootfs without crossing symlinks."""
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


def rootfs_directory(rootfs: Path, relative: Path) -> Path | None:
    """Return path when relative names a non-symlink directory inside rootfs."""
    path = rootfs / relative
    try:
        mode = path.lstat().st_mode
    except OSError:
        return None
    if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        return None
    return path


def owned_rootfs_directory(rootfs: Path, relative: Path) -> Path | None:
    """Return directory path when owned inside rootfs without symlinks."""
    return rootfs_directory(rootfs, relative)


def rootfs_regular_or_link(rootfs: Path, relative: Path) -> bool:
    """Return True for a regular file or symlink resolving to one inside rootfs."""
    path = rootfs / relative
    try:
        if path.is_symlink():
            resolved = path.resolve()
            root = rootfs.resolve()
            return (
                resolved.is_relative_to(root)
                and resolved.is_file()
                and not resolved.is_symlink()
            )
        return path.is_file()
    except OSError:
        return False


def flatten_php_string(expression: str) -> str:
    """Flatten one PHP string expression into the text it would output."""
    pieces: list[str] = []
    literal = re.compile(r'"((?:[^"\\]|\\.)*)"')
    position = 0
    for match in literal.finditer(expression):
        for variable in re.findall(r"\$(\w+)", expression[position:match.start()]):
            pieces.append(f"\x00{variable}\x00")
        pieces.append(
            match.group(1)
            .replace("\\t", "\t")
            .replace("\\n", "\n")
            .replace('\\"', '"')
            .replace("\\\\", "\\")
        )
        position = match.end()
    for variable in re.findall(r"\$(\w+)", expression[position:]):
        pieces.append(f"\x00{variable}\x00")
    return "".join(pieces)


def substitute_placeholders(text: str, assignments: dict[str, str]) -> str:
    """Resolve known variables and preserve unknown ones as named placeholders."""

    def replace(match: re.Match) -> str:
        value = assignments.get(match.group(1))
        return f"\x00{match.group(1)}\x00" if value is None else value

    return re.sub("\x00(\\w+)\x00", replace, text)


def render_php_text(text: str) -> str:
    """Flatten PHP echo statements into plain configuration text."""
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
        out.append(flatten_php_string(text[index:statement_end]))
        index = statement_end + 1
    return "".join(out)


def shell_word_value(word: str, assignments: dict[str, str]) -> str:
    """Resolve a shell/PHP word that may reference a variable."""
    word = word.strip().strip('"\'')
    if word.startswith("$"):
        return assignments.get(word[1:].split(".")[0], "")
    return word


def php_string_assignments(text: str) -> dict[str, str]:
    """Collect $name = "value"; pairs from a vendor start script."""
    return {
        match.group(1): match.group(2)
        for match in re.finditer(r'\$(\w+)\s*=\s*"([^"\n]*)"\s*;', text)
    }


def service_script_launches(rootfs: Path, service: str) -> list[dict]:
    """Collect daemon -f <config> lines from vendor service scripts."""
    launches: list[dict] = []
    seen_configs: set[str] = set()
    for directory_name in SERVICE_SCRIPT_DIRECTORIES:
        directory = owned_rootfs_directory(rootfs, Path(directory_name))
        if directory is None:
            continue
        try:
            entries = sorted(
                (item for item in directory.rglob("*") if item.is_file() and not item.is_symlink()),
                key=lambda item: item.as_posix(),
            )
        except OSError:
            continue
        for entry in entries:
            relative = entry.relative_to(rootfs)
            if regular_rootfs_file(rootfs, relative) is None:
                continue
            try:
                if entry.stat().st_size > MAX_SERVICE_SCRIPT_BYTES:
                    continue
                text = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            assignments = php_string_assignments(text)
            script_text: dict[str, str] = {}
            for raw_line in text.splitlines():
                flat = (
                    substitute_placeholders(flatten_php_string(raw_line), assignments)
                    if '"' in raw_line
                    else raw_line
                )
                for written in re.findall(r">\s*(/[\w./-]+)", flat):
                    script_text["/" + written.lstrip("/")] = flat
            for raw_line in text.splitlines():
                if not re.search(rf"\b{re.escape(service)}\b", raw_line):
                    continue
                line = (
                    substitute_placeholders(flatten_php_string(raw_line), assignments)
                    if '"' in raw_line
                    else raw_line
                )
                match = DAEMON_CONFIG_LAUNCH.search(line)
                if match is None or match.group(2) != service:
                    continue
                config = shell_word_value(match.group(4), assignments)
                config_guest = "/" + config.lstrip("./")
                if not config or config_guest in seen_configs:
                    continue
                generated = GENERATED_CONFIG_TARGET.search(script_text.get(config_guest, ""))
                generated_from = (
                    shell_word_value(generated.group(1), assignments)
                    if generated is not None
                    else None
                )
                launches.append({
                    "script": relative.as_posix(),
                    "config": config_guest,
                    "generated_from": generated_from,
                })
                seen_configs.add(config_guest)
            if len(launches) >= 8:
                return launches
    return launches


def daemon_config_template(rootfs: Path, generated_config: str | None) -> Path | None:
    """Locate the vendor template that produces a generated configuration."""
    if not generated_config:
        return None
    for directory_name in ("etc/services", "etc/scripts"):
        directory = owned_rootfs_directory(rootfs, Path(directory_name))
        if directory is None:
            continue
        try:
            entries = sorted(
                (item for item in directory.rglob("*") if item.is_file() and not item.is_symlink()),
                key=lambda item: item.as_posix(),
            )
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.stat().st_size > MAX_SERVICE_SCRIPT_BYTES:
                    continue
                text = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if generated_config not in text:
                continue
            for candidate in re.findall(r"xmldbc\s+-P\s+(/\S+)", text):
                path = regular_rootfs_file(rootfs, Path(candidate.lstrip("/")))
                if path is not None:
                    return path
    return None


def called_server_function(text: str) -> str | None:
    """Name the *_server() renderer function invoked in a PHP config template."""
    blocks = list(re.finditer(r"<\?(?!xml)(.*?)(?:\?>|$)", text, re.DOTALL))
    if not blocks:
        return None
    calls = [
        match.group(1)
        for match in re.finditer(
            r"(?<!function\s)(?<![\w$])(\w+_server)\s*\(", blocks[-1].group(1)
        )
        if not re.search(r"function\s+$", blocks[-1].group(1)[:match.start(1)])
    ]
    return calls[-1] if calls else None


def function_source(text: str, name: str) -> str:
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


def brace_block(lines: list[str], start: int) -> tuple[list[str], int]:
    """Return the body lines of the brace block starting at start."""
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


def first_external_handler(block: list[str]) -> tuple[str, str]:
    """Return (handler, extensions) named after an External keyword."""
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


def config_directives(template: Path) -> list[tuple[str, str, str, str]]:
    """Yield (alias, location, external_handler, extensions) tuples from a template."""
    try:
        source = template.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    called = called_server_function(source)
    if called is not None:
        body = function_source(source, called)
        if body:
            source = body
    text = render_php_text(source)
    directives: list[tuple[str, str, str, str]] = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        if not re.match(r"\s*Control\s*\{?\s*$", lines[index]):
            index += 1
            continue
        block, index = brace_block(lines, index)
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
                handler, extensions = first_external_handler(block)
        if alias and (location or handler):
            directives.append((alias, location, handler, extensions))
    return directives


def global_control_block(text: str) -> list[str]:
    """Return the file-level Control { ... } block as plain lines."""
    head_end = text.find("function ")
    head = text if head_end == -1 else text[:head_end]
    flat = render_php_text(head)
    flat_lines = flat.split("\n")
    for index, line in enumerate(flat_lines):
        if re.match(r"\s*Control\s*\{?\s*$", line):
            body, _stop = brace_block(flat_lines, index)
            cleaned = [item for item in body if item.strip() and "\x00" not in item]
            return ["Control", "{", *cleaned, "}"]
    return []


def thttpd_config_from_template(rootfs: Path, template: Path) -> str | None:
    """Render a bounded Mathopd/thttpd config from a vendor template."""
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
    global_control = global_control_block(text)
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
    for alias, location, handler, extensions in config_directives(template):
        body: list[str] = []
        if location:
            target = Path(location.lstrip("/"))
            if rootfs_directory(rootfs, target) is None and regular_rootfs_file(rootfs, target) is None:
                continue
            body.append(f"\t\t\tLocation {location}")
        if handler:
            handler_path = Path(handler.lstrip("/"))
            if regular_rootfs_file(rootfs, handler_path) is None:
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
        alias_lines.extend(["\t\tControl", "\t\t{", f"\t\t\tAlias {alias}", *body, "\t\t}"])
    if not alias_lines:
        return None
    return "\n".join(lines + server + alias_lines + ["\t}", "}"]) + "\n"


def vendor_service_for_daemon(rootfs: Path, daemon: str) -> str | None:
    """Name the vendor service whose start script launches daemon."""
    directory = owned_rootfs_directory(rootfs, Path("etc/services"))
    if directory is None:
        return None
    for entry in sorted(directory.glob("*.php")):
        path = regular_rootfs_file(rootfs, entry.relative_to(rootfs))
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        assignments = php_string_assignments(text)
        for raw_line in text.splitlines():
            line = (
                substitute_placeholders(flatten_php_string(raw_line), assignments)
                if '"' in raw_line
                else raw_line
            )
            match = DAEMON_CONFIG_LAUNCH.search(line)
            if match is not None and match.group(2) == daemon:
                return entry.stem
    return None


def links_cgi(text: str, cgis: list[Path]) -> bool:
    """Return True when a service script symlinks one of cgis into the served tree."""
    needles = {"/" + cgi.as_posix() for cgi in cgis}
    for raw_line in text.splitlines():
        if "ln" not in raw_line:
            continue
        line = raw_line.replace('"', " ").replace("'", " ").replace(",", " ")
        if any(needle in line for needle in needles):
            return True
    return False


def linked_cgi_targets(rootfs: Path) -> list[Path]:
    """Collect CGI executables that vendor services link into the served tree."""
    targets: list[Path] = []
    directory = owned_rootfs_directory(rootfs, Path("etc/services"))
    if directory is None:
        return targets
    for entry in sorted(directory.rglob("*.php")):
        path = regular_rootfs_file(rootfs, entry.relative_to(rootfs))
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
                relative = safe_relative_path(word.lstrip("/"))
                if (
                    relative is not None
                    and regular_rootfs_file(rootfs, relative) is not None
                    and relative not in targets
                ):
                    targets.append(relative)
    return targets


def service_script_launches_daemon(text: str, daemon: str) -> bool:
    """Return True when a rendered service script directly starts daemon."""
    name = daemon.rsplit("/", 1)[-1]
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        words = line.replace('"', " ").replace("'", " ").split()
        if words and (words[0] == name or words[0].endswith("/" + name)):
            return True
    return False


def vendor_prerequisites(
    rootfs: Path,
    service: str,
    interface: str | None = None,
    cgis: list[Path] | None = None,
) -> dict:
    """Identify prerequisite vendor services that re-render the web service."""
    directory = owned_rootfs_directory(rootfs, Path("etc/services"))
    if directory is None:
        return {}
    daemon = next(
        (
            rule.path
            for rule in TARGET_RULES
            if rule.service == service and regular_rootfs_file(rootfs, Path(rule.path)) is not None
        ),
        None,
    )
    restart = re.compile(rf"service\s+{re.escape(service)}\s+restart")
    prerequisites: list[str] = []

    def restarts_service(text: str) -> bool:
        if restart.search(text):
            return not cgis or links_cgi(text, cgis)
        for match in re.finditer(r'include\s+"(/[^"]+)"', text):
            helper = regular_rootfs_file(rootfs, Path(match.group(1).lstrip("/")))
            if helper is None:
                continue
            try:
                helper_text = helper.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if restart.search(helper_text):
                return not cgis or links_cgi(helper_text, cgis) or links_cgi(text, cgis)
        return False

    for entry in sorted(directory.glob("*.php")):
        if entry.stem == service or entry.stem.startswith(service + "."):
            continue
        if interface is not None and "." in entry.stem and entry.stem.rsplit(".", 1)[1] != interface:
            continue
        path = regular_rootfs_file(rootfs, entry.relative_to(rootfs))
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if daemon is not None and service_script_launches_daemon(text, daemon):
            continue
        if restarts_service(text) and entry.stem not in prerequisites:
            prerequisites.append(entry.stem)
    return {"prerequisites": prerequisites} if prerequisites else {}


def vendor_runtime_seed(rootfs: Path) -> dict:
    """Derive runtime interface/UPnP seeds from static defaultvalue.xml definitions."""
    for candidate in ("etc/defnodes/defaultvalue.xml", "etc/config/defaultvalue.xml"):
        path = regular_rootfs_file(rootfs, Path(candidate))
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
            if (
                uid
                and address
                and address.strip()
                and entry.findtext("addrtype") == "ipv4"
                and entry.findtext("ipv4/static") == "1"
            ):
                static_addresses[uid.strip()] = address.strip()
        templates = (
            sorted(
                item.name[:-len(".php")] if item.name.endswith(".php") else item.name
                for item in (rootfs / "htdocs" / "upnpdevdesc").glob("*")
                if item.is_file() and not item.is_symlink()
            )
            if (rootfs / "htdocs" / "upnpdevdesc").is_dir()
            else []
        )
        for inf in root.iter("inf"):
            uid = inf.findtext("uid")
            phyinf = inf.findtext("phyinf")
            web = inf.findtext("web")
            upnp_count = inf.findtext("upnp/count")
            if (
                not uid
                or not phyinf
                or not web
                or not upnp_count
                or not upnp_count.strip().isdigit()
                or int(upnp_count.strip()) <= 0
            ):
                continue
            address = static_addresses.get((inf.findtext("inet") or "").strip())
            if not address:
                continue
            entries = [
                item.text.strip()
                for item in inf.iter("entry")
                if item.text and item.text.strip() and item.findtext("uid") is None
            ]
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
                seed["nodes"].append({"path": f"/runtime/upnp/dev:{index}/deviceType", "value": entry})
                for doc_index, template in enumerate(templates, start=1):
                    seed["nodes"].append({
                        "path": f"/runtime/upnp/dev:{index}/xmldoc:{doc_index}",
                        "value": template,
                    })
            if seed["nodes"]:
                return {"runtime_seed": seed}
    return {}


def init_runtime_dirs(rootfs: Path) -> list[str]:
    """Collect rootfs-missing directories created by mkdir -p lines in init scripts."""
    missing: list[str] = []
    seen: set[str] = set()
    for relative in INIT_CANDIDATES:
        path = regular_rootfs_file(rootfs, Path(relative))
        if path is None:
            continue
        try:
            if path.stat().st_size > MAX_SERVICE_SCRIPT_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        joined: list[str] = []
        for line in text.splitlines():
            prev_match = MKDIR_P_LINE.match(joined[-1]) if joined else None
            if prev_match is not None and not prev_match.group(1).strip():
                joined[-1] += " " + line.strip()
                continue
            joined.append(line)
        for line in joined:
            match = MKDIR_P_LINE.match(line)
            if match is None:
                continue
            for candidate in match.group(1).replace("\\", " ").split():
                candidate = candidate.strip('"\'')
                if not candidate.startswith("/"):
                    continue
                parts = PurePosixPath(candidate).parts[1:]
                if not parts or any(part in {"", ".", ".."} for part in parts) or candidate in seen:
                    continue
                seen.add(candidate)
                if (
                    owned_rootfs_directory(rootfs, Path(*parts)) is None
                    and (rootfs.joinpath(*parts)).exists() is False
                ):
                    missing.append(candidate)
    return missing


def vendor_service_chain(
    rootfs: Path, service: str, cgis: list[Path] | None = None
) -> dict | None:
    """Describe the vendor service start chain from rootfs scripts when present."""
    helper_path = regular_rootfs_file(rootfs, Path("etc/services/svchlper"))
    if helper_path is None:
        return None
    try:
        helper_text = helper_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if SVCHLPER_RENDER.search(helper_text) is None:
        return None
    service = vendor_service_for_daemon(rootfs, service) or service
    if regular_rootfs_file(rootfs, Path(f"etc/services/{service}.php")) is None:
        return None
    xmldb = next(
        (c for c in ("usr/sbin/xmldb", "sbin/xmldb") if regular_rootfs_file(rootfs, Path(c)) is not None),
        None,
    )
    xmldbc = next(
        (c for c in ("usr/sbin/xmldbc", "sbin/xmldbc") if rootfs_regular_or_link(rootfs, Path(c))),
        None,
    )
    if xmldb is None or xmldbc is None:
        return None
    database_argv: list[str] | None = None
    root_name_file: str | None = None
    default_value: str | None = None
    init_scripts: list[Path] = []
    for directory_name in INIT_DIRECTORIES:
        directory = owned_rootfs_directory(rootfs, Path(directory_name))
        if directory is None:
            continue
        init_scripts.extend(
            entry
            for entry in sorted(directory.iterdir())
            if regular_rootfs_file(rootfs, entry.relative_to(rootfs)) is not None
        )
    for path in init_scripts:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if database_argv is None:
                match = XMDB_LAUNCH.match(line)
                if match is not None:
                    database_argv = match.group(1).split()
            if root_name_file is None:
                match = IMAGE_SIGN_ASSIGN.search(line)
                if match is not None:
                    root_name_file = match.group(1)
        if root_name_file is not None and regular_rootfs_file(rootfs, Path(root_name_file.lstrip("/"))) is None:
            root_name_file = None
    for relative in ("etc/scripts/dbload.sh", "etc/init.d/rcS"):
        path = regular_rootfs_file(rootfs, Path(relative))
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = DBLOAD_DEFAULT.search(text)
        if match is not None and regular_rootfs_file(rootfs, Path(match.group(1).lstrip("/"))) is not None:
            default_value = match.group(1)
            break
    if not database_argv or root_name_file is None or default_value is None:
        return None
    seed = vendor_runtime_seed(rootfs)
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
        **vendor_prerequisites(rootfs, service, interface, cgis),
        **seed,
    }


def rtsp_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build bounded launch metadata for a standalone RTSP daemon on port 554."""
    argv = ["/" + relative.as_posix()]
    config = next(
        (
            cand
            for cand in ("etc/rtspd.conf", "etc/rtsp.conf", "etc_ro/rtspd.conf")
            if regular_rootfs_file(rootfs, Path(cand)) is not None
        ),
        None,
    )
    if config is not None:
        try:
            raw = (rootfs / relative).read_bytes()
        except OSError:
            raw = b""
        if (not raw.startswith(b"\x7fELF")
                or re.search(rb"(?:^|[\x00\s\[])-[A-Za-z0-9]*c\b", raw) is not None):
            argv.extend(["-c", "/" + config])
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": argv,
            "port": 554,
            "readiness_path": "*",
            "runtime_dirs": ["/var/run", "/tmp"],
        },
        "launch_evidence": [
            f"bounded RTSP daemon default on TCP port 554 ({relative.as_posix()})",
        ],
    }


def snmpd_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build bounded launch metadata for a foreground SNMP agent on UDP port 161."""
    config = next(
        (
            cand
            for cand in ("etc/snmp/snmpd.conf", "etc/snmpd.conf", "etc_ro/snmpd.conf")
            if regular_rootfs_file(rootfs, Path(cand)) is not None
        ),
        None,
    )
    runtime_state: list[dict[str, str]] = []
    runtime_dirs: list[str] = []
    if config is not None:
        argv = ["/" + relative.as_posix(), "-f", "-Lo", "-c", "/" + config]
    else:
        argv = ["/" + relative.as_posix(), "-c", "/var/snmpd.conf", "-f", "-Le", "udp:161"]
        runtime_state.append({
            "path": "var/snmpd.conf",
            "content": "rocommunity public default .1\n",
        })
        runtime_dirs.extend(["/var", "/var/run", "/var/net-snmp"])
    prestart_fields: dict[str, object] = {}
    evidence = [
        f"foreground SNMP agent configuration on UDP port 161 ({relative.as_posix()})",
    ]
    xmldb = rootfs / "usr" / "sbin" / "xmldb"
    sign_file = rootfs / "etc" / "config" / "image_sign"
    try:
        xmldb_is_elf = xmldb.is_file() and not xmldb.is_symlink() and xmldb.read_bytes()[:4] == b"\x7fELF"
    except OSError:
        xmldb_is_elf = False
    if xmldb_is_elf and sign_file.is_file() and not sign_file.is_symlink():
        try:
            sign = sign_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            sign = ""
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", sign):
            prestart_fields = {
                "prestart": ["/usr/sbin/xmldb"],
                "prestart_args": {
                    "/usr/sbin/xmldb": [
                        "-n", sign, "-t", "-s", "/tmp/xmldb_sock", "-p", "/tmp/xmldb.pid",
                    ],
                },
            }
            evidence.append(f"prestart /usr/sbin/xmldb with image_sign={sign}")
    launch: dict[str, object] = {
        "mode": "direct-daemon",
        "argv": argv,
        "port": 161,
        "transport": "udp",
        "readiness_path": "/",
        **({"runtime_state": runtime_state} if runtime_state else {}),
        **({"runtime_dirs": runtime_dirs} if runtime_dirs else {}),
        **prestart_fields,
    }
    return {
        "launch": launch,
        "launch_evidence": evidence,
    }


def miniupnpd_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build bounded launch metadata for a foreground UPnP SOAP miniupnpd daemon."""
    binary = rootfs / relative
    has_nvram = False
    has_int_ifname = False
    try:
        data = binary.read_bytes()
        has_nvram = b"nvram_get" in data
        has_int_ifname = b"int_ifname" in data
    except OSError:
        pass
    if_name = "dummy0" if has_int_ifname else "lo"
    argv = ["/" + relative.as_posix()]
    if has_int_ifname:
        argv.extend(["-f", "/etc/miniupnpd.conf"])
    argv.extend([
        "-i", if_name,
        "-o", "127.0.0.1",
        "-a", "127.0.0.1",
        "-p", "5000",
        "-u", "11111111-2222-3333-4444-555555555555",
        "-P", "/tmp/miniupnpd.pid",
        "-d",
    ])
    launch: dict[str, object] = {
        "mode": "direct-daemon",
        "argv": argv,
        "port": 5000,
        "readiness_path": "/rootDesc.xml",
        "runtime_dirs": ["/var/etc", "/var/run", "/var/tmp", "/tmp"],
        "ipv6_disable_shim": True,
        **({"runtime_state": [{
            "path": "etc/miniupnpd.conf",
            "content": (
                "ext_ifname=dummy0\n"
                "int_ifname=dummy0\n"
                "listening_ip=127.0.0.1\n"
                "port=5000\n"
                "uuid=11111111-2222-3333-4444-555555555555\n"
                "enable_upnp=yes\n"
            ),
        }]} if has_int_ifname else {}),
        **({"nvram_shim": True} if has_nvram else {}),
    }
    return {
        "launch": launch,
        "launch_evidence": [
            f"foreground miniupnpd HTTP/SOAP configuration on TCP port 5000 ({relative.as_posix()})",
        ],
    }


def nmbd_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build bounded launch metadata for a NetBIOS Name Service UDP daemon."""
    del rootfs
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": ["/" + relative.as_posix(), "router"],
            "port": 137,
            "transport": "udp",
            "readiness_path": "/",
            "runtime_dirs": ["/var/run", "/tmp"],
        },
        "launch_evidence": [
            f"bounded NetBIOS Name Service daemon on UDP port 137 ({relative.as_posix()})",
        ],
    }


def udhcpd_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build bounded launch metadata for an isolated udhcpd DHCPv4 server."""
    del rootfs
    conf_content = "\n".join([
        "start 192.168.0.100",
        "end 192.168.0.200",
        "interface lo",
        "lease_file /var/run/udhcpd.leases",
        "pidfile /var/run/udhcpd.pid",
        "",
    ])
    return {
        "launch": {
            "mode": "daemon-with-rendered-config",
            "argv": ["/" + relative.as_posix(), "/var/etc/udhcpd.conf"],
            "config": "/var/etc/udhcpd.conf",
            "port": 67,
            "transport": "udp",
            "readiness_path": "/",
            "runtime_state": [{"path": "var/etc/udhcpd.conf", "content": conf_content}],
            "runtime_dirs": ["/var/etc", "/var/run", "/var/lib/misc", "/tmp"],
        },
        "launch_evidence": [
            f"bounded udhcpd DHCPv4 server configuration on UDP port 67 ({relative.as_posix()})",
        ],
    }


def pppd_l2tp_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build bounded launch metadata for a pppd.alpha L2TPv2 WAN client."""
    del rootfs
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": [
                "/" + relative.as_posix(),
                "pty_l2tp",
                "l2tp_peer",
                "192.0.2.1",
                "l2tp_port",
                "1701",
                "nodetach",
            ],
            "port": 1701,
            "transport": "udp",
            "readiness_path": "/",
            "ppp_shim": True,
            "client_mode": True,
            "runtime_dirs": ["/var/run", "/tmp"],
        },
        "launch_evidence": [
            f"bounded pppd L2TPv2 client configuration targeting 192.0.2.1:1701 ({relative.as_posix()})",
        ],
    }


def l2tpd_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build bounded launch metadata for an L2TPv2 control daemon on UDP port 1701."""
    del rootfs
    name = relative.name.lower()
    if "openl2tp" in name:
        argv = ["/" + relative.as_posix(), "-f"]
    elif "xl2tp" in name:
        argv = ["/" + relative.as_posix(), "-D"]
    else:
        argv = ["/" + relative.as_posix(), "-d"]
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": argv,
            "port": 1701,
            "transport": "udp",
            "readiness_path": "/",
            "runtime_dirs": ["/var/run", "/tmp"],
        },
        "launch_evidence": [
            f"bounded L2TPv2 control daemon on UDP port 1701 ({relative.as_posix()})",
        ],
    }
