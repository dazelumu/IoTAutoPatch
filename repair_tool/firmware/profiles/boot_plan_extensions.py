"""Boot-plan helpers for lighttpd includes, CSMan daemons, and mini_httpd CGIs."""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path, PurePosixPath

from .csman_shim import detect_csman_daemon

_LIGHTTPD_INCLUDE_RE = re.compile(r'^\s*include\s+"([^"]+)"\s*$', re.MULTILINE)
_LIGHTTPD_VAR_ASSIGN_RE = re.compile(
    r'^\s*var\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"\s*$',
    re.MULTILINE,
)
_LIGHTTPD_VAR_JOIN_RE = re.compile(
    r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*"([^"]*)"\s*$',
    re.MULTILINE,
)
_LIGHTTPD_CONFD_DIRS = ("etc/conf.d", "mnt/lighttpd/conf.d", "etc/lighttpd/conf.d")
_LIGHTTPD_MOD_SEARCH_DIRS = (
    "etc_ro/lighttpd/lib",
    "lib",
    "usr/lib/lighttpd",
    "usr/local/lib",
    "usr/lib",
    "lib/lighttpd",
)


def _resolve_include_file(rootfs: Path, current_dir: Path, target: str) -> Path | None:
    rel = target.lstrip("/")
    if not rel or ".." in PurePosixPath(rel).parts:
        return None
    candidates = [current_dir / rel, rootfs / rel]
    for base in _LIGHTTPD_CONFD_DIRS:
        if rel.startswith("conf.d/"):
            candidates.append(rootfs / base / rel[len("conf.d/"):])
        candidates.append(rootfs / base / Path(rel).name)
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved.is_file() and rootfs.resolve() in resolved.parents:
            return resolved
    return None


def expand_lighttpd_config_text(
        rootfs: Path,
        config_rel: str,
        text: str,
        *,
        _seen: set[Path] | None = None,
) -> str:
    """Inline static ``include`` directives so modules and CGI maps are visible."""
    seen = set(_seen or ())
    current = (rootfs / config_rel.lstrip("/")).resolve()
    seen.add(current)
    out: list[str] = []
    pos = 0
    for match in _LIGHTTPD_INCLUDE_RE.finditer(text):
        out.append(text[pos:match.start()])
        inc_path = _resolve_include_file(rootfs, current.parent, match.group(1))
        if inc_path is not None and inc_path not in seen and inc_path.stat().st_size <= 256 * 1024:
            seen.add(inc_path)
            inc_rel = inc_path.relative_to(rootfs.resolve()).as_posix()
            inc_text = inc_path.read_text(encoding="utf-8", errors="replace")
            out.append(expand_lighttpd_config_text(rootfs, inc_rel, inc_text, _seen=seen))
        pos = match.end()
    out.append(text[pos:])
    return "\n".join(out)


def find_lighttpd_module_dir(rootfs: Path) -> str | None:
    """Locate lighttpd's module directory directly when init scripts omit it."""
    for rel in _LIGHTTPD_MOD_SEARCH_DIRS:
        candidate = rootfs / rel
        if not candidate.is_dir() or candidate.is_symlink():
            continue
        if any(
            (candidate / mod).is_file()
            for mod in ("mod_indexfile.so", "mod_cgi.so", "mod_fastcgi.so")
        ):
            return "/" + rel.strip("/") + "/"
    return None


def lighttpd_vars(text: str) -> dict[str, str]:
    """Extract simple string variable definitions from a lighttpd config."""
    variables = {"server_root": "/www"}
    for match in _LIGHTTPD_VAR_ASSIGN_RE.finditer(text):
        variables[match.group(1)] = match.group(2)
    for match in _LIGHTTPD_VAR_JOIN_RE.finditer(text):
        base = variables.get(match.group(2))
        if base is not None:
            variables[match.group(1)] = base + match.group(3)
    return variables


def resolve_lighttpd_cgi_paths(rootfs: Path, text: str) -> list[str]:
    """Resolve CGI handler ELF paths including ``var + 'file.cgi'`` expressions."""
    variables = lighttpd_vars(text)
    found: list[str] = []
    for raw in re.findall(r'"[^"]*"\s*=>\s*([^,\n)]+)', text):
        expr = raw.strip()
        lit_match = re.fullmatch(r'"([^"]+)"', expr)
        if lit_match:
            candidate = lit_match.group(1)
        else:
            join_match = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*"([^"]+)"', expr)
            if not join_match:
                continue
            prefix = variables.get(join_match.group(1))
            if prefix is None:
                continue
            candidate = prefix + join_match.group(2)
        if not candidate.startswith("/"):
            continue
        rel = candidate.lstrip("/")
        if ".." in PurePosixPath(rel).parts:
            continue
        path = rootfs / rel
        if path.exists():
            resolved = path.resolve()
            if resolved.is_file() and rootfs.resolve() in resolved.parents:
                found.append("/" + resolved.relative_to(rootfs.resolve()).as_posix())
        else:
            base_name = Path(rel).name
            for fallback_dir in ("usr/bin", "bin", "usr/sbin", "sbin"):
                fb = rootfs / fallback_dir / base_name
                if fb.is_file() and not fb.is_symlink():
                    found.append("/" + (fb.relative_to(rootfs)).as_posix())
                    break
    return list(dict.fromkeys(found))


def missing_lighttpd_cgi_symlinks(rootfs: Path, text: str) -> list[dict]:
    """Return missing CGI symlink specs (e.g. ``/www/my_cgi.cgi -> /usr/bin/my_cgi.cgi``)."""
    variables = lighttpd_vars(text)
    symlinks: list[dict] = []
    seen: set[str] = set()
    for raw in re.findall(r'"[^"]*"\s*=>\s*([^,\n)]+)', text):
        expr = raw.strip()
        lit_match = re.fullmatch(r'"([^"]+)"', expr)
        if lit_match:
            candidate = lit_match.group(1)
        else:
            join_match = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*"([^"]+)"', expr)
            if not join_match:
                continue
            prefix = variables.get(join_match.group(1))
            if prefix is None:
                continue
            candidate = prefix + join_match.group(2)
        if not candidate.startswith("/") or candidate in seen:
            continue
        rel = candidate.lstrip("/")
        if ".." in PurePosixPath(rel).parts:
            continue
        path = rootfs / rel
        if path.exists() or path.is_symlink():
            continue
        base_name = Path(rel).name
        if not base_name.endswith((".cgi", ".fcgi")):
            continue
        for fallback_dir in ("usr/bin", "bin", "usr/sbin", "sbin"):
            fb = rootfs / fallback_dir / base_name
            if fb.is_file() and not fb.is_symlink():
                seen.add(candidate)
                symlinks.append({
                    "link": candidate,
                    "target": "/" + (fb.relative_to(rootfs)).as_posix(),
                })
                break
    return symlinks


def lighttpd_extra_runtime_dirs(text: str) -> list[str]:
    """Return additional runtime directories referenced by a lighttpd config."""
    dirs: list[str] = []
    for match in re.finditer(
            r'^\s*[A-Za-z0-9_.-]*session_dir\s*=\s*"(/[^"]+)"',
            text, re.MULTILINE):
        candidate = "/" + match.group(1).strip("/")
        if candidate != "/" and candidate not in dirs:
            dirs.append(candidate)
    return dirs


def lighttpd_static_readiness_path(rootfs: Path, text: str) -> str:
    """Return a plain static HTTP path under the lighttpd document root."""
    variables = lighttpd_vars(text)
    root_match = re.search(r'^\s*server\.document-root\s*=\s*([^\n#]+)',
                           text, re.MULTILINE)
    if root_match is None:
        return "/"
    expr = root_match.group(1).strip()
    lit_match = re.fullmatch(r'"([^"]+)"', expr)
    if lit_match:
        docroot_guest = lit_match.group(1)
    elif expr in variables:
        docroot_guest = variables[expr]
    else:
        join_match = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*"([^"]*)"', expr)
        if not join_match or join_match.group(1) not in variables:
            return "/"
        docroot_guest = variables[join_match.group(1)] + join_match.group(2)
    docroot_rel = docroot_guest.strip().lstrip("/")
    if not docroot_rel or ".." in PurePosixPath(docroot_rel).parts:
        return "/"
    directory = rootfs / docroot_rel
    if not directory.is_dir() or directory.is_symlink():
        return "/"
    taken: set[str] = {".cgi", ".fcgi", ".php", ".pl", ".asp"}
    for pattern in (
            r'^\s*fastcgi\.map-extensions\s*=\s*\(([^)]*)\)',
            r'^\s*cgi\.assign\s*=\s*\(([^)]*)\)',
    ):
        m = re.search(pattern, text, re.MULTILINE | re.DOTALL)
        if m:
            taken.update(e.lower() for e in re.findall(r'"(\.[A-Za-z0-9]+)"\s*=>', m.group(1)))
    exclude = re.search(r'^\s*static-file\.exclude-extensions\s*=\s*\(([^)]*)\)',
                        text, re.MULTILINE | re.DOTALL)
    if exclude:
        taken.update(e.lower() for e in re.findall(r'"(\.[A-Za-z0-9]+)"', exclude.group(1)))
    preferred_exts = (".css", ".gif", ".png", ".jpg", ".jpeg", ".ico", ".svg")
    search_dirs: list[tuple[Path, str]] = [(directory, "/")]
    for sub_name in ("css", "image", "images", "pic", "pics", "img", "static"):
        sub = directory / sub_name
        if sub.is_dir() and not sub.is_symlink():
            search_dirs.append((sub, f"/{sub_name}/"))
    fallback: str | None = None
    for scan_dir, prefix in search_dirs:
        try:
            entries = sorted(scan_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_file() or entry.is_symlink():
                continue
            suffix = entry.suffix.lower()
            if not suffix or suffix in taken:
                continue
            if suffix in preferred_exts:
                return prefix + entry.name
            if fallback is None:
                fallback = prefix + entry.name
    return fallback or "/"


def filter_writable_target_read_only_paths(
        read_only_paths: list[str] | tuple[str, ...],
        *writable_rels: str | None,
) -> list[str]:
    """Exclude read-only mounts that enclose a writable patch or CGI target."""
    normalized_targets = []
    for rel in writable_rels:
        if not isinstance(rel, str) or not rel.strip("/"):
            continue
        normalized_targets.append("/" + rel.strip("/"))
    kept: list[str] = []
    for ro_path in read_only_paths:
        if not isinstance(ro_path, str) or not ro_path.startswith("/"):
            continue
        norm_ro = "/" + ro_path.strip("/")
        if any(t == norm_ro or t.startswith(norm_ro + "/") for t in normalized_targets):
            continue
        kept.append(ro_path)
    return kept


def stage_init_mnt_copy(rootfs: Path) -> bool:
    """Copy initial `/mnt/*` seed files into `/etc` when init scripts do `cp ... /mnt/* /etc`."""
    init_scripts = ("etc/rc.d/rcS", "etc/init.d/rcS", "etc/rc.d/rc", "etc/init.d/rc", "sbin/rc")
    mnt_pattern = re.compile(r"\bcp\b[^\n;|&]*/mnt/\*[^\n;|&]*/etc\b")
    matched = False
    for rel in init_scripts:
        path = rootfs / rel
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if mnt_pattern.search(text):
            matched = True
            break
    if not matched:
        return False
    src_root = rootfs / "mnt"
    dst_root = rootfs / "etc"
    if not src_root.is_dir() or src_root.is_symlink() or not dst_root.is_dir() or dst_root.is_symlink():
        return False
    copied = False
    resolved_src = src_root.resolve()
    for entry in sorted(src_root.iterdir()):
        try:
            resolved_entry = entry.resolve()
        except OSError:
            continue
        if resolved_src != resolved_entry.parent and resolved_src not in resolved_entry.parents:
            continue
        target = dst_root / entry.name
        if target.exists() or target.is_symlink():
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.copytree(entry, target, symlinks=True, dirs_exist_ok=True)
            copied = True
        elif entry.is_file() and not entry.is_symlink():
            shutil.copy2(entry, target)
            copied = True
    return copied


def csman_httpd_launch_evidence(rootfs: Path, relative: Path) -> dict | None:
    """Build launch metadata for Accton/AMIT ``httpd`` linked to ``libcsman.so``."""
    rel_str = relative.as_posix()
    if not detect_csman_daemon(rootfs, rel_str):
        return None
    readiness = "/index.htm" if (rootfs / "usr" / "www" / "index.htm").is_file() else "/"
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": ["/" + rel_str],
            "port": 80,
            "readiness_path": readiness,
            "csman_shim": True,
            "runtime_dirs": ["/var/run", "/var/log", "/var/lock", "/var/config", "/ram/www"],
        },
        "launch_evidence": [
            f"resident daemon {rel_str} links libcsman.so; enabling librepair-csman preload shim",
            f"readiness path selected from static web root: {readiness}",
        ],
    }


def _mini_httpd_docroot(rootfs: Path) -> str:
    for candidate in ("usr/www", "www", "htdocs"):
        directory = rootfs / candidate
        if directory.is_dir() and not directory.is_symlink():
            return "/" + candidate
    return "/www"


def mini_httpd_launch_evidence(rootfs: Path, relative: Path) -> dict:
    """Build launch metadata for standalone ``mini_httpd`` daemons."""
    docroot = _mini_httpd_docroot(rootfs)
    doc_dir = rootfs / docroot.lstrip("/")
    readiness = "/"
    for name in ("index.html", "index.htm", "version.txt"):
        if (doc_dir / name).is_file():
            readiness = "/" + name
            break
    argv = ["/" + relative.as_posix(), "-D", "-d", docroot, "-c", "cgi-bin/*"]
    if (doc_dir / "cgi-bin").is_dir():
        pass
    try:
        raw = (rootfs / relative).read_bytes()
        if b"-u user" in raw or b"nobody" in raw:
            argv.extend(["-u", "root"])
    except OSError:
        pass
    return {
        "launch": {
            "mode": "direct-daemon",
            "argv": argv,
            "port": 80,
            "readiness_path": readiness,
            "runtime_dirs": ["/var/run", "/var/log", "/tmp"],
        },
        "launch_evidence": [
            f"mini_httpd foreground launch with -D -d {docroot} -c cgi-bin/*",
            f"readiness path: {readiness}",
        ],
    }


def mini_httpd_cgi_map(rootfs: Path) -> dict[str, str]:
    """Map ``*/cgi-bin/*`` ELF handlers to ``mini_httpd`` when present."""
    daemon = next(
        (cand for cand in ("usr/sbin/mini_httpd", "sbin/mini_httpd", "usr/bin/mini_httpd")
         if (rootfs / cand).is_file() and not (rootfs / cand).is_symlink()),
        None,
    )
    if daemon is None:
        return {}
    mapping: dict[str, str] = {}
    docroot = _mini_httpd_docroot(rootfs).lstrip("/")
    cgi_dir = rootfs / docroot / "cgi-bin"
    if not cgi_dir.is_dir():
        return mapping
    for entry in sorted(cgi_dir.rglob("*")):
        if entry.is_symlink() or not entry.is_file():
            continue
        try:
            with entry.open("rb") as fh:
                if fh.read(4) == b"\x7fELF":
                    mapping[entry.relative_to(rootfs).as_posix()] = daemon
        except OSError:
            continue
    return mapping


_RGDB_EXT_HANDLER = re.compile(r"(/[\w./-]+)\s*\{([^}]+)\}")
_RGDB_STATIC_SUFFIXES = frozenset({".htm", ".html", ".css", ".gif", ".jpg", ".png", ".js", ".ico"})


def _resolve_in_rootfs_file(rootfs: Path, guest_path: str) -> Path | None:
    rel = guest_path.strip().lstrip("/")
    if not rel or ".." in PurePosixPath(rel).parts:
        return None
    cand = rootfs / rel
    try:
        resolved = cand.resolve()
        root = rootfs.resolve()
    except OSError:
        return None
    if resolved.is_file() and (root == resolved.parent or root in resolved.parents):
        return resolved
    return None


def _is_elf_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def _rgdb_external_pairs(text: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for match in re.finditer(r"External\s*\{", text):
        depth = 0
        body_start = match.end()
        idx = match.end() - 1
        while idx < len(text):
            ch = text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    block = text[body_start:idx]
                    for hmatch in _RGDB_EXT_HANDLER.finditer(block):
                        exts = " ".join(hmatch.group(2).split())
                        if exts:
                            pairs.append((hmatch.group(1), exts))
                    break
            idx += 1
    return pairs


def _rgdb_readiness_path(rootfs: Path) -> str:
    www = rootfs / "www"
    if not www.is_dir() or www.is_symlink():
        return "/"
    for top in ("index.html", "index.htm"):
        if (www / top).is_file() and not (www / top).is_symlink():
            return "/" + top
    for directory, prefix in ((www, "/"), (www / "sys", "/sys/"), (www / "pic", "/pic/")):
        if not directory.is_dir() or directory.is_symlink():
            continue
        for entry in sorted(directory.iterdir()):
            if entry.is_file() and not entry.is_symlink() and entry.suffix.lower() in _RGDB_STATIC_SUFFIXES:
                return prefix + entry.name
    return "/"


def rgdb_mathopd_cgi_map(rootfs: Path) -> dict[str, str]:
    """Map Alpha ``rgdb`` Mathopd External/CGI ELF handlers to ``httpd``."""
    tpl = rootfs / "etc" / "templates" / "httpd" / "httpd.php"
    if not tpl.is_file() or tpl.is_symlink():
        return {}
    daemon = next(
        (cand for cand in ("sbin/httpd", "usr/sbin/httpd")
         if (rootfs / cand).is_file() and not (rootfs / cand).is_symlink()),
        None,
    )
    if daemon is None:
        return {}
    mapping: dict[str, str] = {}
    for name in ("httpd.php", "httpd_server.php", "httpd_upnp.php"):
        p = rootfs / "etc" / "templates" / "httpd" / name
        if not p.is_file() or p.is_symlink():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for handler, _exts in _rgdb_external_pairs(text):
            resolved = _resolve_in_rootfs_file(rootfs, handler)
            if resolved is not None and _is_elf_file(resolved):
                mapping.setdefault(resolved.relative_to(rootfs.resolve()).as_posix(), daemon)
    www = rootfs / "www"
    if www.is_dir() and not www.is_symlink():
        for entry in sorted(www.rglob("*.cgi")):
            if not entry.is_symlink() and entry.is_file() and _is_elf_file(entry):
                mapping.setdefault(entry.relative_to(rootfs).as_posix(), daemon)
    return mapping


def rgdb_mathopd_launch_evidence(rootfs: Path, relative: Path) -> dict | None:
    """Build static Mathopd config and launch metadata from ``etc/templates/httpd/``."""
    if relative.as_posix() not in ("sbin/httpd", "usr/sbin/httpd"):
        return None
    tpl_dir = rootfs / "etc" / "templates" / "httpd"
    httpd_php = tpl_dir / "httpd.php"
    if not httpd_php.is_file() or httpd_php.is_symlink():
        return None
    try:
        tpl_text = httpd_php.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    config_guest = "/var/etc/httpd.cfg"
    webs_run = tpl_dir / "webs_run.php"
    if webs_run.is_file() and not webs_run.is_symlink():
        try:
            wtext = webs_run.read_text(encoding="utf-8", errors="replace")
            m = re.search(r"-f\s+(/[\w./-]+)", wtext)
            if m:
                config_guest = m.group(1)
        except OSError:
            pass
    ext_entries: list[str] = []
    seen_h: set[str] = set()
    for handler, exts in _rgdb_external_pairs(tpl_text):
        if "/HNAP1" in handler or "hnap" in exts.split():
            continue
        if handler not in seen_h and _resolve_in_rootfs_file(rootfs, handler) is not None:
            seen_h.add(handler)
            ext_entries.append(f"\t\t{handler} {{ {exts} }}")
    max_up_m = re.search(r"\$MAXUPLOADSIZE\s*=\s*(\d+)", tpl_text)
    max_upload = max_up_m.group(1) if max_up_m else "3735552"
    lines = [
        "Umask 026",
        "Tuning {",
        "\tNumConnections 15",
        "\tBufSize 12288",
        "\tInputBufSize 4096",
        "\tScriptBufSize 4096",
        "\tNumHeaders 100",
        "\tTimeout 60",
        "\tScriptTimeout 60",
        f"\tMaxUploadSize {max_upload}",
        "}",
        "PIDFile /var/run/httpd.pid",
        "LogGMT On",
        "Control {",
        "\tTypes {",
        "\t\ttext/html { html htm }",
        "\t\ttext/xml { xml }",
        "\t\ttext/plain { txt }",
        "\t\timage/gif { gif }",
        "\t\timage/jpeg { jpg }",
        "\t\ttext/css { css }",
        "\t\tapplication/ocstream { * }",
        "\t}",
        "\tSpecials {",
        "\t\tCGI { cgi }",
        "\t}",
        *(["\tExternal {", *ext_entries, "\t}"] if ext_entries else []),
        "\tIndexNames { index.html }",
        "}",
        "Server {",
        "\tAddress 0.0.0.0",
        "\tPort 80",
        "\tVirtual {",
        "\t\tAnyHost",
    ]
    if (rootfs / "www").is_dir():
        lines.extend(["\t\tControl {", "\t\t\tAlias /", "\t\t\tLocation /www", "\t\t}"])
    if (rootfs / "www" / "HNAP1").is_dir() and _resolve_in_rootfs_file(rootfs, "/usr/sbin/hnap"):
        lines.extend([
            "\t\tControl {",
            "\t\t\tAlias /HNAP1",
            "\t\t\tLocation /www/HNAP1",
            "\t\t\tExternal { /usr/sbin/hnap { hnap } }",
            "\t\t\tIndexNames { index.hnap }",
            "\t\t}",
        ])
    lines.extend(["\t\tControl {", "\t\t\tAlias /var", "\t\t\tLocation /var/www", "\t\t}", "\t}", "}"])
    readiness = _rgdb_readiness_path(rootfs)
    runtime_dirs = ["/var/etc", "/var/run", "/var/proc/web", "/var/www"]
    evidence = [
        f"vendor Alpha rgdb template etc/templates/httpd/httpd.php statically rendered to {config_guest}",
        f"readiness path selected from static web root: {readiness}",
    ]
    httpd_upnp = tpl_dir / "httpd_upnp.php"
    if (httpd_upnp.is_file() and not httpd_upnp.is_symlink()
            and _resolve_in_rootfs_file(rootfs, "/usr/sbin/upnpdev") is not None):
        try:
            utext = httpd_upnp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            utext = ""
        if "UDPServer" in utext and "1900" in utext:
            upnp_loc = "/htdocs/upnp" if (rootfs / "htdocs" / "upnp").is_dir() else "/www/upnp"
            if not (rootfs / upnp_loc.lstrip("/")).is_dir() and upnp_loc not in runtime_dirs:
                runtime_dirs.append(upnp_loc)
            lines.extend([
                "Server {",
                "\tPort 1900",
                "\tAddress 239.255.255.250",
                "\tUDPServer On",
                "\tVirtual {",
                "\t\tAnyHost",
                "\t\tControl {",
                "\t\t\tAlias /",
                f"\t\t\tLocation {upnp_loc}",
                "\t\t\tExternal { /usr/sbin/upnpdev { * } }",
                "\t\t}",
                "\t}",
                "}",
            ])
            evidence.append("vendor Alpha httpd_upnp.php UDPServer port 1900 enabled")
    rendered = "\n".join(lines) + "\n"
    argv = ["/" + relative.as_posix()]
    try:
        raw = (rootfs / relative).read_bytes()
        if re.search(rb"usage:\s*%s\s*\[\s*-[a-z]*n", raw, re.IGNORECASE):
            argv.append("-n")
    except OSError:
        pass
    argv.extend(["-f", config_guest])
    prestart_fields: dict[str, object] = {}
    xmldb = rootfs / "usr" / "sbin" / "xmldb"
    sign_file = rootfs / "etc" / "config" / "image_sign"
    if (xmldb.is_file() and not xmldb.is_symlink() and _is_elf_file(xmldb)
            and sign_file.is_file() and not sign_file.is_symlink()):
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
    return {
        "launch": {
            "mode": "daemon-with-rendered-config",
            "argv": argv,
            "config": config_guest,
            "port": 80,
            "readiness_path": readiness,
            "runtime_state": [{"path": config_guest.lstrip("/"), "content": rendered}],
            "runtime_dirs": runtime_dirs,
            **prestart_fields,
        },
        "launch_evidence": evidence,
    }


def pfrm_lighttpd_launch_evidence(rootfs: Path, relative: Path) -> dict | None:
    """Build launch metadata for TeamF1 ``pfrm2.0`` ``lighttpd`` layouts."""
    cfg_candidates = (
        rootfs / "pfrm2.0" / "etc" / "lighttpd.config",
        rootfs / "etc" / "lighttpd.config",
    )
    cfg_path = next((p for p in cfg_candidates if p.is_file() and not p.is_symlink()), None)
    if cfg_path is None:
        return None
    try:
        text = cfg_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if "LIGHTTPD_ROOT_DIR" not in text and "LIGHTTPD_MODULES_DIR" not in text:
        return None
    vars_map = dict(re.findall(r"^\s*([A-Z0-9_]+)\s*=\s*(\S+)", text, re.MULTILINE))
    docroot = vars_map.get("LIGHTTPD_ROOT_DIR", "/pfrm2.0/var/www").strip("\"'")
    modules_dir = vars_map.get(
        "LIGHTTPD_MODULES_DIR", "/pfrm2.0/lib/modules/lighttpd").strip("\"'")
    if not docroot.startswith("/") or not (rootfs / docroot.lstrip("/")).is_dir():
        return None
    doc_dir = rootfs / docroot.lstrip("/")
    readiness = "/platform.cgi" if (doc_dir / "platform.cgi").is_file() else "/"
    rendered = "\n".join([
        'server.tag = "Light Weight Web Server"',
        f'server.document-root = "{docroot}"',
        'server.errorlog = "/var/log/lighttpd/error.log"',
        'server.modules = ("mod_access", "mod_cgi", "mod_rewrite")',
        '$SERVER["socket"] == "0.0.0.0:80" { }',
        'cgi.assign = (".cgi" => "")',
        'index-file.names = ("platform.cgi")',
        'server.pid-file = "/var/run/lighttpd.pid"',
    ]) + "\n"
    argv = ["/" + relative.as_posix(), "-D", "-f", "/var/lighttpd.conf"]
    if modules_dir.startswith("/") and (rootfs / modules_dir.lstrip("/")).is_dir():
        argv.extend(["-m", modules_dir])
    library_path = [
        item for item in ("/pfrm2.0/lib", "/lib", "/usr/lib")
        if (rootfs / item.lstrip("/")).is_dir()
    ]
    return {
        "launch": {
            "mode": "daemon-with-rendered-config",
            "argv": argv,
            "config": "/var/lighttpd.conf",
            "port": 80,
            "readiness_path": readiness,
            "sched_shim": True,
            "runtime_state": [
                {"path": "var/lighttpd.conf", "content": rendered},
                {"path": "flash/tmp/lang.txt", "content": "en_US\n"},
            ],
            "runtime_dirs": [
                "/var/run", "/var/log/lighttpd", "/var/tmp", "/tmp",
                "/data/tmp", "/flash/tmp",
            ],
            **({"library_path": library_path} if library_path else {}),
        },
        "launch_evidence": [
            f"TeamF1 pfrm2.0 lighttpd configuration sourced from {cfg_path.relative_to(rootfs).as_posix()}",
            f"generated plain HTTP port-80 /var/lighttpd.conf with mod_cgi against {docroot}",
            f"readiness path: {readiness}",
        ],
    }
