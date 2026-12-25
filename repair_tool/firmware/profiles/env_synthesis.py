"""Demand-driven static library discovery and boot-failure environment synthesis.

All synthesized directories, library search paths, and default config files
are returned as structured profile overlay entries (``library_path``,
``runtime_dirs``, ``runtime_state``) so the source rootfs is never mutated.
"""
from __future__ import annotations

import copy
import gzip
import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile

from .boot_plan_rules import regular_rootfs_file, safe_relative_path
from .nor_shim import detect_nor_tinydb_daemon

_STANDARD_LIB_DIRS = (
    "lib",
    "usr/lib",
    "usr/local/lib",
    "lib/arm-linux-gnueabi",
    "lib/arm-linux-gnueabihf",
    "usr/lib/arm-linux-gnueabi",
    "usr/lib/arm-linux-gnueabihf",
    "lib/aarch64-linux-gnu",
    "usr/lib/aarch64-linux-gnu",
    "pfrm2.0/lib",
)

_ENOENT_PATTERNS = (
    re.compile(r"No such file or directory[^/\r\n]*(/[A-Za-z0-9_./-]+)"),
    re.compile(r"(/[A-Za-z0-9_./-]+)\s*:\s*No such file or directory"),
    re.compile(r"(?:can't|cannot|unable to|failed to)\s+open\s+['\"]?(/[A-Za-z0-9_./-]+)"),
    re.compile(r"fopen\(['\"](/[A-Za-z0-9_./-]+)['\"]"),
)

_WRITABLE_DIR_PREFIXES = ("var/", "tmp/", "run/", "dev/", "mnt/")
_DEFAULT_CONFIG_SEARCH_PREFIXES = ("etc_ro", "usr/etc", "etc/defnodes", "etc/default")
_MAX_TEMPLATE_TEXT_BYTES = 128 * 1024


def _iter_dt_needed(elf_path: Path) -> list[str]:
    needed: list[str] = []
    try:
        with elf_path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                return []
            stream.seek(0)
            elf = ELFFile(stream)
            for seg in elf.iter_segments():
                if isinstance(seg, DynamicSegment):
                    for tag in seg.iter_tags():
                        if tag["d_tag"] == "DT_NEEDED":
                            val = getattr(tag, "needed", "") or ""
                            if val:
                                needed.append(str(val))
    except (OSError, ELFError, ValueError, KeyError, IndexError):
        return []
    return needed


def discover_elf_library_paths(rootfs: Path, target_rel_paths: list[str] | tuple[str, ...]) -> list[str]:
    """Scan rootfs directories containing DT_NEEDED shared objects for targets."""
    rootfs = Path(rootfs)
    needed_names: list[str] = []
    seen_needed: set[str] = set()
    for rel_str in target_rel_paths:
        rel = safe_relative_path(str(rel_str).lstrip("/"))
        if rel is None:
            continue
        elf_path = regular_rootfs_file(rootfs, rel)
        if elf_path is None:
            continue
        for lib_name in _iter_dt_needed(elf_path):
            if lib_name not in seen_needed:
                seen_needed.add(lib_name)
                needed_names.append(lib_name)

    if not needed_names:
        return []

    candidate_dirs: list[str] = []
    seen_dirs: set[str] = set()
    needed_set = set(needed_names)

    def _add_dir(guest_dir: str) -> None:
        if guest_dir not in seen_dirs:
            seen_dirs.add(guest_dir)
            candidate_dirs.append(guest_dir)

    # First check standard library directories, then any subdirectory containing needed .so
    for std_dir in _STANDARD_LIB_DIRS:
        host_dir = rootfs / std_dir
        if host_dir.is_dir() and not host_dir.is_symlink():
            if any((host_dir / lib).exists() for lib in needed_set):
                _add_dir("/" + std_dir)

    remaining = {
        lib for lib in needed_set
        if not any((rootfs / d.lstrip("/") / lib).exists() for d in candidate_dirs)
    }
    if remaining:
        try:
            for item in sorted(rootfs.rglob("*.so*")):
                if len(candidate_dirs) >= 16:
                    break
                if item.name in remaining and item.is_file():
                    rel_parent = item.parent.relative_to(rootfs).as_posix()
                    guest_dir = "/" + rel_parent if rel_parent != "." else "/"
                    if safe_relative_path(guest_dir.lstrip("/")) is not None or guest_dir == "/":
                        _add_dir(guest_dir)
        except OSError:
            pass
    return candidate_dirs


def discover_sqlite_and_default_seeds(rootfs: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Identify TeamF1/vendor SQLite writable directories and static default text configs."""
    rootfs = Path(rootfs)
    runtime_dirs: list[str] = []
    runtime_state: list[dict[str, str]] = []
    for db_rel in ("var/system.db", "tmp/system.db", "pfrm2.0/etc/system.db", "etc/system.db"):
        p = rootfs / db_rel
        if p.is_file() and not (rootfs / "tmp").exists():
            if "/tmp" not in runtime_dirs:
                runtime_dirs.append("/tmp")
        if p.is_file() and db_rel.startswith("pfrm2.0/") and not (rootfs / "var").exists():
            if "/var" not in runtime_dirs:
                runtime_dirs.append("/var")
    # Common .default config files mapped to live /etc or /var names if live file missing
    for search_dir in ("etc", "etc_ro", "pfrm2.0/etc"):
        base = rootfs / search_dir
        if not base.is_dir() or base.is_symlink():
            continue
        try:
            entries = sorted(base.iterdir(), key=lambda x: x.name)
        except OSError:
            continue
        for entry in entries[:32]:
            if not entry.is_file() or entry.is_symlink():
                continue
            for suffix in (".default", "_default"):
                if not entry.name.endswith(suffix):
                    continue
                target_name = entry.name[:-len(suffix)]
                live_rel = f"etc/{target_name}"
                if (rootfs / live_rel).exists():
                    continue
                try:
                    if entry.stat().st_size <= _MAX_TEMPLATE_TEXT_BYTES:
                        raw = entry.read_bytes()
                        if b"\x00" not in raw:
                            runtime_state.append({
                                "path": live_rel,
                                "content": raw.decode("utf-8", errors="replace"),
                            })
                except OSError:
                    continue
                if len(runtime_state) >= 8:
                    return runtime_dirs, runtime_state
    return runtime_dirs, runtime_state


def _find_default_template_text(rootfs: Path, guest_path: str) -> str | None:
    rel = safe_relative_path(guest_path.lstrip("/"))
    if rel is None:
        return None
    name = rel.name
    candidates = [
        Path(f"{rel.as_posix()}.default"),
        Path(f"{rel.as_posix()}_default"),
    ]
    for prefix in _DEFAULT_CONFIG_SEARCH_PREFIXES:
        candidates.append(Path(prefix) / name)
        candidates.append(Path(prefix) / f"{name}.default")
    for cand in candidates:
        file_path = regular_rootfs_file(rootfs, cand)
        if file_path is None:
            continue
        try:
            if file_path.stat().st_size > _MAX_TEMPLATE_TEXT_BYTES:
                continue
            raw = file_path.read_bytes()
            if b"\x00" not in raw:
                return raw.decode("utf-8", errors="replace")
        except OSError:
            continue
    return None


def synthesize_preboot_profile_env(rootfs: Path, profile: dict) -> dict:
    """Return a copy of profile enriched with static DT_NEEDED library_path and seed overlays."""
    rootfs = Path(rootfs)
    updated = copy.deepcopy(profile)
    cfg = updated.setdefault("supervisor_config", {})
    binaries = [updated.get("target", ""), updated.get("process_target", "")]
    for pre in cfg.get("prestart") or ():
        if isinstance(pre, str):
            binaries.append(pre)
    for item in cfg.get("argv") or ():
        if isinstance(item, str) and item.startswith("/"):
            binaries.append(item)

    existing_libs = list(cfg.get("library_path") or [])
    discovered_libs = discover_elf_library_paths(rootfs, binaries)
    for lib_dir in discovered_libs:
        if lib_dir != "/" and lib_dir not in existing_libs:
            existing_libs.append(lib_dir)
    if existing_libs:
        cfg["library_path"] = existing_libs

    seed_dirs, seed_files = discover_sqlite_and_default_seeds(rootfs)
    existing_dirs = list(cfg.get("runtime_dirs") or [])
    for d in seed_dirs:
        if d not in existing_dirs:
            existing_dirs.append(d)
    if existing_dirs:
        cfg["runtime_dirs"] = existing_dirs

    existing_state = list(cfg.get("runtime_state") or [])
    seen_paths = {item.get("path") for item in existing_state if isinstance(item, dict)}
    for item in seed_files:
        if item["path"] not in seen_paths:
            existing_state.append(item)
            seen_paths.add(item["path"])
    if existing_state:
        cfg["runtime_state"] = existing_state
    daemon_rel = updated.get("process_target") or updated.get("target") or ""
    if daemon_rel and detect_nor_tinydb_daemon(rootfs, str(daemon_rel)):
        cfg["nor_shim"] = True
    return updated


def _rootfs_entry_exists(rootfs: Path, candidate: Path) -> bool:
    """Return True if *candidate* exists inside *rootfs*, resolving guest-absolute symlinks."""
    root_resolved = rootfs.resolve()
    current = candidate
    for _ in range(8):
        if current.exists() and not current.is_symlink():
            return True
        if not current.is_symlink():
            return current.exists()
        try:
            link_target = os.readlink(current)
        except OSError:
            return False
        if link_target.startswith("/"):
            next_path = rootfs / link_target.lstrip("/")
        else:
            next_path = current.parent / link_target
        try:
            resolved_parent = next_path.parent.resolve()
            resolved_parent.relative_to(root_resolved)
        except ValueError:
            return False
        current = next_path
    return current.exists()


def detect_missing_elf_interpreter(rootfs: Path, target_rel: str) -> str | None:
    """Return a missing ``PT_INTERP`` loader or core ``libc.so*`` dependency for *target_rel*."""
    rootfs = Path(rootfs)
    rel = safe_relative_path(str(target_rel).lstrip("/"))
    if rel is None:
        return None
    elf_path = regular_rootfs_file(rootfs, rel)
    if elf_path is None:
        return None
    interp: str | None = None
    needed: list[str] = []
    e_type: str | None = None
    try:
        with elf_path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                return None
            stream.seek(0)
            elf = ELFFile(stream)
            e_type = str(elf.header["e_type"])
            for seg in elf.iter_segments():
                if seg["p_type"] == "PT_INTERP":
                    interp = seg.get_interp_name()
                elif isinstance(seg, DynamicSegment):
                    for tag in seg.iter_tags():
                        if tag["d_tag"] == "DT_NEEDED":
                            val = getattr(tag, "needed", "") or ""
                            if val:
                                needed.append(str(val))
    except (OSError, ELFError, ValueError, KeyError, IndexError):
        return None
    if interp:
        interp_rel = safe_relative_path(interp.lstrip("/"))
        if interp_rel is not None and not _rootfs_entry_exists(rootfs, rootfs / interp_rel):
            return interp
    libc_deps = [name for name in needed if name.startswith("libc.so")]
    if not libc_deps and e_type == "ET_DYN" and (rootfs / "pfrm2.0").is_dir():
        libc_deps = ["libc.so.6", "libc.so.0"]
    if libc_deps:
        search_dirs = ("lib", "lib32", "lib64", "usr/lib", "pfrm2.0/lib")
        has_libc = any(
            _rootfs_entry_exists(rootfs, rootfs / d / dep)
            for d in search_dirs
            for dep in libc_deps
        )
        if not has_libc:
            return libc_deps[0]
    return None


def graft_readonly_base_rootfs(session_rootfs: Path, base_rootfs: Path) -> dict:
    """Populate missing base system files into the private session rootfs copy only.

    Never overwrites existing target firmware files and never mutates *base_rootfs*.
    """
    session_rootfs = Path(session_rootfs)
    base_rootfs = Path(base_rootfs)
    if not base_rootfs.is_dir():
        raise FileNotFoundError(f"base_rootfs does not exist: {base_rootfs}")
    grafted = 0
    for top in ("lib", "lib32", "lib64", "bin", "sbin", "usr", "etc"):
        src_top = base_rootfs / top
        if not src_top.exists() and not src_top.is_symlink():
            continue
        if src_top.is_symlink():
            dst_top = session_rootfs / top
            if not dst_top.exists() and not dst_top.is_symlink():
                os.symlink(os.readlink(src_top), dst_top)
                grafted += 1
            continue
        if not src_top.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(src_top, followlinks=False):
            rel_dir = Path(dirpath).relative_to(base_rootfs)
            dst_dir = session_rootfs / rel_dir
            dst_dir.mkdir(parents=True, exist_ok=True)
            kept: list[str] = []
            for dname in dirnames:
                s_sub = Path(dirpath) / dname
                d_sub = dst_dir / dname
                if s_sub.is_symlink():
                    if not d_sub.exists() and not d_sub.is_symlink():
                        os.symlink(os.readlink(s_sub), d_sub)
                        grafted += 1
                else:
                    kept.append(dname)
            dirnames[:] = kept
            for fname in filenames:
                s_file = Path(dirpath) / fname
                d_file = dst_dir / fname
                if d_file.exists() or d_file.is_symlink():
                    continue
                if s_file.is_symlink():
                    os.symlink(os.readlink(s_file), d_file)
                    grafted += 1
                elif s_file.is_file():
                    shutil.copy2(s_file, d_file)
                    grafted += 1
    return {"base_rootfs": str(base_rootfs), "grafted_files": grafted}


def synthesize_boot_failure_recovery(
    rootfs: Path, profile: dict, diagnostic_text: str
) -> tuple[dict, list[str]]:
    """Synthesize missing runtime_dirs or default runtime_state files from failure logs."""
    rootfs = Path(rootfs)
    updated = copy.deepcopy(profile)
    cfg = updated.setdefault("supervisor_config", {})
    runtime_dirs = list(cfg.get("runtime_dirs") or [])
    runtime_state = list(cfg.get("runtime_state") or [])
    existing_state_paths = {
        item.get("path") for item in runtime_state if isinstance(item, dict)
    }
    actions: list[str] = []

    extracted_paths: list[str] = []
    for pat in _ENOENT_PATTERNS:
        for match in pat.finditer(diagnostic_text or ""):
            candidate = match.group(1).strip().rstrip(".,;:")
            if candidate.startswith("/") and candidate not in extracted_paths:
                extracted_paths.append(candidate)

    for guest_path in extracted_paths:
        rel = safe_relative_path(guest_path.lstrip("/"))
        if rel is None:
            continue
        rel_posix = rel.as_posix()
        parent_guest = "/" + rel.parent.as_posix() if rel.parent.as_posix() != "." else None
        template_text = _find_default_template_text(rootfs, guest_path)
        if template_text is not None and rel_posix not in existing_state_paths:
            runtime_state.append({"path": rel_posix, "content": template_text})
            existing_state_paths.add(rel_posix)
            actions.append(f"synthesized {rel_posix} from rootfs default template")
            continue
        # Ensure writable parent directory exists for /var/... or /tmp/... files or missing dirs
        if rel_posix.startswith(_WRITABLE_DIR_PREFIXES):
            if parent_guest and parent_guest != "/" and parent_guest not in runtime_dirs:
                if not (rootfs / rel.parent).exists():
                    runtime_dirs.append(parent_guest)
                    actions.append(f"added runtime_dir {parent_guest}")
            # If the leaf has no extension and isn't clearly a file, also add directory
            if "." not in rel.name and not (rootfs / rel).exists() and guest_path not in runtime_dirs:
                runtime_dirs.append(guest_path)
                actions.append(f"added runtime_dir {guest_path}")

    if runtime_dirs:
        cfg["runtime_dirs"] = runtime_dirs
    if runtime_state:
        cfg["runtime_state"] = runtime_state
    return updated, actions


_XMLDB_DEFAULT_FILES = (
    "etc/config/defaultvalue.gz",
    "etc/config/defaultvalue.xml",
    "etc/defnodes/defaultvalue.gz",
    "etc/defnodes/defaultvalue.xml",
)


def seed_xmldb_default_config(
    rootfs: Path,
    runtime_dir: Path,
    prefix: list[str],
    env: dict[str, str],
    *,
    runner=subprocess.run,
) -> dict | None:
    """Seed a running xmldb daemon with factory default XML when present in rootfs."""
    xmldb_rel = next(
        (cand for cand in ("usr/sbin/xmldb", "sbin/xmldb")
         if regular_rootfs_file(rootfs, Path(cand)) is not None),
        None,
    )
    if xmldb_rel is None:
        return None
    src_rel = next(
        (cand for cand in _XMLDB_DEFAULT_FILES
         if regular_rootfs_file(rootfs, Path(cand)) is not None),
        None,
    )
    if src_rel is None:
        return None
    raw = (rootfs / src_rel).read_bytes()
    xml_bytes = gzip.decompress(raw) if src_rel.endswith(".gz") else raw
    xml_host = runtime_dir / "defaultvalue.xml"
    xml_host.write_bytes(xml_bytes)

    xmldb_bytes = (rootfs / xmldb_rel).read_bytes()
    load_flag = "-l" if (b"-l " in xmldb_bytes or b"-l\t" in xmldb_bytes or b"rgdb" in xmldb_bytes) else (
        "-L" if (b"-L " in xmldb_bytes or b"-L\t" in xmldb_bytes) else "-l"
    )
    client_host = runtime_dir / "xmldbc"
    if not client_host.exists() and not client_host.is_symlink():
        os.symlink("/" + xmldb_rel, client_host)
    for idx, flag in enumerate((load_flag, "-L" if load_flag == "-l" else "-l")):
        cmd = [*prefix, "/tmp/xmldbc", "-S", "/tmp/xmldb_sock", flag, "/tmp/defaultvalue.xml"]
        result = runner(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=10.0,
            check=False,
        )
        rc = int(getattr(result, "returncode", -1))
        if rc == 0 or idx == 1:
            return {
                "source": src_rel,
                "flag": flag,
                "returncode": rc,
            }
    return None
