"""Canonical rootfs web content locations and safe in-rootfs symlink resolution."""
from __future__ import annotations

import os
import stat
from collections import deque
from pathlib import Path

WEBROOT_DIRS = (
    "www", "www.eng", "htdocs", "web", "var/www", "usr/www", "usr/share/www",
    "home/www", "etc_ro/web", "etc_ro/www", "webroot_ro", "usr/local/www", "rom/www",
    "boaroot",
)


def resolve_in_rootfs(root: Path, rel_path: str, *, max_hops: int = 8) -> Path | None:
    """Resolve a relative path inside root, expanding guest symlinks strictly within root."""
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path or rel_path.startswith("/"):
        return None
    try:
        resolved_root = root.resolve(strict=True)
        if not stat.S_ISDIR(resolved_root.lstat().st_mode):
            return None
    except OSError:
        return None

    require_dir = rel_path.endswith("/")
    raw_parts = [part for part in rel_path.split("/") if part]
    parts = deque(raw_parts)
    current = resolved_root
    hops = 0
    while parts:
        part = parts.popleft()
        if part == ".":
            try:
                if not stat.S_ISDIR(current.lstat().st_mode):
                    return None
            except OSError:
                return None
            continue
        if part == "..":
            try:
                if not stat.S_ISDIR(current.lstat().st_mode):
                    return None
            except OSError:
                return None
            if current == resolved_root:
                return None
            current = current.parent
            continue
        try:
            if not stat.S_ISDIR(current.lstat().st_mode):
                return None
        except OSError:
            return None
        nxt = current / part
        try:
            info = nxt.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(info.st_mode):
            hops += 1
            if hops > max_hops:
                return None
            try:
                link_target = os.readlink(nxt)
            except OSError:
                return None
            if not link_target or "\x00" in link_target:
                return None
            if link_target.endswith("/") and not parts:
                require_dir = True
            link_parts = [p for p in link_target.split("/") if p]
            if link_target.startswith("/"):
                current = resolved_root
            for piece in reversed(link_parts):
                parts.appendleft(piece)
        else:
            current = nxt
    if not current.is_relative_to(resolved_root):
        return None
    if require_dir:
        try:
            if not stat.S_ISDIR(current.lstat().st_mode):
                return None
        except OSError:
            return None
    return current
