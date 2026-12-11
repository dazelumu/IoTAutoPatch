"""Filesystem operations for private firmware sessions on Linux / WSL."""
from __future__ import annotations

import os
import shutil
import socket
import stat
import tempfile
from pathlib import Path


def unix_socket_supported(directory: Path) -> bool:
    """True when a Unix domain socket can bind under `directory`.

    WSL drvfs mounts (Windows drives) reject AF_UNIX binds with EOPNOTSUPP;
    probe once instead of failing deep inside the supervisor startup."""
    try:
        with tempfile.TemporaryDirectory(dir=directory) as probe_dir:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as probe:
                probe.bind(str(Path(probe_dir) / ".sock-probe"))
        return True
    except OSError:
        return False


def remove_session_tree(path: Path) -> None:
    """Remove one private session tree, recovering owner-mode denials.

    PRoot's QEMU mode can leave an inaccessible ``host-rootfs`` glue directory
    in the copied guest rootfs.  ``shutil.rmtree`` alone reports EACCES before
    the session can be reclaimed.  Repair owner modes top-down without
    following symlinks, then remove the bounded tree.
    """
    root = Path(os.path.abspath(os.fspath(path)))
    if root.is_symlink():
        root.unlink(missing_ok=True)
        return
    pending = [root]
    while pending:
        current_path = pending.pop()
        try:
            metadata = os.lstat(current_path)
            if not stat.S_ISDIR(metadata.st_mode):
                continue  # Unlinking a file needs write access to its directory.
            mode = stat.S_IMODE(metadata.st_mode)
            if mode & stat.S_IRWXU != stat.S_IRWXU:
                os.chmod(current_path, mode | stat.S_IRWXU)
            with os.scandir(current_path) as entries:
                pending.extend(current_path / entry.name for entry in entries
                               if entry.is_dir(follow_symlinks=False))
        except FileNotFoundError:
            continue
    try:
        shutil.rmtree(root)
    except FileNotFoundError:
        # A concurrent cleanup of this exact private tree is not a repair
        # failure; never fall back to a wildcard removal.
        pass


def unlink_session_alias(link: Path, target: Path) -> None:
    """Remove the session symlink only while it still names the owned path."""
    if link.is_symlink() and os.path.abspath(link.parent / link.readlink()) == os.path.abspath(target):
        link.unlink(missing_ok=True)
