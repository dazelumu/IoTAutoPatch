"""Filesystem boundary checks shared by configuration and storage."""
from pathlib import Path

from .errors import RepairError


def contains_or_equals(left: Path, right: Path) -> bool:
    """Return whether either path contains the other, including equality.

    Supply resolved paths when checking physical directory layouts.
    """
    return left == right or left in right.parents or right in left.parents


def resolve_under(root: Path, relative: str) -> Path:
    """Return a path beneath root or raise RepairError for traversal or symlinks."""
    if not isinstance(relative, str) or "\\" in relative:
        raise RepairError("invalid_path", f"Invalid relative path: {relative}")
    part = Path(relative)
    if part.is_absolute() or ".." in part.parts or not part.parts:
        raise RepairError("invalid_path", f"Path escapes project: {relative}")
    path = root / part
    resolved = path.resolve()
    if root.resolve() not in resolved.parents:
        raise RepairError("invalid_path", f"Path escapes project: {relative}")
    for parent in [path, *path.parents]:
        if parent == root:
            break
        if parent.is_symlink():
            raise RepairError("invalid_path", f"Symlink editing/reading is not allowed: {relative}")
    return path
