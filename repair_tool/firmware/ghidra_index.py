"""Optional offline navigation data for a single digest-pinned firmware binary."""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import signal
import subprocess
import tempfile
from bisect import bisect_right
from itertools import accumulate
from operator import itemgetter
from pathlib import Path

from ..errors import RepairError
from ..paths import resolve_under
from ..storage import sha

_SCRIPT = Path(__file__).with_name("ghidra_scripts") / "ExportIotPatchIndex.java"
_SCHEMA = "ghidra-index-v1"
_CACHE_ERRORS = (OSError, ValueError, RepairError, RuntimeError)


def find_analyze_headless(explicit: Path | None = None) -> Path | None:
    """Find the first executable headless launcher in controller preference order."""
    for candidate in (explicit, os.getenv("GHIDRA_HEADLESS"), shutil.which("analyzeHeadless"),
                      "/opt/ghidra/support/analyzeHeadless", "/usr/local/ghidra/support/analyzeHeadless"):
        if not candidate:
            continue
        try:
            path = Path(candidate).expanduser()
            if path.is_file() and os.access(path, os.X_OK):
                return path.absolute()
        except (OSError, RuntimeError):
            continue
    return None


def _regular_file(root: Path, relative: str) -> Path:
    if root.is_symlink():
        raise ValueError("Unsafe Ghidra index directory")
    path = resolve_under(root, relative)
    if not path.is_file():
        raise ValueError("Missing Ghidra index file")
    return path


def _address(value: object) -> bool:
    return type(value) is int and 0 <= value < 1 << 64


def _validate_rows(data: dict) -> None:
    functions, strings, xrefs = data.get("functions"), data.get("strings"), data.get("xrefs")
    if not isinstance(functions, list) or not isinstance(strings, list) or not isinstance(xrefs, dict):
        raise ValueError("Invalid Ghidra index sections")
    for func in functions:
        if (not isinstance(func, dict) or not _address(func.get("entry"))
                or not _address(func.get("end")) or func["end"] <= func["entry"]
                or not isinstance(func.get("name"), str)
                or type(func.get("has_decompiled")) is not bool
                or type(func.get("is_thunk", False)) is not bool):
            raise ValueError("Invalid Ghidra function")
        for key in ("callers", "callees"):
            edges = func.get(key, [])
            if not isinstance(edges, list) or not all(map(_address, edges)):
                raise ValueError("Invalid Ghidra call graph")
    for row in strings:
        if (not isinstance(row, dict) or not _address(row.get("vaddr"))
                or not _address(row.get("length")) or not row["length"]
                or not isinstance(row.get("value"), str) or len(row["value"]) > 512):
            raise ValueError("Invalid Ghidra string")
    for key, refs in xrefs.items():
        if (not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", key)
                or not isinstance(refs, list) or len(refs) > 128):
            raise ValueError("Invalid Ghidra reference target")
        for ref in refs:
            if (not isinstance(ref, dict) or not _address(ref.get("from"))
                    or not isinstance(ref.get("type"), str)
                    or (ref.get("func_entry") is not None and not _address(ref["func_entry"]))):
                raise ValueError("Invalid Ghidra reference")


class GhidraIndex:
    """Read bounded navigation results without running Ghidra or modifying the cache."""

    def __init__(self, root: Path, data: dict):
        self._root = root
        self.binary_sha256 = data["binary_sha256"]
        self._functions = sorted(data["functions"], key=itemgetter("entry"))
        self._max_ends = list(accumulate(map(itemgetter("end"), self._functions), max))
        self._strings = sorted(data["strings"], key=itemgetter("vaddr"))
        self._xrefs = {int(key, 16): refs for key, refs in data["xrefs"].items()}

    @classmethod
    def load(cls, index_dir: Path, *, expected_sha256: str | None = None) -> GhidraIndex:
        """Validate the manifest and optionally pin it to the controller's target SHA-256."""
        root = Path(index_dir).absolute()
        data = json.loads(_regular_file(root, "index.json").read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != _SCHEMA:
            raise ValueError("Unsupported Ghidra index schema")
        digest = data.get("binary_sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Invalid Ghidra binary SHA-256")
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError("Ghidra index digest mismatch")
        _validate_rows(data)
        return cls(root, data)

    def _function(self, vaddr: int) -> dict | None:
        index = bisect_right(self._functions, vaddr, key=itemgetter("entry"))
        # Discontiguous bodies can have overlapping [entry, end) ranges.
        while index and vaddr < self._max_ends[index - 1]:
            index -= 1
            if vaddr < self._functions[index]["end"]:
                return self._functions[index]
        return None

    def list_functions(self, query: str = "", vaddr_min: int | None = None,
                       vaddr_max: int | None = None, limit: int = 100) -> dict:
        """Filter by case-insensitive function name and inclusive entry address bounds."""
        if limit < 1:
            raise ValueError("Expected a positive result limit")
        if vaddr_min is not None and vaddr_max is not None and vaddr_min > vaddr_max:
            raise ValueError("Invalid address range")
        needle = query.casefold()
        rows = []
        for func in self._functions:
            if vaddr_max is not None and func["entry"] > vaddr_max:
                break
            if vaddr_min is not None and func["entry"] < vaddr_min:
                continue
            if needle not in func["name"].casefold():
                continue
            if len(rows) >= limit:
                return {"functions": rows, "truncated": True}
            rows.append(func)
        return {"functions": rows, "truncated": False}

    def find_xrefs(self, vaddr: int, limit: int = 100) -> dict:
        """Prefer exact references, then try the enclosing string or function start."""
        if limit < 1:
            raise ValueError("Expected a positive result limit")
        target = vaddr
        if not self._xrefs.get(target):
            index = bisect_right(self._strings, vaddr, key=itemgetter("vaddr"))
            string = self._strings[index - 1] if index else None
            if string and vaddr < string["vaddr"] + string["length"]:
                target = string["vaddr"]
            elif func := self._function(vaddr):
                target = func["entry"]
        refs = self._xrefs.get(target, [])
        return dict(target=target, target_hex=hex(target), xrefs=refs[:limit], truncated=len(refs) > limit)

    def decompile_function(self, vaddr: int, max_chars: int = 24000) -> dict:
        """Read a bounded C view by entry or interior address, excluding the end."""
        if max_chars < 1:
            raise ValueError("Expected a positive character limit")
        func = self._function(vaddr)
        if not func or not func["has_decompiled"]:
            return dict(function=func, code=None, truncated=False,
                        reason="not_decompiled" if func else "function_not_found")
        path = self._view_path(func)
        with path.open(encoding="utf-8", errors="replace") as stream:
            text = stream.read(max_chars + 1)
        return dict(function=func, code=text[:max_chars], truncated=len(text) > max_chars)

    def _view_path(self, func: dict) -> Path:
        return _regular_file(self._root, f"decompiled/{func['entry']:#x}.c")


def _matches(directory: Path, digest: str, *, check_views: bool = False) -> bool:
    try:
        index = GhidraIndex.load(directory, expected_sha256=digest)
        if check_views:
            for func in index._functions:
                if func["has_decompiled"]:
                    index._view_path(func)
        return True
    except _CACHE_ERRORS:
        return False


def _run_headless(cmd: list[str], timeout: float) -> int:
    # The launcher can spawn a JVM and native decompiler. Stop the whole group on timeout.
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            return proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
            else:
                proc.kill()
            raise


def _replaceable(directory: Path) -> bool:
    """Avoid discarding unrelated files when rebuilding a damaged digest directory."""
    if directory.is_symlink() or not directory.is_dir():
        return False
    for path in directory.iterdir():
        if path.name == "index.json" and path.is_file() and not path.is_symlink():
            continue
        if path.name != "decompiled" or path.is_symlink() or not path.is_dir():
            return False
        for view in path.iterdir():
            if view.is_symlink() or not view.is_file() or not re.fullmatch(r"0x[0-9a-f]+\.c", view.name):
                return False
    return True


def ensure_ghidra_index(target_binary: Path, cache_root: Path, *, architecture: str | None = None,
                        ghidra_headless: Path | None = None, timeout_seconds: float = 300.0,
                        decompile_budget_seconds: int = 120) -> Path | None:
    """Reuse or stage a digest-bound index. Let Ghidra infer the architecture from the ELF."""
    try:
        target = Path(target_binary).resolve(strict=True)
        digest = sha(target)
        root = Path(cache_root).resolve()
        directory = resolve_under(root, digest)
        if target.is_relative_to(directory):
            return None
        if _matches(directory, digest):
            return directory
        launcher = find_analyze_headless(ghidra_headless)
        if (not launcher or not _SCRIPT.is_file() or not math.isfinite(timeout_seconds)
                or timeout_seconds <= 0 or decompile_budget_seconds < 0):
            return None
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Stage on the cache filesystem for atomic publication. Ghidra 12.1 rejects
        # dot-prefixed components anywhere in the project path, including a hidden cache root.
        with (
            tempfile.TemporaryDirectory(prefix="ghidra-stage-", dir=root) as work,
            tempfile.TemporaryDirectory(prefix="iotpatch_ghidra_proj_") as project,
        ):
            staged = Path(work) / "export"
            staged.mkdir()
            cmd = [str(launcher), project, "iotpatch", "-import", str(target),
                   "-readOnly", "-deleteProject", "-scriptPath", str(_SCRIPT.parent),
                   "-postScript", _SCRIPT.name, str(staged), digest, str(decompile_budget_seconds)]
            if (_run_headless(cmd, timeout_seconds) or sha(target) != digest
                    or not _matches(staged, digest, check_views=True)):
                return None
            if directory.exists():
                if _matches(directory, digest):
                    return directory
                if not _replaceable(directory):
                    return None
                # Retire a corrupt cache only once its replacement has passed validation.
                directory.rename(Path(work) / "invalid")
            try:
                staged.rename(directory)
            except OSError:
                # A concurrent exporter may have published the same digest first.
                if not _matches(directory, digest):
                    raise
            return directory
    except (*_CACHE_ERRORS, subprocess.SubprocessError):
        return None
