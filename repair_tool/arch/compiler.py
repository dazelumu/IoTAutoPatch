"""Architecture-neutral C cross-compilation helper for repair objects."""
from __future__ import annotations

import subprocess
import time
from pathlib import Path

from ..errors import RepairError

CLANG = "clang"


def compile_c_object(
        source: str,
        workdir: Path,
        *,
        compiler_target: str,
        compiler_flags: tuple[str, ...] | list[str],
        deadline: float | None = None,
        flags: list[str] | None = None,
        position_independent: bool = False,
        clang: str = CLANG) -> Path:
    """Cross-compile freestanding repair C source into a relocatable ELF object."""
    workdir.mkdir(parents=True, exist_ok=True)
    source_path = workdir / "repair.c"
    source_path.write_text(source, encoding="utf-8")
    object_path = workdir / "repair.o"
    compile_flags = flags or [
        f"--target={compiler_target}", *compiler_flags,
        "-O0", "-fomit-frame-pointer",
        *(["-fPIC"] if position_independent else ["-fno-pic"]),
        "-fno-builtin", "-ffreestanding", "-c",
    ]
    argv = [clang, *compile_flags, str(source_path), "-o", str(object_path)]
    compile_timeout = 60.0
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RepairError("infrastructure_failed",
                              "firmware.total_timeout_seconds exceeded")
        compile_timeout = min(compile_timeout, remaining)
    try:
        result = subprocess.run(argv, capture_output=True, text=True,
                                timeout=compile_timeout)
    except FileNotFoundError as exc:
        raise RepairError("infrastructure_failed",
                          "clang not available for cross compilation") from exc
    except subprocess.TimeoutExpired as exc:
        raise RepairError("infrastructure_failed", "clang timed out") from exc
    if result.returncode != 0:
        raise RepairError("repair_invalid",
                          f"Repair source failed to compile: {result.stderr[:400]}")
    return object_path
