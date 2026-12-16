"""Compiler helpers for guest NVRAM configuration."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from ...arch.platforms import platform


def compile_nvram_shim(architecture: str | None, output: Path, source: str) -> bool:
    """Compile a memory-backed NVRAM shim for the guest architecture."""
    clang = shutil.which("clang")
    if not clang:
        return False
    compile_flags = platform(architecture).helper_compile_flags()
    source_path = output.with_suffix(".c")
    source_path.write_text(source, encoding="utf-8")
    result = subprocess.run(
        [clang, compile_flags[0], "-nostdlib", "-shared", "-fPIC",
         compile_flags[1], "-fuse-ld=lld", "-O2", "-o", str(output),
         str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


_compile_nvram_shim = compile_nvram_shim


def compile_runtime_nvram_wrapper(profile: dict, output: Path) -> bool:
    """Compile a static NVRAM reader outside the PID-1 namespace."""
    state = profile.get("supervisor_config", {}).get("runtime_state", [])
    entries = []
    for item in state if isinstance(state, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        parts = item["path"].split("/", 1)
        if (len(parts) == 2 and parts[0] == "gh_nvram" and parts[1]
                and isinstance(item.get("content"), str)):
            entries.append((parts[1], item["content"]))
    if not entries:
        return False
    clang = shutil.which("clang")
    linker = shutil.which("ld.lld")
    if not clang or not linker:
        return False
    source = (
        "#include <string.h>\n"
        "#include <unistd.h>\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc != 3 || __builtin_strcmp(argv[1], \"get\") != 0) "
        "{ return 127; }\n"
        "    const char *key = argv[2];\n"
        "    const char *value = \"\";\n"
        "    size_t length = 0;\n"
        "    if (0) {\n"
        + "".join(
            f"        if (__builtin_strcmp(key, {json.dumps(key)}) == 0) "
            f"{{ value = {json.dumps(value)}; "
            f"length = __builtin_strlen(value); }}\n"
            for key, value in entries)
        + "    }\n"
        "    if (length) { if (write(1, value, length) != (ssize_t)length) "
        "{ return 126; } }\n"
        "    return 0;\n"
        "}\n"
    )
    source_path = output.with_suffix(".c")
    source_path.write_text(source, encoding="utf-8")
    target = platform(profile.get("architecture")).helper_triple
    result = subprocess.run(
        [clang, f"--target={target}", "-fuse-ld=lld", "-static", "-O2",
         "-o", str(output), str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


def compile_sched_shim(architecture: str | None, output: Path) -> bool:
    """Compile a minimal ``sched_setscheduler`` preload shim for unprivileged PRoot."""
    clang = shutil.which("clang")
    if not clang:
        return False
    compile_flags = platform(architecture).helper_compile_flags()
    source_path = output.with_suffix(".c")
    source_path.write_text(
        "int sched_setscheduler(int pid, int policy, const void *param) {\n"
        "    (void)pid; (void)policy; (void)param;\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [clang, compile_flags[0], "-nostdlib", "-shared", "-fPIC",
         compile_flags[1], "-fuse-ld=lld", "-O2", "-o", str(output),
         str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


_compile_nvram_shim = compile_nvram_shim
