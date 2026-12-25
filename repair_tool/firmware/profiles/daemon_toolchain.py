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
         compile_flags[1], "-fuse-ld=lld", "-Wl,--hash-style=both", "-O2", "-o", str(output),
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
         compile_flags[1], "-fuse-ld=lld", "-Wl,--hash-style=both", "-O2", "-o", str(output),
         str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


def compile_ipv6_disable_shim(architecture: str | None, output: Path) -> bool:
    """Compile a minimal preload shim tolerating multicast/IPv6 ``setsockopt`` failures under QEMU."""
    clang = shutil.which("clang")
    if not clang:
        return False
    sys_setsockopt_map = {
        "mips32be": 4181,
        "mips32le": 4181,
        "arm32le": 294,
        "aarch64le": 208,
    }
    arch_key = str(architecture or "")
    sys_setsockopt = sys_setsockopt_map.get(arch_key)
    if sys_setsockopt is None:
        return False
    compile_flags = platform(architecture).helper_compile_flags()
    source_path = output.with_suffix(".c")
    source_path.write_text(
        "extern long syscall(long number, ...);\n"
        f"#define REPAIR_SYS_SETSOCKOPT {sys_setsockopt}\n"
        "int setsockopt(int fd, int level, int optname, const void *optval, unsigned int optlen) {\n"
        "    int rc = (int)syscall(REPAIR_SYS_SETSOCKOPT, fd, level, optname, optval, optlen);\n"
        "    if (rc < 0 && level == 0 && (optname == 32 || optname == 33 || optname == 34 || optname == 35)) {\n"
        "        return 0;\n"
        "    }\n"
        "    if (rc < 0 && level == 41 && (optname == 17 || optname == 18 || optname == 19 || optname == 20 || optname == 26)) {\n"
        "        return 0;\n"
        "    }\n"
        "    return rc;\n"
        "}\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [clang, compile_flags[0], "-nostdlib", "-shared", "-fPIC",
         compile_flags[1], "-fuse-ld=lld", "-Wl,--hash-style=both", "-O2", "-o", str(output),
         str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


def compile_ppp_shim(architecture: str | None, output: Path) -> bool:
    """Compile a minimal preload shim redirecting ``/dev/ppp`` opens and ioctls."""
    clang = shutil.which("clang")
    if not clang:
        return False
    sys_map = {
        "mips32be": (4005, 4054),
        "mips32le": (4005, 4054),
        "arm32le": (5, 54),
    }
    nums = sys_map.get(str(architecture or ""))
    if nums is None:
        return False
    sys_open, sys_ioctl = nums
    compile_flags = platform(architecture).helper_compile_flags()
    source_path = output.with_suffix(".c")
    source_path.write_text(
        "extern long syscall(long number, ...);\n"
        f"#define REPAIR_SYS_OPEN {sys_open}\n"
        f"#define REPAIR_SYS_IOCTL {sys_ioctl}\n"
        "static int g_ppp_fd = -1;\n"
        "static int eq_dev_ppp(const char *p) {\n"
        "    static const char k[9] = {'/','d','e','v','/','p','p','p',0};\n"
        "    if (!p) return 0;\n"
        "    for (int i = 0; i < 9; i++) {\n"
        "        if (p[i] != k[i]) return 0;\n"
        "    }\n"
        "    return 1;\n"
        "}\n"
        "int open(const char *path, int flags, unsigned int mode) {\n"
        "    if (eq_dev_ppp(path)) {\n"
        "        int fd = (int)syscall(REPAIR_SYS_OPEN, \"/dev/null\", flags, mode);\n"
        "        if (fd >= 0) g_ppp_fd = fd;\n"
        "        return fd;\n"
        "    }\n"
        "    return (int)syscall(REPAIR_SYS_OPEN, path, flags, mode);\n"
        "}\n"
        "int open64(const char *path, int flags, unsigned int mode) {\n"
        "    return open(path, flags, mode);\n"
        "}\n"
        "int ioctl(int fd, unsigned long req, unsigned long arg) {\n"
        "    if (g_ppp_fd >= 0 && fd == g_ppp_fd) {\n"
        "        return 0;\n"
        "    }\n"
        "    return (int)syscall(REPAIR_SYS_IOCTL, fd, req, arg);\n"
        "}\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [clang, compile_flags[0], "-nostdlib", "-shared", "-fPIC",
         compile_flags[1], "-fuse-ld=lld", "-Wl,--hash-style=both", "-O2", "-o", str(output),
         str(source_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode == 0 and output.is_file()


_compile_nvram_shim = compile_nvram_shim
