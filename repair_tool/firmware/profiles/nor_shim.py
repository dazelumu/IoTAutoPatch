"""Guest NOR-flash (``libnorutil.so`` / TinyDB) preload shim and seeding helpers."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from ...arch.platforms import EM_ARM, classify_elf_identity, platform

NOR_BLOCK_SIZE = 65536
NOR_FILE_BYTES = 131072


def detect_nor_tinydb_daemon(rootfs: Path, daemon_rel: str) -> bool:
    """Return True when the rootfs target relies on ``libnorutil.so`` / TinyDB under EABI/MIPS."""
    rootfs = Path(rootfs)
    if not (rootfs / "lib" / "libnorutil.so").is_file():
        return False
    has_tinydb = (
        (rootfs / "lib" / "libtinydb.so").is_file()
        or (rootfs / "usr" / "sbin" / "import").is_file()
        or (rootfs / "etc" / "db" / "dbinput.db").is_file()
    )
    if not has_tinydb:
        return False
    target_path = rootfs / daemon_rel.lstrip("/")
    if not target_path.is_file() or target_path.is_symlink():
        return False
    try:
        raw = target_path.read_bytes()
    except OSError:
        return False
    if len(raw) >= 40 and raw[:4] == b"\x7fELF" and raw[4] == 1:
        byteorder = "big" if raw[5] == 2 else "little"
        machine = int.from_bytes(raw[18:20], byteorder)
        e_flags = int.from_bytes(raw[36:40], byteorder)
        if machine == EM_ARM:
            ident = classify_elf_identity(
                elf_class="ELF32",
                endianness=byteorder,
                machine_code=machine,
                e_flags=e_flags,
            )
            if ident.get("abi") == "oabi":
                return False
    return b"libtinydb.so" in raw or b"libnorutil.so" in raw or b"NorGetBlockSize" in raw


def _render_nor_shim_c() -> str:
    """Render standalone C source implementing ``libnorutil.so`` over ``/tmp/norchar*``."""
    return f"""
extern int open(const char *path, int flags, ...);
extern int read(int fd, void *buf, unsigned int len);
extern int write(int fd, const void *buf, unsigned int len);
extern long lseek(int fd, long offset, int whence);
extern int close(int fd);

#define NOR_BLK_SIZE {NOR_BLOCK_SIZE}
#define O_RDWR_LINUX 2
#define SEEK_SET_LINUX 0

static int g_active_blk = 0;

static void nor_path(int blk, char *out) {{
    static const char prefix[13] = {{'/','t','m','p','/','n','o','r','c','h','a','r',0}};
    for (int i = 0; i < 12; i++) out[i] = prefix[i];
    out[12] = (char)('0' + (blk & 1));
    out[13] = 0;
}}

static int nor_open_rw(int blk) {{
    char path[16];
    if (blk < 0 || blk > 1) return -1;
    nor_path(blk, path);
    return open(path, O_RDWR_LINUX, 0666);
}}

int NorGetBlockSize(int blk, unsigned int *out_size) {{
    int fd = nor_open_rw(blk);
    if (fd < 0) return -2;
    close(fd);
    if (out_size) *out_size = (unsigned int)NOR_BLK_SIZE;
    return 0;
}}

int NorFReadBlock(int blk, void *buf, int len, int offset) {{
    if (!buf || blk < 0 || blk > 1 || len <= 0 || offset < 0) return -1;
    int fd = nor_open_rw(blk);
    if (fd < 0) return -2;
    if (lseek(fd, (long)offset, SEEK_SET_LINUX) < 0) {{ close(fd); return -3; }}
    int got = read(fd, buf, (unsigned int)len);
    close(fd);
    return got < 0 ? -3 : got;
}}

int NorFWriteBlock(int blk, const void *buf, int len, int offset) {{
    if (!buf || blk < 0 || blk > 1 || len <= 0 || offset < 0) return -1;
    int fd = nor_open_rw(blk);
    if (fd < 0) return -2;
    if (lseek(fd, (long)offset, SEEK_SET_LINUX) < 0) {{ close(fd); return -3; }}
    int put = write(fd, buf, (unsigned int)len);
    close(fd);
    return put < 0 ? -3 : put;
}}

int NorReadActiveBlock(int blk, void *buf, int len, int offset) {{
    return NorFReadBlock(g_active_blk & 1, buf, len, offset);
}}

int NorWriteNewBlock(int blk, const void *buf, int len, int offset) {{
    int next = (g_active_blk + 1) & 1;
    int res = NorFWriteBlock(next, buf, len, offset);
    if (res >= 0) g_active_blk = next;
    return res;
}}

int NorWriteNewBlockData(int blk, const void *buf, int len, unsigned int magic) {{
    if (!buf || blk < 0 || blk > 1 || len <= 0) return -1;
    int next = (g_active_blk + 1) & 1;
    int fd = nor_open_rw(next);
    if (fd < 0) return -2;
    unsigned int m = magic;
    int chunk = len <= (NOR_BLK_SIZE - 8) ? len : (NOR_BLK_SIZE - 8);
    (void)lseek(fd, 0, SEEK_SET_LINUX);
    (void)write(fd, &m, 4);
    int put = write(fd, buf, (unsigned int)chunk);
    (void)lseek(fd, (long)(NOR_BLK_SIZE - 4), SEEK_SET_LINUX);
    (void)write(fd, &m, 4);
    close(fd);
    if (put < 0) return -3;
    g_active_blk = next;
    return len;
}}

int NorReadActiveBlockData(int blk, void *buf, int max_len, unsigned int *out_magic) {{
    if (!buf || blk < 0 || blk > 1 || max_len <= 0) return -1;
    int fd = nor_open_rw(g_active_blk & 1);
    if (fd < 0) return -2;
    unsigned int m = 0;
    (void)lseek(fd, 0, SEEK_SET_LINUX);
    (void)read(fd, &m, 4);
    int chunk = max_len <= (NOR_BLK_SIZE - 8) ? max_len : (NOR_BLK_SIZE - 8);
    int got = read(fd, buf, (unsigned int)chunk);
    close(fd);
    if (out_magic) *out_magic = m;
    return got < 0 ? -3 : got;
}}
"""


def compile_nor_shim(architecture: str | None, output: Path) -> bool:
    """Cross-compile ``librepair-nor.so`` backed by ``/tmp/norchar*``."""
    clang = shutil.which("clang")
    if not clang:
        return False
    compile_flags = platform(architecture).helper_compile_flags()
    source_path = output.with_suffix(".c")
    source_path.write_text(_render_nor_shim_c(), encoding="utf-8")
    result = subprocess.run(
        [
            clang,
            compile_flags[0],
            "-nostdlib",
            "-fno-builtin",
            "-shared",
            "-fPIC",
            compile_flags[1],
            "-fuse-ld=lld",
            "-Wl,--allow-shlib-undefined",
            "-O1",
            "-o",
            str(output),
            str(source_path),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return result.returncode == 0 and output.is_file()


def ensure_nor_backing_files(runtime_dir: Path) -> None:
    """Pre-create zeroed 128 KiB ``norchar0``/``norchar1`` files in ``runtime_dir``."""
    runtime_dir = Path(runtime_dir)
    runtime_dir.mkdir(parents=True, exist_ok=True)
    for idx in (0, 1):
        path = runtime_dir / f"norchar{idx}"
        if not path.exists() or path.stat().st_size < NOR_FILE_BYTES:
            path.write_bytes(b"\x00" * NOR_FILE_BYTES)


def seed_tinydb_runtime(
    rootfs: Path,
    runtime_dir: Path,
    prefix: list[str],
    env: dict[str, str],
    *,
    runner=subprocess.run,
) -> dict | None:
    """Seed TinyDB runtime state under isolated ``proot`` before starting ``rtspd``."""
    rootfs = Path(rootfs)
    ensure_nor_backing_files(runtime_dir)
    actions: list[dict] = []
    commands: list[list[str]] = []
    if (rootfs / "usr" / "sbin" / "import").is_file() and (rootfs / "etc" / "db" / "actinput.db").is_file():
        commands.append(["/usr/sbin/import", "-a", "/etc/db/actinput.db"])
    if (rootfs / "bin" / "tdb").is_file() and (rootfs / "etc" / "db" / "dbinput.db").is_file():
        commands.append(["/bin/tdb", "migrate", "/etc/db/dbinput.db"])
    for argv in commands:
        result = runner(
            [*prefix, *argv],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=15.0,
            check=False,
        )
        actions.append({
            "argv": argv,
            "returncode": int(getattr(result, "returncode", -1)),
        })
    return {"seeded": True, "actions": actions} if actions else None
