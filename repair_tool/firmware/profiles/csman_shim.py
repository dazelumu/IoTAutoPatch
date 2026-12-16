"""Guest ``libcsman.so`` and legacy LinuxThreads compatibility shim."""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

from ...arch.platforms import platform

_CSMAN_SEED_FILES = (
    "usr/www/reset.dat",
    "usr/www/pre7.dat",
    "usr/mv2ram/tmp/csman/pre4.dat",
    "ram/tmp/csman/pre4.dat",
    "tmp/csman/pre4.dat",
)


def detect_csman_daemon(rootfs: Path, daemon_rel: str) -> bool:
    """Return True when *daemon_rel* dynamically depends on ``lib/libcsman.so``."""
    lib_csman = rootfs / "lib" / "libcsman.so"
    daemon_path = rootfs / daemon_rel.lstrip("/")
    if not lib_csman.is_file() or not daemon_path.is_file() or daemon_path.is_symlink():
        return False
    try:
        raw = daemon_path.read_bytes()
    except OSError:
        return False
    return b"libcsman.so" in raw or b"open_csman" in raw


def parse_csman_defaults(rootfs: Path) -> dict[int, bytes]:
    """Decode default CSID records from compressed CSMan seed blobs in *rootfs*."""
    cs_db: dict[int, bytes] = {}
    for rel in _CSMAN_SEED_FILES:
        path = rootfs / rel
        if not path.is_file() or path.is_symlink():
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        payload = raw
        if raw[:2] == b"CS" and len(raw) >= 16:
            try:
                payload = zlib.decompress(raw[16:])
            except zlib.error:
                continue
        pos = 0
        while pos + 6 <= len(payload):
            csid, length = struct.unpack_from("<IH", payload, pos)
            if csid == 0 or pos + 6 + length > len(payload):
                break
            cs_db[csid] = payload[pos + 6:pos + 6 + length]
            pos += 6 + length
    cs_db[0x80020110] = struct.pack("<I", 1)
    cs_db[0x80020100] = struct.pack("<I", 1)
    cs_db.setdefault(0x00020004, struct.pack("<I", 300))
    return cs_db


def uses_legacy_linuxthreads(rootfs: Path) -> bool:
    """Return True when the rootfs ships old uClibc LinuxThreads (no NPTL)."""
    candidate = rootfs / "lib" / "libpthread.so.0"
    for _ in range(5):
        if candidate.is_symlink():
            target = os.readlink(candidate)
            if target.startswith("/"):
                candidate = rootfs / target.lstrip("/")
            else:
                candidate = candidate.parent / target
            continue
        break
    if not candidate.is_file():
        return False
    try:
        return b"__pthread_manager" in candidate.read_bytes()
    except OSError:
        return False


def _render_csman_shim_c(cs_db: dict[int, bytes], *, linuxthreads: bool) -> str:
    """Render self-contained C source for ``librepair-csman.so``."""
    blob = bytearray()
    for csid, val in sorted(cs_db.items()):
        clipped = val[:256]
        blob.extend(struct.pack("<II", csid, len(clipped)))
        blob.extend(clipped)
    blob.extend(struct.pack("<II", 0, 0))
    blob_bytes = ",".join(str(b) for b in blob)
    pthread_stub = ""
    if linuxthreads:
        pthread_stub = (
            "int pthread_create(unsigned long *thread, const void *attr, "
            "void *(*start_routine)(void *), void *arg) {\n"
            "    (void)attr;\n"
            "    if (thread) *thread = 1;\n"
            "    start_routine(arg);\n"
            "    return 0;\n"
            "}\n"
            "int pthread_detach(unsigned long thread) { (void)thread; return 0; }\n"
            "void pthread_exit(void *retval) { (void)retval; }\n"
        )
    return f"""
static const unsigned char cs_init[] = {{{blob_bytes}}};
static unsigned int cs_w_id[128];
static unsigned int cs_w_len[128];
static unsigned char cs_w_val[128][256];
static int cs_w_count = 0;

int open_csman(const char *path, int mode) {{ (void)path; (void)mode; return 1; }}
int close_csman(int fd) {{ (void)fd; return 0; }}
int chkdirty_csman(int fd) {{ (void)fd; return 0; }}
int dump_csman(int fd, const char *path) {{ (void)fd; (void)path; return 0; }}

int read_csman(int fd, unsigned int csid, void *buf, unsigned int len, int mode) {{
    (void)fd; (void)mode;
    unsigned char *out = (unsigned char *)buf;
    if (out) {{
        for (unsigned int j = 0; j < len; j++) out[j] = 0;
    }}
    for (int i = 0; i < cs_w_count; i++) {{
        if (cs_w_id[i] == csid) {{
            unsigned int n = cs_w_len[i] < len ? cs_w_len[i] : len;
            if (out) {{
                for (unsigned int j = 0; j < n; j++) out[j] = cs_w_val[i][j];
            }}
            return 0;
        }}
    }}
    unsigned int pos = 0;
    while (1) {{
        unsigned int id = (unsigned int)cs_init[pos]
            | ((unsigned int)cs_init[pos + 1] << 8)
            | ((unsigned int)cs_init[pos + 2] << 16)
            | ((unsigned int)cs_init[pos + 3] << 24);
        unsigned int ilen = (unsigned int)cs_init[pos + 4]
            | ((unsigned int)cs_init[pos + 5] << 8)
            | ((unsigned int)cs_init[pos + 6] << 16)
            | ((unsigned int)cs_init[pos + 7] << 24);
        pos += 8;
        if (id == 0 && ilen == 0) break;
        if (id == csid) {{
            unsigned int n = ilen < len ? ilen : len;
            if (out) {{
                for (unsigned int j = 0; j < n; j++) out[j] = cs_init[pos + j];
            }}
            return 0;
        }}
        pos += ilen;
    }}
    return 0;
}}

int write_csman(int fd, unsigned int csid, const void *buf, unsigned int len, int mode) {{
    (void)fd; (void)mode;
    const unsigned char *src = (const unsigned char *)buf;
    int idx = -1;
    for (int i = 0; i < cs_w_count; i++) {{
        if (cs_w_id[i] == csid) {{ idx = i; break; }}
    }}
    if (idx < 0) {{
        if (cs_w_count >= 128) return 0;
        idx = cs_w_count++;
        cs_w_id[idx] = csid;
    }}
    unsigned int n = len < 256 ? len : 256;
    cs_w_len[idx] = n;
    if (src) {{
        for (unsigned int j = 0; j < n; j++) cs_w_val[idx][j] = src[j];
    }}
    return 0;
}}

int daemon(int nochdir, int noclose) {{ (void)nochdir; (void)noclose; return 0; }}
{pthread_stub}
"""


def compile_csman_shim(architecture: str | None, rootfs: Path, output: Path) -> bool:
    """Cross-compile a memory-backed CSMan + LinuxThreads preload library."""
    clang = shutil.which("clang")
    if not clang:
        return False
    compile_flags = platform(architecture).helper_compile_flags()
    cs_db = parse_csman_defaults(rootfs)
    linuxthreads = uses_legacy_linuxthreads(rootfs)
    source_path = output.with_suffix(".c")
    source_path.write_text(
        _render_csman_shim_c(cs_db, linuxthreads=linuxthreads),
        encoding="utf-8",
    )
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
