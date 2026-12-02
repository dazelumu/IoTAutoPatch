#!/usr/bin/env python3
"""Narrow launcher for the official Greenhouse evaluation container.

The caller cannot choose an image, Docker option, shell command, firmware path
outside a controller-owned Greenhouse work tree, or arbitrary Greenhouse
arguments.  The wrapper runs only diagnostic rehost mode and emits a bounded
``greenhouse-report-v1`` object for the controller adapter.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


IMAGE = "greenhouse:usenix-eval-jul2023"
FIRMWARE_ROOT = Path.home() / "firmware-lab"
ALLOWED_BRANDS = {
    "asus", "belkin", "dlink", "edimax", "engenius", "linksys",
    "netgear", "tenda", "tplink", "trendnet", "ubiquiti", "zyxel",
}
MAX_FIRMWARE_BYTES = 2 * 1024 * 1024 * 1024
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
_SERVICE = re.compile(r"^[A-Za-z0-9/_:][A-Za-z0-9._:+/-]{0,127}$")
REPORT_BEGIN = "-----BEGIN GREENHOUSE REPORT-----"
REPORT_END = "-----END GREENHOUSE REPORT-----"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_firmware(value: str) -> Path:
    raw = Path(value)
    if raw.is_symlink() or not raw.is_file():
        raise ValueError("firmware input must be a regular controller copy")
    path = raw.resolve(strict=True)
    if not path.is_relative_to(FIRMWARE_ROOT):
        raise ValueError("firmware copy is outside firmware-lab")
    if ("triage-work" not in path.parts
            and "rehost-global-work" not in path.parts
            or "greenhouse" not in path.parts):
        raise ValueError("firmware copy is outside a Greenhouse triage work tree")
    if "," in str(path):
        raise ValueError("firmware path may not contain a comma")
    size = path.stat().st_size
    if size <= 0 or size > MAX_FIRMWARE_BYTES:
        raise ValueError("firmware copy has an invalid size")
    return path


def terminate(process: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (OSError, PermissionError, ProcessLookupError):
        process.kill()


def run_container(firmware: Path, brand: str,
                  timeout: int) -> tuple[int, bytes, bytes, bool, bool]:
    """Run the fixed official image and capture each stream to 16 MiB."""
    work = firmware.parent.resolve()
    container_script = r"""
set -eu
cp "/controller/$2" /tmp/firmware.bin
bash /gh/docker_init.sh
set +e
bash -o pipefail /gh/run.sh "$1" /tmp/firmware.bin
rc=$?
set -e
digest=$(sha256sum /tmp/firmware.bin | awk '{print $1}')
if [ -d "/gh/results/$digest" ]; then
  rm -rf /controller/export
  cp -a "/gh/results/$digest" /controller/export
  chmod -R u+rwX,go+rX /controller/export
fi
exit "$rc"
"""
    command = [
        "/usr/bin/docker", "run", "--rm", "--privileged",
        "--mount", "type=bind,src=/dev,dst=/host/dev",
        "--mount", f"type=bind,src={work},dst=/controller",
        IMAGE, "/bin/bash", "-lc", container_script, "greenhouse", brand,
        firmware.name,
    ]
    started = time.monotonic()
    timed_out = False
    limited = False
    with tempfile.TemporaryDirectory(prefix="greenhouse-capture-") as temporary:
        stdout_path = Path(temporary) / "stdout.bin"
        stderr_path = Path(temporary) / "stderr.bin"
        with stdout_path.open("wb") as stdout_stream, \
                stderr_path.open("wb") as stderr_stream:
            process = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=stdout_stream,
                stderr=stderr_stream,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                start_new_session=True)
            while process.poll() is None:
                if time.monotonic() - started >= timeout:
                    timed_out = True
                elif max(stdout_path.stat().st_size,
                         stderr_path.stat().st_size) >= MAX_CAPTURE_BYTES:
                    limited = True
                if timed_out or limited:
                    terminate(process)
                    break
                time.sleep(0.2)
            code = process.wait()
        stdout = stdout_path.read_bytes()[:MAX_CAPTURE_BYTES]
        stderr = stderr_path.read_bytes()[:MAX_CAPTURE_BYTES]
    return code, stdout, stderr, timed_out, limited


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("operation", choices=("diagnostic-only",))
    parser.add_argument("--mode", required=True, choices=("rehost",))
    parser.add_argument("--firmware", required=True)
    parser.add_argument("--brand", required=True, choices=sorted(ALLOWED_BRANDS))
    parser.add_argument("--service", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=9000)
    args = parser.parse_args(argv)
    try:
        firmware = validate_firmware(args.firmware)
        if not _SERVICE.fullmatch(args.service):
            raise ValueError("service is invalid")
        if not 60 <= args.timeout_seconds <= 86400:
            raise ValueError("timeout must be 60..86400 seconds")
        before = sha256(firmware)
        started = time.monotonic()
        code, stdout, stderr, timed_out, output_limited = run_container(
            firmware, args.brand, args.timeout_seconds)
        if sha256(firmware) != before:
            raise ValueError("controller firmware copy changed during Greenhouse execution")
    except (OSError, ValueError) as exc:
        print(json.dumps({"schema": "greenhouse-controller-error-v1",
                          "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2

    # The official runner may end with a successful cleanup command even when
    # Greenhouse failed.  Its explicit completion marker is authoritative.
    text = stdout.decode("utf-8", errors="replace")
    markers = re.findall(r"GHREHOST COMPLETE:\s*(-?\d+)", text)
    official_code = int(markers[-1]) if markers else code
    exported = (firmware.parent / "export").is_dir()
    success = (official_code == 0 and not timed_out and not output_limited
               and exported)
    if stdout:
        sys.stderr.buffer.write(stdout)
    if stderr:
        sys.stderr.buffer.write(stderr)
    report = {
        "schema": "greenhouse-report-v1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "tool": {"name": "Greenhouse", "version": IMAGE,
                 "environment": "official-evaluation-container"},
        "input": {"firmware_sha256": before, "brand": args.brand},
        "target": {},
        "results": {"rehost": "success" if success else "failed",
                    "exported": exported, "official_returncode": official_code,
                    "container_returncode": code, "timed_out": timed_out,
                    "output_limited": output_limited,
                    "duration_seconds": round(time.monotonic() - started, 6)},
        "interventions": [],
        "crashes": [],
        "patch_suggestions": [],
        "services": [{"path": args.service, "protocol": "http", "port": 80}],
    }
    print(REPORT_BEGIN)
    print(json.dumps(report, ensure_ascii=False, separators=(",", ":")))
    print(REPORT_END)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
