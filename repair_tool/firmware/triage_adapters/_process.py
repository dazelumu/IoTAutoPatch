"""Bounded subprocess capture and report persistence for diagnostic adapters."""
from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from ...errors import RepairError
from ...paths import contains_or_equals
from ...storage import save_json, sha
from ..runtime import capability_report

MAX_CAPTURE_BYTES = 16 * 1024 * 1024
CAPTURE_POLL_SECONDS = 0.05


def output_bytes(value: Any) -> bytes:
    """Normalize captured stdout/stderr values into raw bytes."""
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return bytes(value)


_output_bytes = output_bytes


class DiagnosticProcess:
    """Share filesystem, process and reporting rules across configured backends."""

    backend: str
    display_name: str
    timeout_seconds: int
    enabled: bool
    required: bool
    executable: Path | None
    work_root: Path | None
    peer_work_roots: tuple[Path, ...]

    @staticmethod
    def _write_capture(output: Path, stdout: bytes, stderr: bytes) -> None:
        for directory in ("raw", "stdout", "stderr"):
            (output / directory).mkdir(parents=True, exist_ok=True)
        (output / "raw" / "stdout.bin").write_bytes(stdout[:MAX_CAPTURE_BYTES])
        (output / "raw" / "stderr.bin").write_bytes(stderr[:MAX_CAPTURE_BYTES])
        (output / "stdout" / "stdout.txt").write_text(
            stdout[:MAX_CAPTURE_BYTES].decode("utf-8", errors="replace"),
            encoding="utf-8")
        (output / "stderr" / "stderr.txt").write_text(
            stderr[:MAX_CAPTURE_BYTES].decode("utf-8", errors="replace"),
            encoding="utf-8")

    @staticmethod
    def _child_env() -> dict[str, str]:
        env = {"PATH": os.environ.get("PATH", "")}
        for name in ("HOME", "LANG"):
            if name in os.environ:
                env[name] = os.environ[name]
        return env

    @staticmethod
    def _terminate_process_group(process: subprocess.Popen) -> None:
        """Stop the child and processes in its isolated group."""
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                return
            except OSError:
                pass
        process.kill()

    @staticmethod
    def _input_unchanged(path: Path, expected_sha256: str) -> bool:
        try:
            return sha(path) == expected_sha256
        except OSError:
            return False

    def _execute_process(self, command: list[str], cwd: Path,
                         raw_dir: Path) -> dict:
        """Capture tool output to files with a hard per-stream limit."""
        stdout_path = raw_dir / "stdout.bin"
        stderr_path = raw_dir / "stderr.bin"
        started = time.monotonic()
        returncode: int | None = None
        execution_error: str | None = None
        process: subprocess.Popen | None = None
        reason: str | None = None
        try:
            with stdout_path.open("wb") as stdout_stream, \
                    stderr_path.open("wb") as stderr_stream:
                process = subprocess.Popen(
                    command,
                    cwd=cwd,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_stream,
                    stderr=stderr_stream,
                    env=self._child_env(),
                    start_new_session=True,
                )
                while process.poll() is None:
                    elapsed = time.monotonic() - started
                    if elapsed >= self.timeout_seconds:
                        reason = "timeout"
                    elif max(stdout_path.stat().st_size,
                             stderr_path.stat().st_size) >= MAX_CAPTURE_BYTES:
                        reason = "output_limit"
                    if reason is not None:
                        self._terminate_process_group(process)
                        break
                    time.sleep(CAPTURE_POLL_SECONDS)
                returncode = process.wait()
                if reason is None and max(stdout_path.stat().st_size,
                                          stderr_path.stat().st_size) >= MAX_CAPTURE_BYTES:
                    reason = "output_limit"
        except OSError as exc:
            execution_error = f"Cannot execute {self.display_name}: {exc}"
            if process is not None and process.poll() is None:
                self._terminate_process_group(process)
                returncode = process.wait()
        output_limited = reason == "output_limit"
        if output_limited:
            for path in (stdout_path, stderr_path):
                with path.open("r+b") as stream:
                    stream.truncate(min(path.stat().st_size, MAX_CAPTURE_BYTES))

        def read_bounded(path: Path) -> bytes:
            try:
                with path.open("rb") as stream:
                    return stream.read(MAX_CAPTURE_BYTES)
            except OSError:
                if execution_error is None:
                    raise
                return b""

        return {
            "stdout": read_bounded(stdout_path),
            "stderr": read_bounded(stderr_path),
            "returncode": returncode,
            "timed_out": reason == "timeout",
            "output_limited": output_limited,
            "failure_reason": reason,
            "error": execution_error,
            "duration_seconds": round(time.monotonic() - started, 6),
            "capture_limit_bytes": MAX_CAPTURE_BYTES,
            "process_group": True,
        }

    def _validate_work_layout(self, output: Path,
                              protected_inputs: tuple[Path, ...]) -> None:
        work_roots = [self.work_root.resolve()] + [
            root.resolve() for root in self.peer_work_roots
        ]
        protected = [path.resolve() for path in protected_inputs]
        protected.append(self.executable.resolve())
        output_root = output.parent
        for index, left in enumerate(work_roots):
            for right in work_roots[index + 1:]:
                if contains_or_equals(left, right):
                    raise RepairError(
                        "preparation_failed",
                        "Rehost backend work directories must not contain each other")
            if contains_or_equals(left, output) or \
                    contains_or_equals(left, output_root):
                raise RepairError(
                    "preparation_failed",
                    "Rehost backend work and triage output directories "
                    "must not contain each other")
            if any(contains_or_equals(left, path) for path in protected):
                raise RepairError(
                    "preparation_failed",
                    f"{self.display_name} work directory must not contain configured inputs "
                    "or its executable")

    def _base_report(self, run_id: str, mode: str, firmware: Path,
                     firmware_sha256: str) -> dict:
        return {
            "schema": "triage-report-v1",
            "kind": "firmware-triage",
            "backend": self.backend,
            "status": f"{self.backend}_execution_failed",
            "mode": mode,
            "run_id": run_id,
            "authoritative": False,
            "configuration": {
                "enabled": self.enabled,
                "required": self.required,
                "executable": str(self.executable) if self.executable else None,
                "work_root": str(self.work_root) if self.work_root else None,
                "timeout_seconds": self.timeout_seconds,
            },
            "firmware": {
                "sha256": firmware_sha256,
                "size": firmware.stat().st_size,
                "original_unchanged": True,
            },
        }

    @classmethod
    def _finish(cls, output: Path, report: dict) -> dict:
        capability = capability_report(cls.backend)
        if capability["capabilities"]["authoritative_verification"] is not False:
            raise RepairError("preparation_failed",
                              f"{cls.display_name} capability must remain diagnostic-only")
        save_json(output / "capability-report.json", capability)
        report["output"] = str(output)
        save_json(output / "report.json", report)
        return report
