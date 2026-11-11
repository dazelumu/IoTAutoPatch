"""Greenhouse diagnostic-only execute adapter.

The command line below is a conservative controller contract for a tool that
emits ``greenhouse-report-v1``.  It is not a claim of compatibility with any
particular version of the real Greenhouse CLI.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from ...config import RepairError
from ...storage import save_json, sha
from ..diagnostics_intake import GREENHOUSE_REPORT_SCHEMA, load_report
from ..diagnostics_ledger import DiagnosticsLedger
from ..runtime import capability_report


_CONFIG_KEYS = {
    "enabled", "executable", "work_root", "timeout_seconds", "required",
}
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_FUZZ_SECONDS = 300
CAPTURE_POLL_SECONDS = 0.05
_SERVICE = re.compile(r"^[A-Za-z0-9/_:][A-Za-z0-9._:+/-]{0,127}$")
_REPORT_BEGIN = b"-----BEGIN GREENHOUSE REPORT-----"
_REPORT_END = b"-----END GREENHOUSE REPORT-----"
_ARGV_CONTRACT = [
    "diagnostic-only", "--mode", "<rehost|replay|fuzz>",
    "--firmware", "<isolated-firmware-copy>", "--brand", "<selected-brand>",
    "--service", "<selected-service>",
]
_REAL_CLI_NOTE = "Controlled official-image wrapper is installed; real firmware compatibility is unverified"


def _output_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return bytes(value)


def _contains_or_equals(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


class GreenhouseAdapter:
    """Execute Greenhouse as an untrusted, diagnostic-only backend."""

    backend = "greenhouse"

    def __init__(self, executable: Path | None, work_root: Path | None,
                 timeout_seconds: int, *, enabled: bool = True,
                 required: bool = False, expose_to_model: bool = False,
                 peer_work_roots: tuple[Path, ...] = ()) -> None:
        if type(timeout_seconds) is not int or timeout_seconds < 1:
            raise RepairError(
                "preparation_failed",
                "triage.greenhouse.timeout_seconds must be a positive integer")
        for name, value in (("enabled", enabled), ("required", required),
                            ("expose_to_model", expose_to_model)):
            if not isinstance(value, bool):
                raise RepairError("preparation_failed",
                                  f"triage.greenhouse.{name} must be boolean")
        if executable is not None and (
                executable.name.lower() in {"sudo", "sudo.exe"}
                or executable.resolve().name.lower() in {"sudo", "sudo.exe"}):
            raise RepairError("preparation_failed",
                              "triage.greenhouse may not invoke sudo")
        self.executable = executable
        self.work_root = work_root
        self.timeout_seconds = timeout_seconds
        self.enabled = enabled
        self.required = required
        self.expose_to_model = expose_to_model
        self.peer_work_roots = tuple(peer_work_roots)

    @classmethod
    def from_config(cls, cfg: dict) -> "GreenhouseAdapter":
        triage = cfg.get("triage", {})
        if not isinstance(triage, dict):
            raise RepairError("preparation_failed", "triage must be an object")
        values = triage.get("greenhouse", {})
        if not isinstance(values, dict):
            raise RepairError("preparation_failed",
                              "triage.greenhouse must be an object")
        unexpected = set(values) - _CONFIG_KEYS
        if unexpected:
            raise RepairError(
                "preparation_failed",
                f"Unexpected triage.greenhouse fields: {sorted(unexpected)}")
        config_path = Path(cfg.get("config_path", ".")).resolve()

        def configured_path(value: Any) -> Path | None:
            if value is None or value == "":
                return None
            if not isinstance(value, str):
                raise RepairError("preparation_failed",
                                  "triage.greenhouse paths must be strings")
            path = Path(value)
            return (path if path.is_absolute() else config_path.parent / path).resolve()

        peer_work_roots = tuple(
            path for backend in ("firmae", "firmwell")
            if isinstance(triage.get(backend), dict)
            for path in (configured_path(triage[backend].get("work_root")),)
            if path is not None
        )
        diagnostics = cfg.get("firmware", {}).get("diagnostics", {})
        if not isinstance(diagnostics, dict) or not isinstance(
                diagnostics.get("expose_to_model", False), bool):
            raise RepairError(
                "preparation_failed",
                "firmware.diagnostics.expose_to_model must be boolean")
        return cls(
            configured_path(values.get("executable")),
            configured_path(values.get("work_root")),
            values.get("timeout_seconds"),
            enabled=values.get("enabled", False),
            required=values.get("required", False),
            expose_to_model=diagnostics.get("expose_to_model", False),
            peer_work_roots=peer_work_roots,
        )

    def configuration_status(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled"
        if self.executable is None:
            return False, "executable_not_configured"
        if self.work_root is None:
            return False, "work_root_not_configured"
        if not self.executable.is_file():
            return False, "executable_missing"
        if os.name == "posix" and not os.access(self.executable, os.X_OK):
            return False, "executable_not_executable"
        return True, "configured"

    def validate_execution(self, firmware: Path, *, service: str, mode: str,
                           brand: str | None = None,
                           replay_input: Path | None = None,
                           fuzz_seconds: int | None = None) -> None:
        if mode not in {"rehost", "replay", "fuzz"}:
            raise RepairError("preparation_failed",
                              f"Unsupported Greenhouse mode: {mode}")
        if not isinstance(service, str) or not _SERVICE.fullmatch(service):
            raise RepairError(
                "preparation_failed",
                "Greenhouse service must be a short printable identifier")
        if not isinstance(brand, str) or not brand or len(brand) > 32:
            raise RepairError("preparation_failed",
                              "Greenhouse brand is required")
        if replay_input is not None and mode != "replay":
            raise RepairError("preparation_failed",
                              "replay_input is valid only in Greenhouse replay mode")
        if mode == "replay":
            replay_path = Path(replay_input) if replay_input is not None else None
            if replay_path is None or not replay_path.is_file():
                raise RepairError("preparation_failed",
                                  "Greenhouse replay input is missing")
        if fuzz_seconds is not None and mode != "fuzz":
            raise RepairError("preparation_failed",
                              "fuzz_seconds is valid only in Greenhouse fuzz mode")
        if mode == "fuzz":
            if type(fuzz_seconds) is not int or not 1 <= fuzz_seconds <= MAX_FUZZ_SECONDS:
                raise RepairError(
                    "preparation_failed",
                    f"Greenhouse fuzz_seconds must be 1..{MAX_FUZZ_SECONDS}")
            if fuzz_seconds >= self.timeout_seconds:
                raise RepairError(
                    "preparation_failed",
                    "Greenhouse fuzz_seconds must be shorter than timeout_seconds")
        firmware = Path(firmware)
        if not firmware.is_file():
            raise RepairError("preparation_failed",
                              f"Greenhouse firmware image is missing: {firmware}")

    @staticmethod
    def _child_env() -> dict[str, str]:
        env = {"PATH": os.environ.get("PATH", "")}
        for name in ("HOME", "LANG"):
            if name in os.environ:
                env[name] = os.environ[name]
        return env

    @staticmethod
    def _extract_report(stdout: bytes) -> tuple[dict | None, str | None]:
        if not stdout.strip():
            return None, "Greenhouse stdout is not a valid report: output is empty"
        payload = stdout
        begin = payload.find(_REPORT_BEGIN)
        if begin >= 0:
            end = payload.find(_REPORT_END, begin + len(_REPORT_BEGIN))
            if end < 0:
                return None, "Greenhouse report marker has no end"
            payload = payload[begin + len(_REPORT_BEGIN):end].strip()
        try:
            report = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"Greenhouse stdout is not a valid report: {exc}"
        if not isinstance(report, dict) or report.get("schema") != GREENHOUSE_REPORT_SCHEMA:
            return None, f"Greenhouse stdout is not a valid report: expected {GREENHOUSE_REPORT_SCHEMA}"
        return report, None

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
    def _terminate_process_group(process: subprocess.Popen) -> None:
        """Terminate Greenhouse and descendants in its process group."""
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                return
            except (OSError, ProcessLookupError, PermissionError):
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
            execution_error = f"Cannot execute Greenhouse: {exc}"
            if process is not None and process.poll() is None:
                self._terminate_process_group(process)
                returncode = process.wait()
        if reason == "output_limit":
            for path in (stdout_path, stderr_path):
                with path.open("r+b") as stream:
                    stream.truncate(MAX_CAPTURE_BYTES)

        def read_bounded(path: Path) -> bytes:
            with path.open("rb") as stream:
                return stream.read(MAX_CAPTURE_BYTES)

        return {
            "stdout": read_bounded(stdout_path),
            "stderr": read_bounded(stderr_path),
            "returncode": returncode,
            "timed_out": reason == "timeout",
            "output_limited": reason == "output_limit",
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
                if _contains_or_equals(left, right):
                    raise RepairError(
                        "preparation_failed",
                        "Rehost backend work directories must not contain each other")
            if _contains_or_equals(left, output) or \
                    _contains_or_equals(left, output_root):
                raise RepairError(
                    "preparation_failed",
                    "Rehost backend work and triage output directories "
                    "must not contain each other")
            if any(_contains_or_equals(left, path) or
                   _contains_or_equals(path, left) for path in protected):
                raise RepairError(
                    "preparation_failed",
                    "Greenhouse work directory must not contain configured inputs "
                    "or its executable")

    def _base_report(self, run_id: str, firmware: Path,
                     firmware_sha256: str, *, service: str, mode: str) -> dict:
        return {
            "schema": "triage-report-v1",
            "kind": "firmware-triage",
            "backend": "greenhouse",
            "status": "greenhouse_execution_failed",
            "mode": mode,
            "run_id": run_id,
            "authoritative": False,
            "diagnostic_only": True,
            "configuration": {
                "enabled": self.enabled,
                "required": self.required,
                "executable": str(self.executable) if self.executable else None,
                "work_root": str(self.work_root) if self.work_root else None,
                "timeout_seconds": self.timeout_seconds,
            },
            "compatibility": {
                "real_cli_verified": False,
                "argv_contract": _ARGV_CONTRACT,
                "note": _REAL_CLI_NOTE,
            },
            "service": service,
            "firmware": {
                "sha256": firmware_sha256,
                "size": firmware.stat().st_size,
                "original_unchanged": True,
            },
        }

    @staticmethod
    def _finish(output: Path, report: dict) -> dict:
        capability = capability_report("greenhouse")
        if capability["capabilities"]["authoritative_verification"] is not False:
            raise RepairError("preparation_failed",
                              "Greenhouse capability must remain diagnostic-only")
        save_json(output / "capability-report.json", capability)
        report["output"] = str(output)
        save_json(output / "report.json", report)
        return report

    def execute(self, firmware: Path, *, output: Path, run_id: str,
                service: str, brand: str, mode: str = "rehost",
                replay_input: Path | None = None,
                fuzz_seconds: int | None = None) -> dict:
        firmware = Path(firmware).resolve()
        self.validate_execution(firmware, service=service, mode=mode,
                                brand=brand,
                                replay_input=replay_input,
                                fuzz_seconds=fuzz_seconds)
        for directory in ("raw", "stdout", "stderr", "normalized"):
            (output / directory).mkdir(parents=True, exist_ok=True)

        firmware_sha256 = sha(firmware)
        report = self._base_report(run_id, firmware, firmware_sha256,
                                   service=service, mode=mode)
        configured, reason = self.configuration_status()
        if not configured:
            report["status"] = "greenhouse_not_configured"
            report["not_configured_reason"] = reason
            report["execution"] = None
            return self._finish(output, report)

        output = output.resolve()
        self._validate_work_layout(
            output, (firmware, replay_input) if replay_input is not None else (firmware,))
        work_run = self.work_root.resolve() / run_id
        if work_run.exists():
            raise RepairError("preparation_failed",
                              f"Greenhouse work directory already exists: {work_run}")
        work_run.mkdir(parents=True)
        firmware_copy = work_run / firmware.name
        shutil.copyfile(firmware, firmware_copy)
        copy_sha256 = sha(firmware_copy)
        report["firmware"]["copy_sha256"] = copy_sha256
        if copy_sha256 != firmware_sha256:
            report["firmware"]["copy_integrity"] = False
            report["firmware"]["copy_unchanged"] = False
            report["status"] = "greenhouse_copy_integrity_failed"
            report["execution"] = {
                "command": None,
                "cwd": str(work_run),
                "firmware_copy": str(firmware_copy),
                "timeout_seconds": self.timeout_seconds,
                "timed_out": False,
                "returncode": None,
                "duration_seconds": 0.0,
                "error": "Greenhouse firmware copy does not match the original image",
            }
            return self._finish(output, report)
        report["firmware"]["copy_integrity"] = True
        report["firmware"]["copy_unchanged"] = True
        replay_sha256 = (
            sha(replay_input) if replay_input is not None else None
        )

        command = [
            str(self.executable),
            "diagnostic-only",
            "--mode", mode,
            "--firmware", str(firmware_copy),
            "--brand", brand,
            "--service", service,
        ]
        replay_copy: Path | None = None
        if replay_input is not None:
            replay_copy = work_run / Path(replay_input).name
            shutil.copyfile(replay_input, replay_copy)
            if sha(replay_copy) != sha(replay_input):
                report["replay"] = {"copy_integrity": False}
                report["status"] = "greenhouse_replay_copy_integrity_failed"
                report["execution"] = {
                    "command": None,
                    "cwd": str(work_run),
                    "firmware_copy": str(firmware_copy),
                    "replay_copy": str(replay_copy),
                    "timeout_seconds": self.timeout_seconds,
                    "timed_out": False,
                    "returncode": None,
                    "duration_seconds": 0.0,
                    "error": "Greenhouse replay copy does not match the original input",
                }
                return self._finish(output, report)
            command.extend(["--replay-input", str(replay_copy)])
        if fuzz_seconds is not None:
            command.extend(["--fuzz-seconds", str(fuzz_seconds)])

        captured = self._execute_process(command, cwd=work_run,
                                         raw_dir=output / "raw")
        stdout = _output_bytes(captured["stdout"])
        stderr = _output_bytes(captured["stderr"])
        self._write_capture(output, stdout, stderr)
        original_unchanged = sha(firmware) == firmware_sha256
        replay_unchanged = (
            self._input_unchanged(replay_input, replay_sha256)
            if replay_input is not None and replay_sha256 is not None else True
        )

        report["execution"] = {
            "command": command,
            "cwd": str(work_run),
            "firmware_copy": str(firmware_copy),
            "replay_copy": str(replay_copy) if replay_copy else None,
            "timeout_seconds": self.timeout_seconds,
            "timed_out": captured["timed_out"],
            "output_limited": captured["output_limited"],
            "failure_reason": captured["failure_reason"],
            "returncode": captured["returncode"],
            "duration_seconds": captured["duration_seconds"],
            "error": captured["error"],
            "capture_limit_bytes": captured["capture_limit_bytes"],
            "process_group": captured["process_group"],
            "shell": False,
            "environment_allowlist": ["PATH", "HOME", "LANG"],
            "replay_original_unchanged": replay_unchanged,
        }
        report["firmware"]["original_unchanged"] = original_unchanged
        report["greenhouse"] = {
            "tool": None, "interventions": [], "crashes": [],
            "patch_suggestions": [], "records": 0,
        }

        if not original_unchanged:
            report["execution"]["error"] = \
                "Original firmware changed during Greenhouse execution"
            report["status"] = "greenhouse_input_changed"
            return self._finish(output, report)
        if not replay_unchanged:
            report["execution"]["error"] = \
                "Original Greenhouse replay input changed during execution"
            report["status"] = "greenhouse_input_changed"
            return self._finish(output, report)
        if (captured["timed_out"] or captured["output_limited"]
                or captured["error"] is not None
                or captured["returncode"] != 0):
            if captured["timed_out"]:
                report["status"] = "greenhouse_timeout"
            elif captured["output_limited"]:
                report["status"] = "greenhouse_output_limited"
            elif captured["error"] is not None:
                report["status"] = "greenhouse_execution_failed"
            else:
                report["status"] = "greenhouse_nonzero_exit"
            return self._finish(output, report)

        raw_report, extract_error = self._extract_report(stdout)
        normalization_error: str | None = extract_error
        if raw_report is not None:
            raw_path = output / "raw" / (GREENHOUSE_REPORT_SCHEMA + ".json")
            raw_path.write_text(
                json.dumps(raw_report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            claimed = raw_report.get("input", {}).get("firmware_sha256") \
                if isinstance(raw_report.get("input"), dict) else None
            if claimed != firmware_sha256:
                normalization_error = \
                    "Greenhouse report firmware identity does not match the input image"
            else:
                try:
                    _, records, metadata = load_report(raw_path, required=True)
                    save_json(output / "normalized" /
                              (GREENHOUSE_REPORT_SCHEMA + ".json"), records)
                    ledger = DiagnosticsLedger(output, run_id=run_id)
                    ledger.register_import({
                        "import_id": f"greenhouse-{run_id}",
                        "backend": "greenhouse",
                        "format": GREENHOUSE_REPORT_SCHEMA,
                        **metadata,
                    })
                    decision = "exposed" if self.expose_to_model else "filtered"
                    for record in records:
                        diagnostic_id = ledger.add(record)
                        ledger.append_decision(
                            diagnostic_id, decision,
                            "Greenhouse diagnostic-only execute adapter")
                    report["counts"] = ledger.document()["counts"]
                    report["greenhouse"] = {
                        "tool": raw_report.get("tool", {}),
                        "results": raw_report.get("results", {}),
                        "interventions": raw_report.get("interventions", []),
                        "crashes": raw_report.get("crashes", []),
                        "patch_suggestions": raw_report.get("patch_suggestions", []),
                        "records": len(records),
                    }
                except RepairError as exc:
                    normalization_error = str(exc)

        if normalization_error is not None:
            report["normalization_error"] = normalization_error
            if "identity" in normalization_error:
                report["status"] = "greenhouse_report_identity_mismatch"
            elif "not a valid report" in normalization_error:
                report["status"] = "greenhouse_report_invalid"
            else:
                report["status"] = "greenhouse_normalization_failed"
            return self._finish(output, report)
        results = report["greenhouse"]["results"]
        rehost = results.get("rehost") if isinstance(results, dict) else None
        report["status"] = ("diagnostics_generated" if rehost == "success"
                            else "greenhouse_rehost_failed")
        return self._finish(output, report)
