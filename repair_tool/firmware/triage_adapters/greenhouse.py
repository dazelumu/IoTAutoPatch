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
import subprocess
from pathlib import Path
from typing import Any

from ...config import RepairError
from ...storage import save_json, sha
from ..diagnostics_intake import GREENHOUSE_REPORT_SCHEMA, load_report
from ..diagnostics_ledger import DiagnosticsLedger
from ._process import DiagnosticProcess, MAX_CAPTURE_BYTES, output_bytes


_CONFIG_KEYS = {
    "enabled", "executable", "work_root", "timeout_seconds", "required",
}
MAX_FUZZ_SECONDS = 300
_SERVICE = re.compile(r"^[A-Za-z0-9/_:][A-Za-z0-9._:+/-]{0,127}$")
_REPORT_BEGIN = b"-----BEGIN GREENHOUSE REPORT-----"
_REPORT_END = b"-----END GREENHOUSE REPORT-----"
_ARGV_CONTRACT = [
    "diagnostic-only", "--mode", "<rehost|replay|fuzz>",
    "--firmware", "<isolated-firmware-copy>", "--brand", "<selected-brand>",
    "--service", "<selected-service>",
]
_REAL_CLI_NOTE = "Controlled official-image wrapper is installed; real firmware compatibility is unverified"


class GreenhouseAdapter(DiagnosticProcess):
    """Execute Greenhouse as an untrusted, diagnostic-only backend."""

    display_name = "Greenhouse"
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
        """Resolve adapter settings and work directories from the case configuration."""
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
        """Return readiness and the reason when the adapter cannot run."""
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
        """Raise RepairError if the input file or requested options are invalid."""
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

    def execute(self, firmware: Path, *, output: Path, run_id: str,
                service: str, brand: str, mode: str = "rehost",
                replay_input: Path | None = None,
                fuzz_seconds: int | None = None) -> dict:
        """Write the diagnostic artifacts under output and return the final status record."""
        firmware = Path(firmware).resolve()
        self.validate_execution(firmware, service=service, mode=mode,
                                brand=brand,
                                replay_input=replay_input,
                                fuzz_seconds=fuzz_seconds)
        for directory in ("raw", "stdout", "stderr", "normalized"):
            (output / directory).mkdir(parents=True, exist_ok=True)

        firmware_sha256 = sha(firmware)
        report = self._base_report(run_id, mode, firmware, firmware_sha256)
        report.update({
            "diagnostic_only": True,
            "compatibility": {"real_cli_verified": False, "argv_contract": _ARGV_CONTRACT,
                              "note": _REAL_CLI_NOTE},
            "service": service,
        })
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
        stdout = output_bytes(captured["stdout"])
        stderr = output_bytes(captured["stderr"])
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
