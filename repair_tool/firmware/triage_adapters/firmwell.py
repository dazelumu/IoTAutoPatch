"""Controlled diagnostic-only Firmwell execute adapter."""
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
from ..diagnostics_intake import FIRMWELL_REPORT_SCHEMA, load_report
from ..diagnostics_ledger import DiagnosticsLedger
from ..runtime import capability_report


_CONFIG_KEYS = {"enabled", "executable", "work_root", "timeout_seconds", "required"}
_BRAND = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_SERVICE = re.compile(r"^[A-Za-z0-9/_:][A-Za-z0-9._:+/-]{0,127}$")
_REPORT_BEGIN = b"-----BEGIN FIRMWELL REPORT-----"
_REPORT_END = b"-----END FIRMWELL REPORT-----"
MAX_CAPTURE_BYTES = 16 * 1024 * 1024


def _contains_or_equals(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


class FirmwellAdapter:
    """Run the fixed Firmwell wrapper without accepting arbitrary Docker args."""

    backend = "firmwell"

    def __init__(self, executable: Path | None, work_root: Path | None,
                 timeout_seconds: int, *, enabled: bool = True,
                 required: bool = False, expose_to_model: bool = False,
                 peer_work_roots: tuple[Path, ...] = ()) -> None:
        if type(timeout_seconds) is not int or timeout_seconds < 1:
            raise RepairError("preparation_failed",
                              "triage.firmwell.timeout_seconds must be a positive integer")
        if not all(isinstance(value, bool)
                   for value in (enabled, required, expose_to_model)):
            raise RepairError("preparation_failed",
                              "Firmwell boolean configuration is invalid")
        if executable is not None and executable.name.lower() in {"sudo", "sudo.exe"}:
            raise RepairError("preparation_failed", "triage.firmwell may not invoke sudo")
        self.executable = executable
        self.work_root = work_root
        self.timeout_seconds = timeout_seconds
        self.enabled = enabled
        self.required = required
        self.expose_to_model = expose_to_model
        self.peer_work_roots = peer_work_roots

    @classmethod
    def from_config(cls, cfg: dict) -> "FirmwellAdapter":
        triage = cfg.get("triage", {})
        values = triage.get("firmwell", {}) if isinstance(triage, dict) else None
        if not isinstance(values, dict):
            raise RepairError("preparation_failed", "triage.firmwell must be an object")
        unexpected = set(values) - _CONFIG_KEYS
        if unexpected:
            raise RepairError("preparation_failed",
                              f"Unexpected triage.firmwell fields: {sorted(unexpected)}")
        base = Path(cfg.get("config_path", ".")).resolve().parent

        def path(value: Any) -> Path | None:
            if value in (None, ""):
                return None
            if not isinstance(value, str):
                raise RepairError("preparation_failed",
                                  "triage.firmwell paths must be strings")
            candidate = Path(value)
            return (candidate if candidate.is_absolute() else base / candidate).resolve()

        peers = []
        for backend in ("firmae", "greenhouse"):
            peer = triage.get(backend, {})
            if isinstance(peer, dict):
                resolved = path(peer.get("work_root"))
                if resolved is not None:
                    peers.append(resolved)
        diagnostics = cfg.get("firmware", {}).get("diagnostics", {})
        expose = diagnostics.get("expose_to_model", False) \
            if isinstance(diagnostics, dict) else None
        if not isinstance(expose, bool):
            raise RepairError("preparation_failed",
                              "firmware.diagnostics.expose_to_model must be boolean")
        return cls(path(values.get("executable")), path(values.get("work_root")),
                   values.get("timeout_seconds"),
                   enabled=values.get("enabled", False),
                   required=values.get("required", False),
                   expose_to_model=expose, peer_work_roots=tuple(peers))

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

    def validate_execution(self, firmware: Path, *, brand: str,
                           service: str) -> None:
        if not isinstance(brand, str) or not _BRAND.fullmatch(brand):
            raise RepairError("preparation_failed", "Firmwell brand is invalid")
        if not isinstance(service, str) or not _SERVICE.fullmatch(service):
            raise RepairError("preparation_failed", "Firmwell service is invalid")
        if not Path(firmware).is_file():
            raise RepairError("preparation_failed",
                              f"Firmwell firmware image is missing: {firmware}")

    @staticmethod
    def _extract_report(stdout: bytes) -> tuple[dict | None, str | None]:
        begin = stdout.find(_REPORT_BEGIN)
        end = stdout.find(_REPORT_END, begin + len(_REPORT_BEGIN)) if begin >= 0 else -1
        if begin < 0 or end < 0:
            return None, "Firmwell stdout does not contain a complete report"
        try:
            value = json.loads(stdout[begin + len(_REPORT_BEGIN):end].strip())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"Firmwell stdout is not a valid report: {exc}"
        if not isinstance(value, dict) or value.get("schema") != FIRMWELL_REPORT_SCHEMA:
            return None, f"Firmwell report must use {FIRMWELL_REPORT_SCHEMA}"
        return value, None

    @staticmethod
    def _terminate(process: subprocess.Popen) -> None:
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                return
            except (OSError, PermissionError, ProcessLookupError):
                pass
        process.kill()

    def _execute(self, command: list[str], cwd: Path, raw_dir: Path) -> dict:
        started = time.monotonic()
        stdout_path = raw_dir / "stdout.bin"
        stderr_path = raw_dir / "stderr.bin"
        process: subprocess.Popen | None = None
        timed_out = False
        limited = False
        try:
            with stdout_path.open("wb") as stdout_stream, \
                    stderr_path.open("wb") as stderr_stream:
                process = subprocess.Popen(
                    command, cwd=cwd, stdin=subprocess.DEVNULL,
                    stdout=stdout_stream, stderr=stderr_stream,
                    env={"PATH": os.environ.get("PATH", ""),
                         "HOME": os.environ.get("HOME", ""),
                         "LANG": os.environ.get("LANG", "C.UTF-8")},
                    start_new_session=True)
                while process.poll() is None:
                    elapsed = time.monotonic() - started
                    if elapsed >= self.timeout_seconds:
                        timed_out = True
                    elif max(stdout_path.stat().st_size,
                             stderr_path.stat().st_size) >= MAX_CAPTURE_BYTES:
                        limited = True
                    if timed_out or limited:
                        self._terminate(process)
                        break
                    time.sleep(0.05)
                returncode = process.wait()
        except OSError as exc:
            if process is not None and process.poll() is None:
                self._terminate(process)
            return {"returncode": None, "stdout": b"", "stderr": b"",
                    "timed_out": False, "output_limited": False,
                    "error": f"Cannot execute Firmwell: {exc}",
                    "duration_seconds": round(time.monotonic() - started, 6)}
        stdout = stdout_path.read_bytes()[:MAX_CAPTURE_BYTES]
        stderr = stderr_path.read_bytes()[:MAX_CAPTURE_BYTES]
        return {"returncode": returncode,
                "stdout": stdout, "stderr": stderr,
                "timed_out": timed_out, "output_limited": limited,
                "error": None,
                "duration_seconds": round(time.monotonic() - started, 6)}

    @staticmethod
    def _finish(output: Path, report: dict) -> dict:
        capability = capability_report("firmwell")
        if capability["capabilities"]["authoritative_verification"] is not False:
            raise RepairError("preparation_failed",
                              "Firmwell capability must remain diagnostic-only")
        save_json(output / "capability-report.json", capability)
        report["output"] = str(output)
        save_json(output / "report.json", report)
        return report

    def execute(self, firmware: Path, *, output: Path, run_id: str,
                brand: str, service: str) -> dict:
        firmware = Path(firmware).resolve()
        self.validate_execution(firmware, brand=brand, service=service)
        output = output.resolve()
        for name in ("raw", "stdout", "stderr", "normalized"):
            (output / name).mkdir(parents=True, exist_ok=True)
        firmware_sha256 = sha(firmware)
        report = {"schema": "triage-report-v1", "kind": "firmware-triage",
                  "backend": "firmwell", "status": "firmwell_execution_failed",
                  "mode": "rehost", "run_id": run_id, "authoritative": False,
                  "diagnostic_only": True,
                  "security": {"privileged_container_required": True,
                               "recommended_isolation": "dedicated VM"},
                  "firmware": {"sha256": firmware_sha256,
                               "size": firmware.stat().st_size,
                               "original_unchanged": True}}
        configured, reason = self.configuration_status()
        if not configured:
            report["status"] = "firmwell_not_configured"
            report["not_configured_reason"] = reason
            report["execution"] = None
            return self._finish(output, report)
        roots = [self.work_root.resolve(), *self.peer_work_roots]
        for index, left in enumerate(roots):
            if _contains_or_equals(left, output) or _contains_or_equals(left, firmware):
                raise RepairError("preparation_failed",
                                  "Firmwell work directory overlaps protected inputs/output")
            for right in roots[index + 1:]:
                if _contains_or_equals(left, right):
                    raise RepairError("preparation_failed",
                                      "Backend work directories must not contain each other")
        work_run = self.work_root.resolve() / run_id
        if work_run.exists():
            raise RepairError("preparation_failed",
                              f"Firmwell work directory already exists: {work_run}")
        work_run.mkdir(parents=True)
        firmware_copy = work_run / "firmware.bin"
        shutil.copyfile(firmware, firmware_copy)
        if sha(firmware_copy) != firmware_sha256:
            report["status"] = "firmwell_copy_integrity_failed"
            return self._finish(output, report)
        command = [str(self.executable), "diagnostic-only", "--firmware",
                   str(firmware_copy), "--brand", brand, "--service", service]
        captured = self._execute(command, work_run, output / "raw")
        (output / "raw" / "stdout.bin").write_bytes(captured["stdout"])
        (output / "raw" / "stderr.bin").write_bytes(captured["stderr"])
        (output / "stdout" / "stdout.txt").write_text(
            captured["stdout"].decode("utf-8", errors="replace"), encoding="utf-8")
        (output / "stderr" / "stderr.txt").write_text(
            captured["stderr"].decode("utf-8", errors="replace"), encoding="utf-8")
        report["execution"] = {key: value for key, value in captured.items()
                               if key not in {"stdout", "stderr"}}
        report["execution"].update({"command": command, "shell": False,
                                    "timeout_seconds": self.timeout_seconds})
        report["firmware"]["copy_sha256"] = sha(firmware_copy)
        report["firmware"]["original_unchanged"] = sha(firmware) == firmware_sha256
        copy_unchanged = sha(firmware_copy) == firmware_sha256
        report["firmware"]["copy_unchanged"] = copy_unchanged
        if not report["firmware"]["original_unchanged"]:
            report["status"] = "firmwell_input_changed"
            return self._finish(output, report)
        if not copy_unchanged:
            report["status"] = "firmwell_copy_changed"
            return self._finish(output, report)
        official_text = captured["stdout"].decode("utf-8", errors="replace") + \
            captured["stderr"].decode("utf-8", errors="replace")
        exported = (work_run / "export").is_dir()
        exported_success = ("export rehosting result success!!!" in official_text
                            and exported)
        if captured["timed_out"] or captured["output_limited"] \
                or captured["error"] is not None \
                or (captured["returncode"] != 0 and not exported_success):
            report["status"] = ("firmwell_timeout" if captured["timed_out"] else
                                "firmwell_output_limited" if captured["output_limited"] else
                                "firmwell_execution_failed" if captured["error"] else
                                "firmwell_nonzero_exit")
            return self._finish(output, report)
        raw_report, error = self._extract_report(captured["stdout"])
        if error is not None or raw_report is None:
            report["status"] = "firmwell_report_invalid"
            report["normalization_error"] = error
            return self._finish(output, report)
        claimed = raw_report.get("input", {}).get("firmware_sha256") \
            if isinstance(raw_report.get("input"), dict) else None
        if claimed != firmware_sha256:
            report["status"] = "firmwell_report_identity_mismatch"
            return self._finish(output, report)
        raw_path = output / "raw" / (FIRMWELL_REPORT_SCHEMA + ".json")
        raw_path.write_text(json.dumps(raw_report, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
        try:
            _, records, metadata = load_report(raw_path, required=True)
            save_json(output / "normalized" / (FIRMWELL_REPORT_SCHEMA + ".json"), records)
            ledger = DiagnosticsLedger(output, run_id=run_id)
            ledger.register_import({"import_id": f"firmwell-{run_id}",
                                    "backend": "firmwell",
                                    "format": FIRMWELL_REPORT_SCHEMA, **metadata})
            for record in records:
                diagnostic_id = ledger.add(record)
                ledger.append_decision(diagnostic_id,
                                       "exposed" if self.expose_to_model else "filtered",
                                       "Firmwell diagnostic-only execute adapter")
            report["counts"] = ledger.document()["counts"]
        except RepairError as exc:
            report["status"] = "firmwell_normalization_failed"
            report["normalization_error"] = str(exc)
            return self._finish(output, report)
        report["firmwell"] = {"tool": raw_report.get("tool", {}),
                              "results": raw_report.get("results", {}),
                              "services": raw_report.get("services", []),
                              "records": len(records)}
        if captured["returncode"] != 0:
            report["execution"]["success_despite_nonzero_exit"] = True
        rehost = raw_report.get("results", {}).get("rehost") \
            if isinstance(raw_report.get("results"), dict) else None
        report["status"] = "diagnostics_generated" if rehost == "success" \
            else "firmwell_rehost_failed"
        return self._finish(output, report)
