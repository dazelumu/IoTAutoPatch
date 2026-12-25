"""Firmware diagnostics triage.

Import mode deliberately does not launch FirmAE/Greenhouse/Firmwell and does not call
the repair model.  The explicit backend execute entry points below
are controlled by the controller, never by the model, and remain
diagnostic-only.
"""
from __future__ import annotations

import logging
import time
import traceback
from pathlib import Path

from ..config import RepairError, TRIAGE_BACKENDS, public_config
from ..credentials import model_secret, redact
from ..paths import contains_or_equals
from ..storage import save_json, sha
from .diagnostics_intake import (FIRMAE_REPORT_SCHEMA, GREENHOUSE_REPORT_SCHEMA,
                                 FIRMWELL_REPORT_SCHEMA,
                                 copy_report_snapshot, load_report)
from .diagnostics_ledger import DiagnosticsLedger


_FORMATS = {
    "firmae": FIRMAE_REPORT_SCHEMA,
    "greenhouse": GREENHOUSE_REPORT_SCHEMA,
    "firmwell": FIRMWELL_REPORT_SCHEMA,
}


def _output_root(cfg: dict, config_path: Path) -> Path:
    value = cfg.get("triage", {}).get("output_root")
    if value is None or value == "":
        return (config_path.parent / "triage-results").resolve()
    if not isinstance(value, str):
        raise RepairError("preparation_failed", "triage.output_root must be a path")
    path = Path(value)
    return (path if path.is_absolute() else config_path.parent / path).resolve()


def _validate_output_layout(cfg: dict, output_root: Path) -> None:
    firmware = cfg.get("firmware", {})
    rootfs_value = firmware.get("rootfs") if isinstance(firmware, dict) else None
    writable = [output_root.resolve()]
    if isinstance(rootfs_value, str) and rootfs_value:
        rootfs = Path(rootfs_value).resolve()
        protected = [rootfs]
        for path in writable:
            if any(contains_or_equals(path, item) for item in protected):
                raise RepairError(
                    "preparation_failed",
                    "Triage directories must not contain or be inside firmware.rootfs")
    else:
        protected = []
    triage = cfg.get("triage", {})
    if not isinstance(triage, dict):
        return
    for backend in TRIAGE_BACKENDS:
        values = triage.get(backend, {})
        if not isinstance(values, dict):
            continue
        value = values.get("work_root")
        if not isinstance(value, str) or not value:
            continue
        path = Path(value)
        work_root = (path if path.is_absolute()
                     else Path(cfg.get("config_path", ".")).resolve().parent / path).resolve()
        if any(contains_or_equals(work_root, item) for item in protected):
            raise RepairError(
                "preparation_failed",
                "Backend work directories must not contain or be inside firmware.rootfs")
        for previous in writable:
            if contains_or_equals(previous, work_root):
                raise RepairError(
                    "preparation_failed",
                    "Triage output and backend work directories must not contain each other")
        writable.append(work_root)


def _verified_target_sha256(cfg: dict) -> str | None:
    firmware = cfg.get("firmware", {})
    if not isinstance(firmware, dict):
        return None
    rootfs_value = firmware.get("rootfs")
    target = firmware.get("target")
    if not isinstance(rootfs_value, str) or not rootfs_value \
            or not isinstance(target, str) or not target:
        return None
    rootfs = Path(rootfs_value).resolve()
    if target.startswith("/") or ".." in Path(target).parts:
        raise RepairError("preparation_failed",
                          "firmware.target must be a rootfs-relative path")
    configured = rootfs / target
    resolved = configured.resolve()
    if (not configured.is_file() or configured.is_symlink()
            or not resolved.is_relative_to(rootfs)):
        raise RepairError("preparation_failed",
                          "firmware.target must be an existing regular file in rootfs")
    try:
        return sha(resolved)
    except OSError as exc:
        raise RepairError("preparation_failed",
                          f"Cannot hash firmware.target {resolved}: {exc}") from exc


def _redact_config(cfg: dict) -> dict:
    """Return the public configuration view used by diagnostic reports."""
    return public_config(cfg, mode="placeholder")


def _imports(cfg: dict, backend_filter: str | None) -> list[dict]:
    diagnostics = cfg.get("firmware", {}).get("diagnostics", {})
    imports = diagnostics.get("imports", [])
    if not isinstance(imports, list):
        raise RepairError("preparation_failed", "firmware.diagnostics.imports must be a list")
    result = []
    for index, item in enumerate(imports):
        label = f"firmware.diagnostics.imports[{index}]"
        required = {"id", "path", "backend", "format", "required"}
        optional = {"allow_unbound_details"}
        if not isinstance(item, dict) or set(item) - required - optional:
            raise RepairError("preparation_failed", f"Invalid {label}")
        missing = required - set(item)
        if missing:
            raise RepairError("preparation_failed",
                              f"{label} missing fields: {sorted(missing)}")
        if item["backend"] not in _FORMATS:
            raise RepairError("preparation_failed",
                              f"{label}.backend must be firmae, greenhouse or firmwell")
        if item["format"] != _FORMATS[item["backend"]]:
            raise RepairError("preparation_failed",
                              f"{label}.format does not match backend")
        if not isinstance(item["required"], bool):
            raise RepairError("preparation_failed", f"{label}.required must be boolean")
        if "allow_unbound_details" in item and not isinstance(
                item["allow_unbound_details"], bool):
            raise RepairError("preparation_failed",
                              f"{label}.allow_unbound_details must be boolean")
        if backend_filter is None or item["backend"] == backend_filter:
            result.append(dict(item))
    return result


def run_import_triage(cfg: dict, *, backend: str | None = None) -> dict:
    """Import configured reports and return an in-memory triage report."""
    if backend is not None and backend not in _FORMATS:
        raise RepairError("preparation_failed",
                          "triage backend must be firmae, greenhouse or firmwell")
    config_path = Path(cfg.get("config_path", ".")).resolve()
    configured = _imports(cfg, backend)
    diagnostics = cfg.get("firmware", {}).get("diagnostics", {})
    if not isinstance(diagnostics, dict) or not isinstance(
            diagnostics.get("expose_to_model", False), bool):
        raise RepairError("preparation_failed",
                          "firmware.diagnostics.expose_to_model must be boolean")
    max_page_size = diagnostics.get("max_page_size", 20)
    max_record_bytes = diagnostics.get("max_record_bytes", 32768)
    if type(max_page_size) is not int or not 1 <= max_page_size <= 100:
        raise RepairError("preparation_failed",
                          "firmware.diagnostics.max_page_size must be 1..100")
    if type(max_record_bytes) is not int or not 1 <= max_record_bytes <= 1048576:
        raise RepairError("preparation_failed",
                          "firmware.diagnostics.max_record_bytes must be 1..1048576")

    output_root = _output_root(cfg, config_path)
    _validate_output_layout(cfg, output_root)
    verified_target_sha256 = _verified_target_sha256(cfg)
    prepared: list[dict] = []
    seen_raw_names: set[str] = set()
    for item in configured:
        source = Path(item["path"])
        if not source.is_absolute():
            source = config_path.parent / source
        source = source.resolve()
        raw_name = source.name
        if raw_name in seen_raw_names:
            raise RepairError("preparation_failed",
                              f"Duplicate raw report filename: {raw_name}")
        seen_raw_names.add(raw_name)
        _, records, metadata = load_report(
            source, required=item["required"],
            verified_target_sha256=verified_target_sha256)
        prepared.append({"item": item, "source": source, "records": records,
                         "metadata": metadata})

    run_id = f"triage-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10000:04d}"
    output = output_root / run_id
    if output.exists():
        raise RepairError("preparation_failed", f"Triage output already exists: {output}")
    output.mkdir(parents=True)
    ledger = DiagnosticsLedger(output, run_id=run_id)
    raw_dir = output / "raw"
    raw_dir.mkdir()
    imported: list[dict] = []
    missing_optional: list[dict] = []

    for prepared_item in prepared:
        item = prepared_item["item"]
        source = prepared_item["source"]
        records = prepared_item["records"]
        raw_path = raw_dir / source.name
        if source.is_file():
            copy_report_snapshot(
                source, raw_path,
                source_sha256=prepared_item["metadata"]["source_sha256"],
                source_size=prepared_item["metadata"]["source_size"])
        else:
            if item["required"]:
                raise RepairError(
                    "preparation_failed",
                    f"Required diagnostics report disappeared: {source}")
            missing_optional.append({"id": item["id"], "backend": item["backend"]})
            imported.append({"id": item["id"], "backend": item["backend"],
                             "records": 0})
            continue
        ledger.register_import({
            "import_id": item["id"], "backend": item["backend"],
            "format": item["format"], **prepared_item["metadata"],
        })
        for record in records:
            ledger.add(record)
        decision = "exposed" if diagnostics["expose_to_model"] else "filtered"
        for record in ledger.records[-len(records):] if records else []:
            ledger.append_decision(record["id"], decision,
                                   "import-only diagnostics ledger")
        imported.append({"id": item["id"], "backend": item["backend"],
                         "records": len(records)})

    report = {
        "schema": "triage-report-v1",
        "kind": "firmware-triage",
        "status": "diagnostics_only",
        "mode": "import-only",
        "run_id": run_id,
        "backend_filter": backend,
        "imported": imported,
        "missing_optional": missing_optional,
        "counts": ledger.document()["counts"],
        "output": str(output),
    }
    save_json(output / "config-redacted.json", _redact_config(cfg))
    save_json(output / "report.json", report)
    return report


def run_firmae_triage(cfg: dict, firmware: Path | str, *,
                      mode: str = "compatibility", brand: str = "unknown") -> dict:
    """Execute diagnostic-only FirmAE triage and persist its observations."""
    from .triage_adapters.firmae import FirmAEAdapter

    adapter = FirmAEAdapter.from_config(cfg)
    config_path = Path(cfg.get("config_path", ".")).resolve()
    firmware_path = Path(firmware)
    if not firmware_path.is_absolute():
        firmware_path = config_path.parent / firmware_path
    firmware_path = firmware_path.resolve()
    adapter.validate_execution(firmware_path, mode, brand)

    output_root = _output_root(cfg, config_path)
    _validate_output_layout(cfg, output_root)
    run_id = f"triage-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10000:04d}"
    output = output_root / run_id
    if output.exists():
        raise RepairError("preparation_failed", f"Triage output already exists: {output}")
    output.mkdir(parents=True)
    save_json(output / "config-redacted.json", _redact_config(cfg))
    return adapter.execute(firmware_path, output=output, run_id=run_id,
                           mode=mode, brand=brand)


def run_greenhouse_triage(cfg: dict, firmware: Path | str, *,
                          service: str, brand: str, mode: str = "rehost",
                          replay_input: Path | str | None = None,
                          fuzz_seconds: int | None = None) -> dict:
    """Execute diagnostic-only Greenhouse triage and persist observations."""
    from .triage_adapters.greenhouse import GreenhouseAdapter

    adapter = GreenhouseAdapter.from_config(cfg)
    config_path = Path(cfg.get("config_path", ".")).resolve()
    firmware_path = Path(firmware)
    if not firmware_path.is_absolute():
        firmware_path = config_path.parent / firmware_path
    firmware_path = firmware_path.resolve()
    replay_path: Path | None = None
    if replay_input is not None:
        replay_path = Path(replay_input)
        if not replay_path.is_absolute():
            replay_path = config_path.parent / replay_path
        replay_path = replay_path.resolve()
    adapter.validate_execution(firmware_path, service=service, brand=brand,
                               mode=mode,
                               replay_input=replay_path,
                               fuzz_seconds=fuzz_seconds)

    output_root = _output_root(cfg, config_path)
    _validate_output_layout(cfg, output_root)
    run_id = f"triage-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10000:04d}"
    output = output_root / run_id
    if output.exists():
        raise RepairError("preparation_failed",
                          f"Triage output already exists: {output}")
    output.mkdir(parents=True)
    save_json(output / "config-redacted.json", _redact_config(cfg))
    return adapter.execute(firmware_path, output=output, run_id=run_id,
                           service=service, brand=brand, mode=mode,
                           replay_input=replay_path,
                           fuzz_seconds=fuzz_seconds)


def run_shrs_triage(cfg: dict, firmware: Path | str, *,
                    brand: str) -> dict:
    """Run the built-in local SHRS extractor and persist its report."""
    from .triage_adapters.shrs import ShrsAdapter

    adapter = ShrsAdapter.from_config(cfg)
    configured, reason = adapter.configuration_status()
    if not configured:
        # A disabled backend is skipped, not a failed attempt.
        raise RepairError("backend_disabled", reason or "shrs not configured")
    config_path = Path(cfg.get("config_path", ".")).resolve()
    firmware_path = Path(firmware)
    if not firmware_path.is_absolute():
        firmware_path = config_path.parent / firmware_path
    firmware_path = firmware_path.resolve()
    adapter.validate_execution(firmware_path, brand=brand)

    output_root = _output_root(cfg, config_path)
    _validate_output_layout(cfg, output_root)
    run_id = f"triage-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10000:04d}"
    output = output_root / run_id
    if output.exists():
        raise RepairError("preparation_failed", f"Triage output already exists: {output}")
    output.mkdir(parents=True)
    save_json(output / "config-redacted.json", _redact_config(cfg))
    return adapter.execute(firmware_path, output=output, run_id=run_id,
                           brand=brand)


def run_squashfs_triage(cfg: dict, firmware: Path | str, *,
                        brand: str) -> dict:
    """Run the built-in local SquashFS extractor and persist its report."""
    from .triage_adapters.squashfs import SquashfsAdapter

    adapter = SquashfsAdapter.from_config(cfg)
    configured, reason = adapter.configuration_status()
    if not configured:
        raise RepairError("backend_disabled", reason or "squashfs not configured")
    config_path = Path(cfg.get("config_path", ".")).resolve()
    firmware_path = Path(firmware)
    if not firmware_path.is_absolute():
        firmware_path = config_path.parent / firmware_path
    firmware_path = firmware_path.resolve()
    adapter.validate_execution(firmware_path, brand=brand)

    output_root = _output_root(cfg, config_path)
    _validate_output_layout(cfg, output_root)
    run_id = f"triage-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10000:04d}"
    output = output_root / run_id
    if output.exists():
        raise RepairError("preparation_failed", f"Triage output already exists: {output}")
    output.mkdir(parents=True)
    save_json(output / "config-redacted.json", _redact_config(cfg))
    return adapter.execute(firmware_path, output=output, run_id=run_id,
                           brand=brand)


def run_firmwell_triage(cfg: dict, firmware: Path | str, *,
                        brand: str, service: str) -> dict:
    """Execute the controlled diagnostic-only Firmwell rehost adapter."""
    from .triage_adapters.firmwell import FirmwellAdapter

    adapter = FirmwellAdapter.from_config(cfg)
    config_path = Path(cfg.get("config_path", ".")).resolve()
    firmware_path = Path(firmware)
    if not firmware_path.is_absolute():
        firmware_path = config_path.parent / firmware_path
    firmware_path = firmware_path.resolve()
    adapter.validate_execution(firmware_path, brand=brand, service=service)
    output_root = _output_root(cfg, config_path)
    _validate_output_layout(cfg, output_root)
    run_id = f"triage-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10000:04d}"
    output = output_root / run_id
    if output.exists():
        raise RepairError("preparation_failed",
                          f"Triage output already exists: {output}")
    output.mkdir(parents=True)
    save_json(output / "config-redacted.json", _redact_config(cfg))
    return adapter.execute(firmware_path, output=output, run_id=run_id,
                           brand=brand, service=service)


REHOST_BACKEND_ORDER = TRIAGE_BACKENDS


def _failure_reason(report: dict) -> str | None:
    execution = report.get("execution")
    if report.get("not_configured_reason") is not None:
        return report["not_configured_reason"]
    if report.get("normalization_error") is not None:
        return report["normalization_error"]
    if isinstance(execution, dict):
        if execution.get("error") is not None:
            return execution["error"]
        if execution.get("returncode") is not None:
            return f"official_returncode={execution['returncode']}"
    return None


def run_rehost_cascade(cfg: dict, firmware: Path | str, *,
                       brand: str, service: str) -> dict:
    """Try configured rehost backends in the project's fixed order."""
    attempts: list[dict] = []
    selected: dict | None = None
    for backend in REHOST_BACKEND_ORDER:
        try:
            if backend == "shrs":
                try:
                    report = run_shrs_triage(cfg, firmware, brand=brand)
                except RepairError as exc:
                    if exc.status == "backend_disabled":
                        continue
                    raise
            elif backend == "squashfs":
                try:
                    report = run_squashfs_triage(cfg, firmware, brand=brand)
                except RepairError as exc:
                    if exc.status == "backend_disabled":
                        continue
                    raise
            elif backend == "firmae":
                report = run_firmae_triage(cfg, firmware, mode="analysis", brand=brand)
            elif backend == "greenhouse":
                report = run_greenhouse_triage(cfg, firmware, service=service,
                                                brand=brand,
                                                mode="rehost")
            else:
                report = run_firmwell_triage(cfg, firmware, brand=brand,
                                              service=service)
        except RepairError as exc:
            attempts.append({
                "backend": backend,
                "status": exc.status,
                "failure_reason": str(exc),
            })
            continue
        attempt = {"backend": backend, "status": report.get("status"),
                   "run_id": report.get("run_id"),
                   "output": report.get("output")}
        if report.get("status") != "diagnostics_generated":
            attempt["failure_reason"] = _failure_reason(report)
            attempts.append(attempt)
            continue
        attempts.append(attempt)
        if report.get("status") == "diagnostics_generated":
            selected = report
            break

    config_path = Path(cfg.get("config_path", ".")).resolve()
    output_root = _output_root(cfg, config_path)
    run_id = f"rehost-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10000:04d}"
    output = output_root / run_id
    output.mkdir(parents=True, exist_ok=False)
    result = {
        "schema": "rehost-selection-v1",
        "status": "rehost_selected" if selected else "adaptation_required",
        "run_id": run_id,
        "order": list(REHOST_BACKEND_ORDER),
        "attempts": attempts,
        "selected_backend": selected.get("backend") if selected else None,
        "selected_output": selected.get("output") if selected else None,
        "failures": [attempt for attempt in attempts
                     if attempt.get("status") != "diagnostics_generated"],
        "next_action": ("continue_with_selected_rehost" if selected else
                        "create_declarative_profile_then_custom_adapter_if_required"),
        "output": str(output),
    }
    save_json(output / "report.json", result)
    return result


def _exception_detail(cfg: dict, exc: Exception, *, log_expected: bool = False) -> tuple[str, str]:
    model = cfg.get("model") or {}
    key = model_secret(cfg) if model.get("api_key") or model.get("api_key_env") else ""
    message = redact(str(exc), key)
    if log_expected or not isinstance(exc, RepairError):
        # Handlers must only receive the redacted chain, including its exception messages.
        trace = "".join(traceback.format_exception(exc))
        logging.getLogger(__name__).exception("%s", redact(trace, key).rstrip(), exc_info=None)
    if isinstance(exc, RepairError):
        return exc.status, message
    return "infrastructure_failed", f"{type(exc).__name__}: {message}"


def run_auto_rehost_workflow(cfg: dict, firmware: Path | str, *,
                             brand: str, service: str,
                             output_root: Path | str) -> dict:
    """Run the fixed rehost cascade and dispatch intake for its result.

    ``service`` is the fallback hint passed to rehost tools.  Automatic
    onboarding does not trust it as the final target; intake selects a target
    from the materialized rootfs and records its own boot-plan evidence.
    """
    output_root = Path(output_root)
    if output_root.exists():
        if not output_root.is_dir():
            raise RepairError("preparation_failed",
                              "Auto rehost output root is not a directory")
        if any(output_root.iterdir()):
            raise RepairError("preparation_failed",
                              "Auto rehost output root must be empty")
    else:
        output_root.mkdir(parents=True)
    try:
        return _run_auto_rehost_workflow(
            cfg, firmware, brand=brand, service=service,
            output_root=output_root)
    except Exception as exc:
        # This boundary must persist a final report even for an unexpected backend failure.
        status, message = _exception_detail(cfg, exc, log_expected=True)
        result = {
            "schema": "auto-rehost-workflow-v1", "status": status, "error": message,
            "exception_type": type(exc).__name__, "order": list(REHOST_BACKEND_ORDER),
            "attempts": [], "selected_backend": None, "generated_case": None,
            "output": str(output_root), "next_action": "review the backend reports in triage-results",
        }
        write_auto_rehost_report(output_root, result)
        return result


def write_auto_rehost_report(output_root: Path | str, result: dict) -> None:
    """Persist the final workflow report atomically under the chosen output root."""
    save_json(Path(output_root) / "auto-rehost-workflow.json", result)


def _run_auto_rehost_workflow(cfg: dict, firmware: Path | str, *,
                              brand: str, service: str,
                              output_root: Path) -> dict:
    from .intake import run_intake
    attempts: list[dict] = []
    selected: dict | None = None
    for backend in REHOST_BACKEND_ORDER:
        try:
            if backend == "shrs":
                try:
                    triage_report = run_shrs_triage(cfg, firmware, brand=brand)
                except RepairError as exc:
                    if exc.status != "backend_disabled":
                        raise
                    continue
            elif backend == "squashfs":
                try:
                    triage_report = run_squashfs_triage(cfg, firmware, brand=brand)
                except RepairError as exc:
                    if exc.status != "backend_disabled":
                        raise
                    continue
            elif backend == "firmae":
                triage_report = run_firmae_triage(
                    cfg, firmware, mode="analysis", brand=brand)
            elif backend == "greenhouse":
                triage_report = run_greenhouse_triage(
                    cfg, firmware, service=service, brand=brand, mode="rehost")
            else:
                triage_report = run_firmwell_triage(
                    cfg, firmware, brand=brand, service=service)
        except (RepairError, OSError, ValueError, KeyError, RuntimeError) as exc:
            status, reason = _exception_detail(cfg, exc)
            attempts.append({
                "backend": backend,
                "triage_status": status,
                "exception_type": type(exc).__name__,
                "failure_reason": reason,
            })
            continue
        attempt = {
            "backend": backend,
            "triage_status": triage_report.get("status"),
            "run_id": triage_report.get("run_id"),
            "triage_output": triage_report.get("output"),
        }
        if triage_report.get("status") != "diagnostics_generated":
            attempt["failure_reason"] = _failure_reason(triage_report)
            attempts.append(attempt)
            continue
        intake_root = output_root / f"intake-{backend}"
        attempt["intake_output"] = str(intake_root)
        try:
            intake = run_intake(cfg, triage_report["output"], intake_root)
        except (RepairError, OSError, ValueError, KeyError, RuntimeError) as exc:
            status, reason = _exception_detail(cfg, exc)
            attempt["intake_status"] = status
            attempt["exception_type"] = type(exc).__name__
            attempt["failure_reason"] = reason
            attempts.append(attempt)
            continue
        attempt["intake_status"] = intake.get("status")
        if intake.get("status") != "intake_ready":
            attempt["failure_reason"] = (
                f"intake status={intake.get('status')!r}")
            attempts.append(attempt)
            continue
        attempts.append(attempt)
        selected = {
            "backend": backend,
            "triage": triage_report,
            "intake": intake,
        }
        break

    result = {
        "schema": "auto-rehost-workflow-v1",
        "status": "intake_ready" if selected else "adaptation_required",
        "order": list(REHOST_BACKEND_ORDER),
        "attempts": attempts,
        "selected_backend": selected["backend"] if selected else None,
        "generated_case": (selected["intake"]["generated_case"]
                           if selected else None),
        "output": str(output_root),
        "next_action": ("run repair doctor, then explicitly run repair run"
                        if selected else
                        "review backend/intake reports; add a supported adapter if required"),
    }
    if selected:
        result["intake"] = selected["intake"]
    write_auto_rehost_report(output_root, result)
    return result
