from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
from pathlib import Path

from .config import load_config, load_intake_config, model_secret, RepairError


def doctor(cfg: dict) -> dict:
    """Describe platform, tool and credential availability for a source case."""
    commands = ("python3", "cmake", "make", "gcc", "g++", "strace", "llvm-symbolizer")
    tools = {name: shutil.which(name) for name in commands}
    linux = sys.platform.startswith("linux")
    required = ["python3", "strace", "llvm-symbolizer"]
    if not cfg["build"]["command"] and cfg["project"]["path"] is not None:
        project = Path(cfg["project"]["path"])
        required.append("cmake" if (project / "CMakeLists.txt").exists() else "make")
        required.extend(["gcc", "g++"])
    key_present = bool(model_secret(cfg))
    return {"status": "ready" if linux and all(tools[t] for t in required) and key_present else "not_ready",
            "platform": platform.platform(), "linux": linux, "tools": tools,
            "missing_tools": [t for t in required if not tools[t]], "api_key_present": key_present,
            "model": cfg["model"]["name"], "source_upload": "Relevant source, PoC and logs are sent to configured API",
            "execution": "Direct Ubuntu processes, not a security sandbox; no nested VM/Docker"}


def resolve_run(value: str, output: str) -> Path:
    """Locate a run by directory or output-relative name and require its report."""
    path = Path(value)
    if not path.is_dir():
        path = Path(output) / value
    if not path.is_dir() or not (path / "report.json").exists():
        raise RepairError("preparation_failed", f"Run not found: {value}; use absolute run path or --output")
    return path.resolve()


_EXIT_CODES = {
    "validated_candidate": 0, "patched_and_survived": 0,
    "backend_disabled": 2, "needs_build_change": 2,
    "adaptation_failed": 3, "adapter_execution_failed": 3, "reproduction_failed": 3,
    "localization_failed": 3, "functional_failed": 3, "contract_information_required": 3,
    "verification_failed": 3, "baseline_oracle_failed": 3, "adaptation_required": 3,
    "rounds_exhausted": 4, "independent_rejected": 5,
    "infrastructure_failed": 6, "integrity_failed": 6, "rollback_failed": 6,
    "interrupted": 130,
}


def exit_code(status: str) -> int:
    """Map a final repair status to its process exit code, defaulting to 2."""
    return _EXIT_CODES.get(status, 2)


def main(argv=None) -> int:
    """Dispatch a repair subcommand and return its process exit code."""
    parser = argparse.ArgumentParser(description="Automatic repair: C/C++ source projects or rehosted IoT firmware (Ubuntu 24)")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("doctor", "run"):
        command = sub.add_parser(action)
        command.add_argument("--config", required=True)
    triage = sub.add_parser("triage")
    triage.add_argument("--config", required=True)
    triage.add_argument("--import-only", action="store_true",
                        help="Import configured reports without launching external tools")
    triage.add_argument("--backend", choices=("auto", "firmae", "greenhouse", "firmwell"),
                        help="Rehost backend; auto uses firmae, greenhouse, firmwell order")
    triage.add_argument("--mode", choices=("compatibility", "analysis", "rehost"),
                        help="Explicit backend diagnostic mode")
    triage.add_argument("--firmware",
                        help="Case-relative or absolute firmware image for FirmAE execute")
    triage.add_argument("--brand",
                        help="Firmware brand for FirmAE/Firmwell")
    triage.add_argument("--service",
                        help="Rootfs-relative service path for Greenhouse/Firmwell")
    intake = sub.add_parser("intake")
    intake.add_argument("--config", required=True,
                        help="Intake template before firmware.rootfs exists")
    intake.add_argument("--triage-run", required=True,
                        help="Absolute successful triage run directory")
    intake.add_argument("--output-root", required=True,
                        help="New or empty independent generated-case directory")
    rehost = sub.add_parser("rehost")
    rehost.add_argument("--config", required=True,
                        help="Intake template before firmware.rootfs exists")
    rehost.add_argument("--firmware", required=True,
                        help="Case-relative or absolute firmware image")
    rehost.add_argument("--brand",
                        help="Firmware brand; defaults to the configured profile brand")
    rehost.add_argument("--service",
                        help="Rootfs-relative service; defaults to the configured profile target")
    rehost.add_argument("--output-root", required=True,
                        help="New or empty independent generated-case directory")
    boot_plan = sub.add_parser("boot-plan")
    boot_plan.add_argument("--rootfs", required=True,
                           help="Materialized firmware rootfs directory")
    boot_plan.add_argument("--target", action="append", default=[],
                           help="Safe rootfs-relative target hint; repeatable")
    boot_trial = sub.add_parser("boot-trial")
    boot_trial.add_argument("--profile", required=True,
                            help="Automatic draft or verified profile artifact")
    boot_trial.add_argument("--rootfs", required=True,
                            help="Materialized rootfs bound to the profile")
    boot_trial.add_argument("--output", required=True,
                            help="New or empty boot-trial output directory")
    boot_trial.add_argument("--timeout", type=float, default=150.0,
                            help="Readiness timeout in seconds")
    for action in ("inspect", "verify"):
        command = sub.add_parser(action)
        command.add_argument("--run", required=True, help="Run ID or absolute run directory")
        command.add_argument("--output", default="./repair-results", help="Run parent directory when using ID")
    probe = sub.add_parser("probe-site")
    probe.add_argument("--config", required=True)
    probe.add_argument("--site", required=True, help="Decimal or 0x-prefixed call-site address")
    probe.add_argument("--expected-hex",
                       help="Optional compatibility check; omitted means read the exact baseline site bytes")
    probe.add_argument("--plan", required=True,
                       help="plan.json from a run whose fault reproduction was confirmed")
    source_probe = sub.add_parser("probe-source")
    source_probe.add_argument("--config", required=True)
    source_probe.add_argument("--plan", required=True,
                              help="plan.json from a run whose fault reproduction was confirmed")
    source_probe.add_argument("--evidence",
                              help="historical evidence-ledger.json; defaults to the ledger beside --plan's run")
    args = parser.parse_args(argv)
    try:
        if args.action == "triage":
            from .config import load_rehost_execute_config, load_triage_config
            cfg = (load_rehost_execute_config(args.config)
                   if not args.import_only
                   else load_triage_config(args.config))
            if not cfg["firmware"]["mode"]:
                raise RepairError("preparation_failed",
                                  "repair triage requires firmware.mode=true")
            if args.import_only:
                if args.firmware is not None or args.brand is not None \
                        or args.service is not None or args.mode is not None:
                    raise RepairError("preparation_failed",
                                      "--firmware/--brand/--service/--mode require execute mode; "
                                      "remove --import-only")
                from .firmware.triage import run_import_triage
                report = run_import_triage(cfg, backend=args.backend)
            else:
                if not args.backend or not args.firmware:
                    raise RepairError("preparation_failed",
                                      "execute triage requires --backend and --firmware")
                from .firmware.triage import (run_firmae_triage,
                                              run_firmwell_triage,
                                              run_greenhouse_triage,
                                              run_rehost_cascade)
                service = args.service or cfg["firmware"].get("target") or "sbin/httpd"
                if args.backend == "auto":
                    if not args.brand:
                        raise RepairError("preparation_failed",
                                          "auto rehost requires --brand")
                    report = run_rehost_cascade(cfg, args.firmware,
                                                brand=args.brand, service=service)
                elif args.backend == "firmae":
                    if not args.brand:
                        raise RepairError("preparation_failed",
                                          "FirmAE execute requires --brand")
                    report = run_firmae_triage(
                        cfg, args.firmware, mode=args.mode or "compatibility",
                        brand=args.brand)
                elif args.backend == "greenhouse":
                    if args.mode not in (None, "rehost"):
                        raise RepairError("preparation_failed",
                                          "Greenhouse CLI execute supports rehost mode here")
                    if not args.brand:
                        raise RepairError("preparation_failed",
                                          "Greenhouse execute requires --brand")
                    report = run_greenhouse_triage(cfg, args.firmware,
                                                   service=service,
                                                   brand=args.brand,
                                                   mode="rehost")
                else:
                    if not args.brand or args.mode not in (None, "rehost"):
                        raise RepairError("preparation_failed",
                                          "Firmwell execute requires --brand and rehost mode")
                    report = run_firmwell_triage(cfg, args.firmware,
                                                 brand=args.brand, service=service)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0 if report["status"] in {
                "diagnostics_generated", "diagnostics_only", "rehost_selected"} \
                else exit_code(report["status"])
        if args.action in {"doctor", "run"}:
            cfg = load_config(args.config)
            if cfg["firmware"]["mode"]:
                from .firmware.case import firmware_doctor
                checks = firmware_doctor(cfg)
            else:
                checks = doctor(cfg)
            if args.action == "doctor":
                print(json.dumps(checks, ensure_ascii=False, indent=2))
                return 0 if checks["status"] == "ready" else 2
            if checks["status"] != "ready":
                print(json.dumps(checks, ensure_ascii=False, indent=2))
                return 2
            if cfg["firmware"]["mode"]:
                if cfg["firmware"].get("target_kind", "elf") == "text_file":
                    print("Firmware text repair: model API receives target text/config and evidence. "
                          "Original rootfs is preserved.", flush=True)
                    from .firmware.text_patcher import run_text_firmware_repair
                    report = run_text_firmware_repair(cfg)
                    return exit_code(report["status"])
                print("Firmware repair: model API receives target evidence, PoC source and logs. "
                      "Original rootfs is preserved; the session runs on a private copy.", flush=True)
                from .firmware.loop import FirmwareWorkflow
                report = FirmwareWorkflow(cfg).run()
                return exit_code(report["status"])
            from .workflow import Workflow
            print("Source upload: configured model API receives relevant source/PoC/logs. "
                  "Original project is preserved; execution is directly in this Ubuntu VM.", flush=True)
            report = Workflow(cfg).run()
            return exit_code(report["status"])
        if args.action == "intake":
            from .config import load_intake_config as _load_intake_config
            from .firmware.intake import run_intake
            cfg = _load_intake_config(args.config)
            report = run_intake(cfg, args.triage_run, args.output_root)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0 if report["status"] == "intake_ready" else 2
        if args.action == "rehost":
            from .config import load_config as _load_generated_config
            from .config import load_intake_config as _load_intake_config
            from .firmware.case import firmware_doctor
            from .firmware.profiles.registry import resolve_profile
            from .firmware.triage import (
                run_auto_rehost_workflow, write_auto_rehost_report,
            )
            try:
                cfg = _load_intake_config(args.config)
                if cfg["firmware"]["adapter"] == "auto":
                    if not args.brand:
                        raise RepairError("preparation_failed",
                                          "auto rehost requires --brand")
                    brand = args.brand
                    service = args.service or "sbin/httpd"
                else:
                    profile = resolve_profile(cfg["firmware"]["adapter"])
                    brand = args.brand or profile.brand
                    service = args.service or profile.target
            except (RepairError, OSError, ValueError, KeyError) as exc:
                status = (exc.status if isinstance(exc, RepairError)
                          else "infrastructure_failed")
                report = {
                    "schema": "auto-rehost-workflow-v1",
                    "status": status,
                    "error": (str(exc) if isinstance(exc, RepairError)
                              else f"{type(exc).__name__}: {exc}"),
                    "order": ["shrs", "squashfs", "firmae", "greenhouse", "firmwell"],
                    "attempts": [],
                    "selected_backend": None,
                    "generated_case": None,
                    "output": str(Path(args.output_root)),
                    "next_action": "fix the intake template or capability error",
                }
                write_auto_rehost_report(args.output_root, report)
                print(json.dumps(report, ensure_ascii=False, indent=2))
                return exit_code(report["status"])
            report = run_auto_rehost_workflow(
                cfg, args.firmware, brand=brand, service=service,
                output_root=args.output_root)
            if report.get("status") == "intake_ready":
                try:
                    generated_cfg = _load_generated_config(report["generated_case"])
                    doctor = firmware_doctor(generated_cfg)
                except (RepairError, OSError, ValueError, KeyError) as exc:
                    doctor = {
                        "status": "doctor_failed",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                report["doctor"] = doctor
                report["status"] = ("ready_for_repair_run"
                                    if doctor.get("status") == "ready"
                                    else "doctor_not_ready")
                write_auto_rehost_report(args.output_root, report)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            if report.get("status") == "adaptation_required":
                return exit_code("adaptation_required")
            return 0 if report.get("status") == "ready_for_repair_run" else 2
        if args.action == "boot-plan":
            from .firmware.profiles.boot_plan import infer_boot_plan
            report = infer_boot_plan(args.rootfs, tuple(args.target))
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0 if report["status"] == "candidates_found" else 2
        if args.action == "boot-trial":
            from .firmware.profiles.auto_profile import run_boot_trial
            output = Path(args.output)
            if output.exists() and any(output.iterdir()):
                raise RepairError("preparation_failed",
                                  "Boot-trial output must be a new or empty directory")
            report = run_boot_trial(args.profile, args.rootfs, output,
                                    timeout=args.timeout)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        if args.action == "probe-site":
            cfg = load_config(args.config)
            if not cfg["firmware"]["mode"]:
                raise RepairError("preparation_failed", "probe-site requires firmware.mode=true")
            from .firmware.case import firmware_doctor
            checks = firmware_doctor(cfg)
            if checks["status"] != "ready":
                print(json.dumps(checks, ensure_ascii=False, indent=2))
                return 2
            from .firmware.loop import run_firmware_patch_site_hit_probe
            report = run_firmware_patch_site_hit_probe(
                cfg, site=int(args.site, 0), expected_hex=args.expected_hex,
                plan_path=Path(args.plan))
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        if args.action == "probe-source":
            cfg = load_config(args.config)
            if not cfg["firmware"]["mode"]:
                raise RepairError("preparation_failed", "probe-source requires firmware.mode=true")
            from .firmware.case import firmware_doctor
            from .firmware.loop import run_firmware_source_boundary_probe
            checks = firmware_doctor(cfg)
            if checks["status"] != "ready":
                print(json.dumps(checks, ensure_ascii=False, indent=2))
                return 2
            report = run_firmware_source_boundary_probe(
                cfg, plan_path=Path(args.plan),
                evidence_path=Path(args.evidence) if args.evidence else None)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        root = resolve_run(args.run, args.output)
        if args.action == "inspect":
            print((root / "report.json").read_text(encoding="utf-8"))
            return 0
        report = json.loads((root / "report.json").read_text(encoding="utf-8"))
        if report.get("kind") == "firmware_text":
            from .firmware.text_patcher import verify_text_firmware_run
            def text_verification_event(stage: str) -> None:
                print(f"[{root.name}] {stage}", flush=True)

            result = verify_text_firmware_run(root, event=text_verification_event)
        elif report.get("kind") == "firmware":
            from .firmware.loop import verify_firmware_run
            def verification_event(stage: str) -> None:
                print(f"[{root.name}] {stage}", flush=True)

            result = verify_firmware_run(root, event=verification_event)
        else:
            from .workflow import verify_run
            result = verify_run(root)
        print(json.dumps({"status": result["status"], "run": str(root)}, ensure_ascii=False, indent=2))
        return 0
    except KeyboardInterrupt:
        return 130
    except RepairError as exc:
        print(json.dumps({"status": exc.status, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return exit_code(exc.status)
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"status": "preparation_failed", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
