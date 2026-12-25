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
    cve_analyze = sub.add_parser("cve-analyze", help="Aggregate CVE breadth and Checked-C root-cause depth metrics")
    cve_analyze.add_argument("--source", action="append", required=True,
                             help="Run directory, cases/ directory, JSON report, or CSV manifest (repeatable)")
    cve_analyze.add_argument("--output", help="Optional output path (.json or .md)")
    skills_cmd = sub.add_parser("skills", help="List or distill CWE/Checked-C expert SKILL.md playbooks")
    skills_cmd.add_argument("--cwe", help="Optional CWE filter (e.g. CWE-787)")
    skills_cmd.add_argument("--layer", choices=("L1_discovery", "L2_remediation", "L3_verification"),
                            help="Optional skill tier filter")
    skills_cmd.add_argument("--custom-dir", help="Optional custom YAML/SKILL.md directory")
    skills_cmd.add_argument("--distill-out", help="Directory to write a newly distilled SKILL.md card")
    skills_cmd.add_argument("--skill-id", help="Skill ID for --distill-out")
    skills_cmd.add_argument("--title", help="Skill title for --distill-out")
    skills_cmd.add_argument("--pattern", default="custom_endpoint_root_cause",
                            help="Root-cause pattern slug for --distill-out")
    skills_cmd.add_argument("--primitive", action="append", default=[],
                            help="Allowed patch primitive for --distill-out (repeatable)")
    skills_cmd.add_argument("--lesson", help="Lessons-learned Markdown body for --distill-out")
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
    export_sig = sub.add_parser("export-signature")
    export_sig.add_argument("--source", required=True,
                            help="Validated repair run directory or archived case directory")
    export_sig.add_argument("--output",
                            help="Optional output path for vuln-signature-v1 JSON")
    impact = sub.add_parser("impact")
    impact.add_argument("--signature", required=True,
                        help="vuln-signature.json, validated run directory, or archived case directory")
    impact.add_argument("--target-rootfs", action="append", default=[],
                        help="Candidate rootfs directory (PATH or ID=PATH); repeatable")
    impact.add_argument("--firmware", action="append", default=[],
                        help="Candidate firmware .bin/.zip image (PATH or ID=PATH); repeatable")
    impact.add_argument("--manifest",
                        help="YAML/JSON manifest listing candidate firmware targets")
    impact.add_argument("--brand", default="generic",
                        help="Firmware brand hint for image extraction")
    impact.add_argument("--case-config",
                        help="Optional case config path for single-target hybrid dynamic checks")
    impact.add_argument("--mode", choices=("static", "hybrid"), default="static",
                        help="Assessment mode: static L0-L2 or hybrid L0-L3")
    impact.add_argument("--output",
                        help="Optional directory to persist vuln-signature.json and impact-report.json")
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
        if args.action == "skills":
            from .firmware.managed_skills import (
                distill_skill_markdown,
                load_skill_registry,
                match_skill_for_cwe,
            )
            if args.distill_out:
                if not args.skill_id or not args.title or not args.cwe or not args.lesson:
                    raise RepairError(
                        "preparation_failed",
                        "--distill-out requires --skill-id, --title, --cwe, and --lesson",
                    )
                out_path = distill_skill_markdown(
                    skill_id=args.skill_id,
                    title=args.title,
                    layer=args.layer or "L2_remediation",
                    applicable_cwes=[args.cwe],
                    root_cause_pattern=args.pattern,
                    allowed_primitives=args.primitive or ["bounds_guard", "bounded_copy"],
                    lessons_learned=args.lesson,
                    output_dir=args.distill_out,
                )
                print(json.dumps({"status": "distilled", "path": str(out_path)}, ensure_ascii=False, indent=2))
                return 0
            registry = load_skill_registry(args.custom_dir, layer=args.layer)
            if args.cwe:
                matched = match_skill_for_cwe(args.cwe, registry, layer=args.layer or "L2_remediation")
                payload = {"cwe": args.cwe.upper(), "skills": [matched.payload()] if matched else []}
            else:
                payload = {"skills": [skill.payload() for skill in registry.values()]}
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        if args.action == "cve-analyze":
            from .firmware.cve_attribution import analyze_cve_dataset, format_cve_dataset_markdown
            from .storage import save_json
            report = analyze_cve_dataset([Path(src) for src in args.source])
            if args.output:
                out_path = Path(args.output)
                if out_path.suffix.lower() == ".md":
                    out_path.write_text(format_cve_dataset_markdown(report), encoding="utf-8")
                else:
                    save_json(out_path, report)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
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
                print("Firmware autonomous repair: multi-turn Agent + deterministic toolbox + 3D verification. "
                      "Original rootfs is preserved; the session runs on a private copy.", flush=True)
                from .firmware.agent_workflow import AgenticFirmwareWorkflow
                report = AgenticFirmwareWorkflow(cfg).run()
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
        if args.action == "export-signature":
            from .firmware.vuln_signature import load_or_extract_signature
            from .storage import save_json
            signature = load_or_extract_signature(args.source)
            if args.output:
                save_json(Path(args.output), signature)
            print(json.dumps(signature, ensure_ascii=False, indent=2))
            return 0
        if args.action == "impact":
            from .firmware.version_impact import (
                assess_version_impact, load_impact_targets_manifest,
            )
            targets = (
                load_impact_targets_manifest(args.manifest)
                if args.manifest
                else []
            )
            for idx, spec in enumerate(args.target_rootfs, start=1):
                tid, _, raw_path = spec.partition("=")
                path_val = raw_path if _ else tid
                entry_id = tid if _ else f"rootfs-{idx}"
                targets.append({
                    "id": entry_id, "brand": args.brand,
                    "rootfs": str(Path(path_val).resolve()),
                    **({"case_config": str(Path(args.case_config).resolve())}
                       if args.case_config else {}),
                })
            for idx, spec in enumerate(args.firmware, start=1):
                tid, _, raw_path = spec.partition("=")
                path_val = raw_path if _ else tid
                entry_id = tid if _ else f"firmware-{idx}"
                targets.append({
                    "id": entry_id, "brand": args.brand,
                    "firmware": str(Path(path_val).resolve()),
                    **({"case_config": str(Path(args.case_config).resolve())}
                       if args.case_config else {}),
                })
            if not targets:
                raise RepairError(
                    "preparation_failed",
                    "impact requires --manifest, --target-rootfs, or --firmware",
                )
            site_hit_probe_fn = None
            if args.mode == "hybrid":
                def _cli_site_hit_probe(case_cfg, site_vaddr: int, work_dir: Path, poc_plan: dict) -> dict:
                    if not case_cfg:
                        return {"outcome": "not_observed", "reason": "missing_case_config"}
                    loaded = load_config(case_cfg) if isinstance(case_cfg, (str, Path)) else case_cfg
                    from .firmware.loop import FirmwareWorkflow
                    flow = FirmwareWorkflow(loaded)
                    try:
                        flow.prepare()
                        flow.plan = poc_plan
                        expected_hex = flow.architecture_backend.analyze_elf(
                            flow.baseline_bytes
                        ).indirect_call_at(site_vaddr)["bytes_hex"]
                        return flow.patch_site_hit_probe(
                            {"site": site_vaddr, "expected_hex": expected_hex, "evidence": []},
                            work_dir,
                        )
                    finally:
                        flow.finish()
                site_hit_probe_fn = _cli_site_hit_probe
            report = assess_version_impact(
                args.signature, targets, mode=args.mode,
                output_dir=args.output, site_hit_probe_fn=site_hit_probe_fn,
            )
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
