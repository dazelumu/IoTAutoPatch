"""Deterministic runtime call-site hit probes and verified target deployment.

Extracted from the retired legacy capacity/probe mixins so ``FirmwareWorkflow``
retains only the active site-hit probe (``repair probe-site``,
``repair impact --mode hybrid``, and the agent's ``trace_runtime_sites`` tool)
plus atomic verified deployment and rollback helpers.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from .. import __version__
from ..arch.platforms import architecture_for_elf_bytes
from ..arch.registry import architecture_backend
from ..errors import RepairError
from ..storage import save_json, sha
from .deployment import append_deployment_audit, verify_replacement
from .http_multi_step import execute_steps
from .implant import build_candidate
from .protocol import HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_HNAP_SOAPACTION_PORT80
from .rehost import restore
from .reproduce import execute_hnap_fatal_plan, execute_plan

PATCH_PROBE_LAYERS = ("redirect_passthrough", "wrapper_passthrough", "marker_wrapper")

_DIRECT_SYSCALL3 = (
    "#define REPAIR_SYS_READ 4003\n"
    "#define REPAIR_SYS_WRITE 4004\n"
    "#define REPAIR_SYS_CLOSE 4006\n"
    "#define REPAIR_SYS_LSEEK 4019\n"
    "#define REPAIR_SYS_OPENAT 4288\n"
    "#define REPAIR_O_CREAT_WRONLY 0x101\n"
    "#define REPAIR_O_CREAT_APPEND_WRONLY 0x109\n"
    "#define REPAIR_SYSCALL3(number, argument0, argument1, argument2) "
    "({ \\\n"
    "    register long syscall_number asm(\"$2\") = (long)(number); \\\n"
    "    register long syscall_argument0 asm(\"$4\") = (long)(argument0); \\\n"
    "    register long syscall_argument1 asm(\"$5\") = (long)(argument1); \\\n"
    "    register long syscall_argument2 asm(\"$6\") = (long)(argument2); \\\n"
    "    __asm__ volatile(\"syscall\\n\\t\" \\\n"
    "                     : \"+r\"(syscall_number) \\\n"
    "                     : \"r\"(syscall_argument0), \"r\"(syscall_argument1), \\\n"
    "                       \"r\"(syscall_argument2) \\\n"
    "                     : \"$1\", \"$3\", \"$7\", \"$8\", \"$9\", \"$10\", \\\n"
    "                       \"$11\", \"$12\", \"$13\", \"$14\", \"$15\", \"$24\", \\\n"
    "                       \"$25\", \"memory\"); \\\n"
    "    syscall_number; })\n"
    "#define REPAIR_SYSCALL4(number, argument0, argument1, argument2, argument3) "
    "({ \\\n"
    "    register long syscall_number asm(\"$2\") = (long)(number); \\\n"
    "    register long syscall_argument0 asm(\"$4\") = (long)(argument0); \\\n"
    "    register long syscall_argument1 asm(\"$5\") = (long)(argument1); \\\n"
    "    register long syscall_argument2 asm(\"$6\") = (long)(argument2); \\\n"
    "    register long syscall_argument3 asm(\"$7\") = (long)(argument3); \\\n"
    "    __asm__ volatile(\"syscall\\n\\t\" \\\n"
    "                     : \"+r\"(syscall_number) \\\n"
    "                     : \"r\"(syscall_argument0), \"r\"(syscall_argument1), \\\n"
    "                       \"r\"(syscall_argument2), \"r\"(syscall_argument3) \\\n"
    "                     : \"$1\", \"$3\", \"$8\", \"$9\", \"$10\", \"$11\", \\\n"
    "                       \"$12\", \"$13\", \"$14\", \"$15\", \"$24\", \\\n"
    "                       \"$25\", \"memory\"); \\\n"
    "    syscall_number; })\n"
)

_ARM32_DIRECT_SYSCALL3 = (
    "#define REPAIR_SYS_READ 3\n"
    "#define REPAIR_SYS_WRITE 4\n"
    "#define REPAIR_SYS_CLOSE 6\n"
    "#define REPAIR_SYS_LSEEK 19\n"
    "#define REPAIR_SYS_OPENAT 322\n"
    "#define REPAIR_O_CREAT_WRONLY 0x41\n"
    "#define REPAIR_O_CREAT_APPEND_WRONLY 0x441\n"
    "#define REPAIR_SYSCALL3(number, argument0, argument1, argument2) "
    "({ \\\n"
    "    register long syscall_number asm(\"r7\") = (long)(number); \\\n"
    "    register long syscall_argument0 asm(\"r0\") = (long)(argument0); \\\n"
    "    register long syscall_argument1 asm(\"r1\") = (long)(argument1); \\\n"
    "    register long syscall_argument2 asm(\"r2\") = (long)(argument2); \\\n"
    "    __asm__ volatile(\"svc #0\\n\\t\" \\\n"
    "                     : \"+r\"(syscall_argument0) \\\n"
    "                     : \"r\"(syscall_number), \"r\"(syscall_argument1), \\\n"
    "                       \"r\"(syscall_argument2) \\\n"
    "                     : \"memory\"); \\\n"
    "    syscall_argument0; })\n"
    "#define REPAIR_SYSCALL4(number, argument0, argument1, argument2, argument3) "
    "({ \\\n"
    "    register long syscall_number asm(\"r7\") = (long)(number); \\\n"
    "    register long syscall_argument0 asm(\"r0\") = (long)(argument0); \\\n"
    "    register long syscall_argument1 asm(\"r1\") = (long)(argument1); \\\n"
    "    register long syscall_argument2 asm(\"r2\") = (long)(argument2); \\\n"
    "    register long syscall_argument3 asm(\"r3\") = (long)(argument3); \\\n"
    "    __asm__ volatile(\"svc #0\\n\\t\" \\\n"
    "                     : \"+r\"(syscall_argument0) \\\n"
    "                     : \"r\"(syscall_number), \"r\"(syscall_argument1), \\\n"
    "                       \"r\"(syscall_argument2), \"r\"(syscall_argument3) \\\n"
    "                     : \"memory\"); \\\n"
    "    syscall_argument0; })\n"
)


def parse_site_address(value: object) -> int | None:
    """Parse a positive integer or hex-prefixed virtual address string."""
    if type(value) is int and value > 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]+", value):
        return int(value, 16)
    return None


def patch_site_hit_marker(site: int) -> bytes:
    """Return the fixed diagnostic marker bytes emitted when *site* executes."""
    return f"PATCH_SITE_HIT:{site & 0xffffffff:08x}\n".encode("ascii")


def patch_site_hit_guest_path(site: int) -> str:
    """Return the guest ``/tmp`` marker file path for *site*."""
    return "/tmp/PSH" + f"{site & 0xffffffff:08x}"


def syscall_preamble(architecture: str | None = None) -> str:
    """Return direct Linux syscall macros for the target architecture."""
    return _ARM32_DIRECT_SYSCALL3 if architecture == "arm32le" else _DIRECT_SYSCALL3


def build_patch_site_hit_proposal(edit: dict, architecture: str | None = None) -> dict:
    """Build a controller-only pass-through wrapper recording call-site hits."""
    baseline = edit.get("_baseline_path")
    if baseline is None:
        raise RepairError("preparation_failed", "Patch-site probe needs baseline target bytes")
    baseline_bytes = Path(baseline).read_bytes()
    baseline_architecture = (
        architecture_for_elf_bytes(baseline_bytes[:64], strict_abi=False)
        or architecture
        or "mips32be"
    )
    probe_arch = architecture or baseline_architecture
    site = edit["site"]
    marker = patch_site_hit_marker(site)
    guest_path = patch_site_hit_guest_path(site)
    assignments = "\n".join(
        f"    message[{index}] = {byte};" for index, byte in enumerate(marker)
    )
    path_bytes = guest_path.encode("ascii") + b"\x00"
    path_assignments = "\n".join(
        f"    path[{index}] = {byte};" for index, byte in enumerate(path_bytes)
    )
    source = syscall_preamble(probe_arch) + (
        "int repair_entry(unsigned int a0, unsigned int a1,\n"
        "                unsigned int a2, unsigned int a3) {\n"
        "    volatile char message[24];\n"
        "    volatile char path[17];\n"
        "    volatile unsigned int observed[4];\n"
        "    int fd;\n"
        f"{assignments}\n"
        f"{path_assignments}\n"
        "    observed[0] = a0;\n"
        "    observed[1] = a1;\n"
        "    observed[2] = a2;\n"
        "    observed[3] = a3;\n"
        "    fd = (int) REPAIR_SYSCALL4(\n"
        "        REPAIR_SYS_OPENAT, -100, (long) path, "
        "REPAIR_O_CREAT_APPEND_WRONLY, 0600);\n"
        "    if (fd >= 0) {\n"
        "        (void) REPAIR_SYSCALL3(REPAIR_SYS_WRITE, fd, (long) message, 24);\n"
        "        (void) REPAIR_SYSCALL3(REPAIR_SYS_WRITE, fd, (long) observed, 16);\n"
        "        (void) REPAIR_SYSCALL3(REPAIR_SYS_CLOSE, fd, 0, 0);\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )
    sequence = None
    with architecture_backend(baseline_architecture).analyze_elf(baseline) as analysis:
        try:
            sequence = analysis.indirect_call_at(int(edit["site"])).get("sequence")
        except ValueError:
            sequence = None
    is_direct = sequence in {"direct_jal", "direct_bl"}
    diagnostic = {
        "site": site,
        "expected_hex": edit["expected_hex"],
        "evidence": edit.get("evidence", []),
        "mode": "wrapper",
        "contract": {
            "abi": (
                "direct-call diagnostic marker receives the original helper arguments"
                if is_direct
                else "wrapper receives the original callee arguments"
            ),
            "bounds": (
                "appends one bounded 40-byte diagnostic record; does not "
                "dereference arguments or mutate request memory"
            ),
            "preserve": (
                "always returns 0 and invokes the original direct helper"
                if is_direct
                else "always returns 0 and invokes the original callee"
            ),
            "invalid": "diagnostic-only; does not repair any input",
        },
        "source": source,
    }
    return {"edits": [diagnostic], "diagnostic": True}


class SiteProbeMixin:
    """Mixin providing verified target deployment and layered site-hit probes."""

    @staticmethod
    def _patch_site_hit_marker(site: int) -> bytes:
        return patch_site_hit_marker(site)

    @staticmethod
    def _patch_site_hit_guest_path(site: int) -> str:
        return patch_site_hit_guest_path(site)

    @staticmethod
    def _syscall_preamble(architecture: str | None = None) -> str:
        return syscall_preamble(architecture)

    @staticmethod
    def _patch_site_hit_proposal(edit: dict, architecture: str | None = None) -> dict:
        return build_patch_site_hit_proposal(edit, architecture=architecture)

    def _probe_runtime_identity(self) -> dict:
        identity = {"session_dir": str(self.session_dir)}
        try:
            current = self.control.current_target()
        except (AttributeError, RepairError, OSError):
            current = None
        if isinstance(current, dict):
            identity["target"] = {
                key: current.get(key)
                for key in ("pid", "sha256", "program", "lifecycle", "launch_id")
            }
        return identity

    def _redirect_passthrough_trampoline(self, record: dict, implant_vaddr: int) -> dict:
        try:
            return self.architecture_backend.build_patch_trampoline(
                record, "redirect_passthrough", implant_vaddr
            )
        except ValueError as exc:
            raise RepairError(
                "preparation_failed",
                f"Patch-site redirect pass-through is not encodable: {exc}",
            ) from exc

    def _find_patch_site_hit(self, site: int) -> dict:
        marker = patch_site_hit_marker(site)
        guest_path = patch_site_hit_guest_path(site)
        contents = None
        marker_file = None
        if self.control is not None:
            candidate = self.control.session / "runtime" / guest_path.removeprefix("/tmp/")
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    contents = candidate.read_bytes()
                    if contents == marker or contents.startswith(marker):
                        marker_file = candidate
            except OSError:
                marker_file = None
        if marker_file is not None:
            marker_file.unlink(missing_ok=True)
        argument_observation = None
        if marker_file is not None and len(contents) >= len(marker) + 16:
            raw = contents[len(marker):len(marker) + 16]
            endianness = getattr(getattr(self, "architecture_backend", None), "endianness", "big")
            words = [int.from_bytes(raw[i:i + 4], endianness) for i in range(0, 16, 4)]
            argument_observation = {
                "mode": "raw_pointer_pass_through",
                "arguments_hex": [f"0x{word:08x}" for word in words],
                "safe_to_write": False,
                "capacity": "not_established",
            }
        return {
            "marker": marker.decode("ascii").rstrip("\n"),
            "guest_path": guest_path,
            "found": marker_file is not None,
            **({"runtime_argument_observation": argument_observation} if argument_observation is not None else {}),
        }

    def _clear_patch_site_marker(self, site: int) -> None:
        if self.control is None:
            return
        guest_path = patch_site_hit_guest_path(site)
        marker_file = self.control.session / "runtime" / guest_path.removeprefix("/tmp/")
        marker_file.unlink(missing_ok=True)

    def deploy_verified_target(
        self,
        candidate: Path,
        expected_sha256: str,
        *,
        phase: str,
        layer: str | None = None,
        audit_path: Path | None = None,
    ) -> dict:
        """Atomically deploy *candidate* and verify its live SHA-256 identity."""
        clock = self._loop_attr("time", time) if hasattr(self, "_loop_attr") else time
        if audit_path is not None:
            append_deployment_audit(audit_path, {
                "time": clock.time(),
                "event": "replace_requested",
                "phase": phase,
                **({"layer": layer} if layer else {}),
                "expected_sha256": expected_sha256,
            })
        result = self.control.replace_target(
            candidate,
            transaction=self.lock.id if self.lock else None,
            target_rel=self.cfg["firmware"]["target"],
        )
        verification = verify_replacement(
            source=candidate,
            expected_sha256=expected_sha256,
            rpc_result=result,
            control=self.control,
            target_rel=self.cfg["firmware"]["target"],
            phase=phase,
            layer=layer,
        )
        if audit_path is not None:
            append_deployment_audit(audit_path, {
                "time": clock.time(),
                "event": "replacement_verified",
                **verification,
            })
        return verification

    def restore_baseline_preserving_primary(
        self,
        audit_path: Path | None = None,
        primary_error: Exception | None = None,
    ) -> dict:
        """Restore baseline target bytes without masking an earlier *primary_error*."""
        fw = self.cfg["firmware"]
        clock = self._loop_attr("time", time) if hasattr(self, "_loop_attr") else time
        restore_fn = self._loop_attr("restore", restore) if hasattr(self, "_loop_attr") else restore
        try:
            restore_fn(
                self.control,
                self.baseline_bytes,
                fw["target"],
                transaction=self.lock.id if self.lock else None,
            )
            verification = {"status": "baseline_restored", "sha256": sha(self.baseline_bytes)}
            if audit_path is not None:
                append_deployment_audit(audit_path, {
                    "time": clock.time(),
                    "event": "baseline_restored",
                    **verification,
                })
            return verification
        except RepairError as exc:
            record = {"status": exc.status, "error": str(exc)[:1000]}
            if audit_path is not None:
                append_deployment_audit(audit_path, {
                    "time": clock.time(),
                    "event": "rollback_failed",
                    **record,
                })
            if primary_error is not None:
                self.report.setdefault("warnings", []).append({
                    "stage": "target-replacement-rollback",
                    "phase": audit_path.parent.name if audit_path else None,
                    "primary_error": str(primary_error)[:1000],
                    "rollback_status": exc.status,
                    "rollback_error": str(exc)[:1000],
                })
                save_json(self.root / "report.json", self.report)
                return {**record, "status": "rollback_failed"}
            raise

    @staticmethod
    def _patch_probe_control_status(results: list) -> str | None:
        statuses = {str(item.get("status")) for item in results if isinstance(item, dict)}
        if any(status.startswith("control_") for status in statuses):
            return "failed"
        if statuses and statuses <= {"ok", "fault_confirmed"}:
            return "ok"
        return "inconclusive"

    @staticmethod
    def _refine_patch_probe_observation(observation: dict) -> dict:
        control_failure = next((
            item for item in observation.get("failed_steps", [])
            if isinstance(item, dict) and item.get("status") == "control_incomplete_response"
        ), None)
        if control_failure is not None:
            observation["control_incomplete"] = True
            layers = observation.get("layers")
            if not isinstance(layers, list) or not layers:
                observation["failure_kind"] = (
                    "probe_contract_failed" if observation.get("found") else "probe_control_incomplete"
                )
                return observation
            if layers[-1].get("marker_found") is True:
                observation["failure_kind"] = "probe_contract_failed"
                return observation
            first_bad = next((
                item for item in layers if isinstance(item, dict) and item.get("control_status") != "ok"
            ), None)
            if first_bad is None:
                observation["failure_kind"] = "probe_control_incomplete"
                return observation
            observation["failure_layer"] = first_bad.get("layer")
            observation["failure_kind"] = {
                "redirect_passthrough": "probe_redirect_contract_failed",
                "wrapper_passthrough": "probe_wrapper_contract_failed",
                "marker_wrapper": "probe_control_incomplete",
            }.get(first_bad.get("layer"), "probe_control_incomplete")
        return observation

    def _execute_patch_probe_plan(
        self,
        directory: Path,
        *,
        control_only: bool = False,
        plan_override: dict | None = None,
        marker_size_fn=None,
    ) -> tuple[dict, list]:
        plan = plan_override if isinstance(plan_override, dict) else self.plan
        if not isinstance(plan, dict):
            raise RepairError("preparation_failed", "Patch-site diagnostic has no execution plan")
        if control_only:
            original = plan.get("requests")
            requests = original if not isinstance(original, list) else [
                item for item in original
                if isinstance(item, dict) and item.get("expect") not in {"fatal_exit", "marker_created"}
            ]
            if not requests:
                raise RepairError("preparation_failed", "Patch-site diagnostic has no normal control request")
            plan = {**plan, "requests": requests, "confirmations": []}
        timeout = float(self.cfg["firmware"]["poc_request_timeout"])
        if plan.get("protocol") == HTTP_ASCII_HNAP_SOAPACTION_PORT80:
            execution = execute_hnap_fatal_plan(
                self.control,
                plan,
                stage_dir=directory,
                exit_timeout=timeout,
                deadline=self.deadline,
                response_timeout=float(getattr(self.control, "timeout", timeout)),
                allow_fault_absent=True,
            )
        elif (
            plan.get("protocol") in (None, HTTP_ASCII_GET_HEAD_PORT80)
            and isinstance(plan.get("requests"), list)
            and plan["requests"]
            and (
                plan.get("outcome") == "fatal_exit"
                or plan.get("confirmations")
                or any(isinstance(i, dict) and i.get("expect") == "fatal_exit" for i in plan["requests"])
                or control_only
            )
        ):
            execution = execute_plan(
                self.control,
                {**plan, "protocol": HTTP_ASCII_GET_HEAD_PORT80},
                stage_dir=directory,
                exit_timeout=timeout,
                deadline=self.deadline,
                transaction=self.lock.id if self.lock else None,
                allow_fault_absent=True,
                **({"marker_size_fn": marker_size_fn} if marker_size_fn is not None else {}),
            )
        else:
            execution = execute_steps(
                self.control,
                plan["requests"],
                protocol=plan.get("protocol"),
                phase="candidate",
                marker=plan.get("marker") if plan.get("outcome") == "command_injection_marker" else None,
                exit_timeout=timeout,
                deadline=self.deadline,
                allow_fatal_exit=(not control_only and plan.get("outcome") == "fatal_exit"),
                post_response_exit_timeout=min(timeout, 1.0),
                **({"marker_size_fn": marker_size_fn} if marker_size_fn is not None else {}),
            )
        results = (
            execution["requests"]
            if isinstance(execution.get("requests"), list)
            else execution.get("results", [])
        )
        return execution, results

    def patch_site_hit_probe(self, edit: dict, directory: Path) -> dict:
        """Replay the confirmed plan through 3 layered pass-through probes for *edit*."""
        if self.control is None:
            raise RepairError("preparation_failed", "No live firmware session")
        directory.mkdir(parents=True, exist_ok=True)
        probe_registration = getattr(self, "_test_patch_site_record", None)
        if probe_registration is None:
            with self.architecture_backend.analyze_elf(self.baseline_bytes) as analysis:
                try:
                    site_record = analysis.indirect_call_at(int(edit["site"]))
                except ValueError as exc:
                    raise RepairError(
                        "preparation_failed",
                        f"Patch-site diagnostic cannot register site: {exc}",
                    ) from exc
        else:
            site_record = probe_registration
        arch_name = getattr(getattr(self, "architecture_backend", None), "name", "mips32be")
        payload = {**edit, "_baseline_path": str(self.baseline_bytes)}
        proposal = build_patch_site_hit_proposal(payload, architecture=arch_name)
        save_json(directory / "proposal.json", proposal)
        build_fn = self._loop_attr("build_candidate", build_candidate) if hasattr(self, "_loop_attr") else build_candidate
        built = build_fn(self.baseline_bytes, proposal["edits"], directory / "build", deadline=self.deadline)
        save_json(directory / "patch-record.json", built["record"])
        audit_path = directory / "probe-audit.jsonl"
        marker_site = int(edit["site"])
        primary_error: Exception | None = None
        marker_observation: dict | None = None
        try:
            layers = []
            for number, layer in enumerate(PATCH_PROBE_LAYERS, start=1):
                layer_dir = directory / f"layer-{number:02d}-{layer}"
                layer_dir.mkdir(parents=True, exist_ok=True)
                self._clear_patch_site_marker(marker_site)
                if layer == "redirect_passthrough":
                    trampoline = self._redirect_passthrough_trampoline(
                        site_record,
                        int(built["record"]["implants"][0]["vaddr"]),
                    )
                    layer_built = build_fn(
                        self.baseline_bytes,
                        proposal["edits"],
                        layer_dir / "build",
                        code_hex_by_site={marker_site: trampoline["code_hex"]},
                        deadline=self.deadline,
                    )
                    save_json(layer_dir / "trampoline.json", trampoline)
                    control_only = True
                    marker_found = False
                    runtime_argument_observation = None
                elif layer == "wrapper_passthrough":
                    layer_built = build_fn(
                        self.baseline_bytes,
                        [{**proposal["edits"][0], "source": "int repair_entry(void) { return 0; }"}],
                        layer_dir / "build",
                        deadline=self.deadline,
                    )
                    control_only = True
                    marker_found = False
                    runtime_argument_observation = None
                else:
                    layer_built = built
                    control_only = False
                    runtime_argument_observation = None
                self.deploy_verified_target(
                    layer_built["candidate"],
                    layer_built["record"]["candidate_sha256"],
                    phase="deploy_probe_layer",
                    layer=layer,
                    audit_path=audit_path,
                )
                execution, execution_results = self._execute_patch_probe_plan(
                    layer_dir, control_only=control_only
                )
                save_json(layer_dir / "replay.json", execution)
                if layer == "marker_wrapper":
                    marker_observation = self._find_patch_site_hit(edit["site"])
                    marker_found = marker_observation["found"]
                    runtime_argument_observation = marker_observation.get("runtime_argument_observation")
                control_status = self._patch_probe_control_status(execution_results)
                layer_record = {
                    "layer": layer,
                    "candidate_sha256": layer_built["record"]["candidate_sha256"],
                    "control_status": control_status,
                    "marker_found": marker_found,
                    "failed_steps": [
                        {"id": i.get("id"), "reason": i.get("reason"), "status": i.get("status")}
                        for i in execution_results
                        if isinstance(i, dict) and i.get("status") not in {"ok", "fault_confirmed"}
                    ],
                    **({"runtime_argument_observation": runtime_argument_observation} if runtime_argument_observation is not None else {}),
                }
                save_json(layer_dir / "record.json", layer_record)
                layers.append(layer_record)
                if control_status != "ok":
                    break
            save_json(directory / "layers.json", layers)
            execution = json.loads(
                (directory / f"layer-{len(layers):02d}-{layers[-1]['layer']}" / "replay.json").read_text(encoding="utf-8")
            )
            execution_results = (
                execution["requests"]
                if isinstance(execution.get("requests"), list)
                else execution.get("results", [])
            )
            execution_passed = execution.get("confirmed") if "confirmed" in execution else execution.get("passed")
            stable_identity = execution.get("stable_identity")
            observation = marker_observation if marker_observation is not None else self._find_patch_site_hit(edit["site"])
            final_step = next(reversed([i for i in self.plan.get("requests", []) if isinstance(i, dict)]), None)
            last_result = next(reversed([i for i in execution_results if isinstance(i, dict)]), None)
            reached_final_step = (
                isinstance(final_step, dict)
                and isinstance(last_result, dict)
                and last_result.get("id") == final_step.get("id")
            )
            trigger_confirmed = bool(
                reached_final_step
                and isinstance(last_result, dict)
                and last_result.get("status") in {"ok", "fault_confirmed"}
                and (final_step.get("expect") != "fatal_exit" or last_result.get("status") == "fault_confirmed")
            )
            control_layer_ok = bool(layers and layers[-1].get("control_status") == "ok")
            observation.update(
                site=edit["site"],
                site_hex=f"0x{edit['site']:08x}",
                candidate_sha256=built["record"]["candidate_sha256"],
                probe_lineage={
                    "baseline_sha256": sha(self.baseline_bytes),
                    "site_bytes_sha256": hashlib.sha256(bytes.fromhex(edit["expected_hex"])).hexdigest(),
                    "sequence": site_record.get("sequence"),
                    "original_target": site_record.get("target", site_record.get("got_value")),
                    **({"probe_code_sha256": hashlib.sha256(bytes.fromhex(built["record"]["implants"][0]["hex"])).hexdigest()} if built["record"]["implants"][0].get("hex") else {}),
                    "software_version": __version__,
                    "runtime_identity": self._probe_runtime_identity(),
                },
                layers=layers,
                outcome=(
                    "hit"
                    if observation["found"]
                    else "not_observed"
                    if (reached_final_step and trigger_confirmed and control_layer_ok)
                    else "inconclusive"
                ),
                failure_kind=(
                    None
                    if observation["found"] or (reached_final_step and trigger_confirmed and control_layer_ok)
                    else "scenario_trigger_not_confirmed"
                ),
                failed_steps=[
                    {"id": i.get("id"), "reason": i.get("reason"), "status": i.get("status")}
                    for i in execution_results
                    if isinstance(i, dict) and i.get("status") not in {"ok", "fault_confirmed"}
                ],
                execution_passed=execution_passed,
                stable_identity=stable_identity,
            )
            return self._refine_patch_probe_observation(observation)
        except Exception as exc:  # Preserve primary error while always rolling back to baseline.
            primary_error = exc
            raise
        finally:
            unexpected_marker = (
                self._find_patch_site_hit(marker_site)
                if primary_error is not None or marker_observation is None
                else {"found": False}
            )
            if unexpected_marker.get("found"):
                clock = self._loop_attr("time", time) if hasattr(self, "_loop_attr") else time
                append_deployment_audit(audit_path, {
                    "time": clock.time(),
                    "event": "unexpected_marker_found_during_rollback",
                    **unexpected_marker,
                })
            self.restore_baseline_preserving_primary(audit_path, primary_error)
