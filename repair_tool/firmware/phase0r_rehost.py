"""Validate guest init hooks, boot disposable trials and seal an unbooted baseline."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from ..credentials import redact
from ..errors import RepairError
from ..paths import resolve_under
from ..storage import save_json, sha
from .runtime_observations import ReadinessSpec
from .runtimes.firmae_authoritative import (
    FirmAECaseConfig, MountBackend, SandboxImageManager, write_guest_text,
)
from .verification_records import VerificationRecord

_POST = "firmadyne/postFixInit.sh"
_FIXES = "firmadyne/agent_fixes.sh"
ALLOWED_REHOST_HOOK_PATHS = frozenset({_POST, _FIXES})
MAX_REHOST_HOOK_BYTES = 16384
MAX_PHASE0R_ROUNDS = 5


@dataclass(frozen=True, slots=True)
class RehostHookEdit(VerificationRecord):
    """Complete replacement text for one allowlisted guest init hook."""

    path: str
    content: str

    def __post_init__(self) -> None:
        if type(self.path) is not str or self.path not in ALLOWED_REHOST_HOOK_PATHS:
            raise ValueError("Hook path is not allowlisted")
        if (type(self.content) is not str or not self.content.strip() or "\0" in self.content
                or len(self.content.encode("utf-8")) > MAX_REHOST_HOOK_BYTES):
            raise ValueError("Invalid or oversized hook content")


@dataclass(frozen=True, slots=True)
class RehostRepairResult(VerificationRecord):
    """Provenance of the original disk, verified guest target and clean sealed disk."""

    attempted: bool
    succeeded: bool
    rounds_used: int
    original_image_sha256: str
    sealed_image_path: str | None
    sealed_image_sha256: str | None
    target_sha256: str
    applied_hooks: tuple[str, ...]
    reason: str

    def __post_init__(self) -> None:
        self._strings("applied_hooks")


_Edit = RehostHookEdit | Mapping[str, str]
_Editor = Callable[[Path, Sequence[RehostHookEdit], str], tuple[str, str]]
_MUTATION = re.compile(
    r">|\b(?:mv|cp|rm|rmdir|dd|chmod|chown|chgrp|ln|install|tee|truncate|touch|"
    r"mkdir|unlink|patch|mount)\b|\bsed\b.*?\s-(?:\w*i|\-in-place)"
)
_SYSTEM = re.compile(
    r"(?:^|[\s=<>:(])/?(?:bin|sbin|usr|lib\d*|etc|opt|"
    r"(?:(?:var|home|srv)/)?(?:www(?:\.\w+)?|wwwroot|htdocs|web|webroot|cgi-bin))(?:/|\s|$)"
)


def _check_syntax(content: str) -> None:
    try:
        check = subprocess.run(["sh", "-n"], input=content.encode(), capture_output=True,
                               timeout=5, env={"PATH": os.defpath})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Unable to check hook syntax") from exc
    if check.returncode:
        raise ValueError("Invalid shell syntax in rehost hook")


def validate_rehost_hook_edits(
    edits: Sequence[_Edit], *, target_rel: str,
) -> tuple[RehostHookEdit, ...]:
    """Check syntax and conservatively reject apparent target or system writes."""
    if not isinstance(edits, Sequence) or not isinstance(target_rel, str):
        raise ValueError("Expected hook edits and a guest target path")
    target = target_rel.lstrip("/")
    if (not target or any(part in ("", ".", "..") for part in target.split("/"))
            or target in ALLOWED_REHOST_HOOK_PATHS):
        raise ValueError("Invalid rehost target")
    basename = re.compile(r"(?<![\w.-])" + re.escape(Path(target).name) + r"(?![\w.-])")
    checked = {}
    for entry in edits:
        edit = entry if type(entry) is RehostHookEdit else RehostHookEdit.from_dict(entry)
        if edit.path in checked:
            raise ValueError("Duplicate rehost hook path")
        _check_syntax(edit.content)
        # Normalize simple shell quoting and continuations. This is a static guard,
        # so trial acceptance still requires independent live digest evidence.
        text = re.sub(r"""\\\n|['"\\]""", "", edit.content)
        text = re.sub(r"/(?:\.?/)+", "/", text)
        if target in edit.content or target in text:
            raise ValueError("Rehost hook mentions the target path")
        sensitive_context = False
        for command in re.split(r"[;\n]", text):
            # Ignore the path of the command itself and discarded output.
            command = re.sub(r"^\s*/(?:usr/)?s?bin/([\w.-]+)(?=\s|$)", r"\1", command)
            command = re.sub(r"\d*>>?\s*/dev/null(?=\s|$)|\d*>&\d+", "", command)
            protected = basename.search(command) or _SYSTEM.search(command) or "../" in command
            if protected and re.search(r"\bcd\s|\b(?!PATH=)\w+=", command):
                sensitive_context = True
            if _MUTATION.search(command) and (protected or sensitive_context):
                raise ValueError("Unsafe system or target mutation in rehost hook")
        checked[edit.path] = edit
    if not checked:
        raise ValueError("Expected at least one rehost hook")
    return tuple(checked.values())


def _with_agent_fixes(post: Path) -> str:
    if post.exists() and (not post.is_file() or post.stat().st_nlink != 1):
        raise ValueError("Unsafe postFixInit file")
    text = post.read_bytes().decode() if post.exists() else "#!/bin/sh\n"
    invocation = (r"(?m)^[ \t]*(?:(?:/(?:bin|firmadyne)/)?sh[ \t]+)?"
                  r"/firmadyne/agent_fixes\.sh[ \t]*(?:#.*)?$")
    # Insert before a conventional script terminator, preserving the existing text.
    end = re.search(r"(?m)^exit(?:[ \t]+\d+)?[ \t]*(?:#.*)?$", text)
    offset = end.start() if end else len(text)
    if not re.search(invocation, text[:offset]):
        head = text[:offset]
        if head and not head.endswith("\n"):
            head += "\n"
        text = head + "/bin/sh /firmadyne/agent_fixes.sh\n" + text[offset:]
    _check_syntax(text)
    return text


def _edit_mounted_image(
    manager: SandboxImageManager, staged: Path, hooks: Sequence[RehostHookEdit], target: str,
) -> tuple[str, str]:
    contents = {edit.path: edit.content for edit in hooks}
    with manager._mount(staged, read_only=False) as root:
        before = manager.guest_digest(root, target)
        if _FIXES in contents and _POST not in contents:
            contents[_POST] = _with_agent_fixes(resolve_under(root, _POST))
        for relative, content in contents.items():
            path = resolve_under(root, relative)
            write_guest_text(path, content, use_sudo=manager.needs_sudo)
            if manager.needs_sudo and path.stat().st_uid != os.geteuid():
                subprocess.run(["sudo", "-n", "chmod", "0755", "--", str(path)], check=True, timeout=10)
            else:
                path.chmod(0o755)
    with manager._mount(staged, read_only=True) as root:
        after = manager.guest_digest(root, target)
        for relative, content in contents.items():
            if manager.guest_digest(root, relative) != hashlib.sha256(content.encode()).hexdigest():
                raise ValueError("Rehost hook digest mismatch")
    return before, after


def seal_prepared_baseline_image(
    source_image: Path, dest_image: Path, *, target_rel: str, hooks: Sequence[RehostHookEdit],
    config: FirmAECaseConfig, sandbox_dir: Path, mount_backend: MountBackend = "auto",
    image_editor: _Editor | None = None,
) -> tuple[str, str, str]:
    """Publish a new read-only raw disk after offline edits and target verification."""
    hooks = validate_rehost_hook_edits(hooks, target_rel=target_rel)
    if source_image.is_symlink() or not source_image.is_file() or config.image_source == "tarball":
        raise ValueError("Phase 0R requires a regular raw image")
    original = sha(source_image)
    sandbox_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest_image.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=sandbox_dir) as directory:
        staged = Path(directory) / "staged.raw"
        shutil.copyfile(source_image, staged)
        if sha(staged) != original:
            raise ValueError("Source image changed during staging")
        if image_editor is not None:
            before, after = image_editor(staged, hooks, target_rel)
        else:
            # Never recursively clean a mount tree if unmounting fails.
            mounts = Path(directory).with_suffix(".mounts")
            manager = SandboxImageManager(config, mounts, mount_backend=mount_backend)
            try:
                before, after = _edit_mounted_image(manager, staged, hooks, target_rel)
            finally:
                mounts.rmdir()
        if not before or before != after:
            raise ValueError("Target SHA-256 changed during sealing")
        if staged.is_symlink() or not staged.is_file() or staged.stat().st_nlink != 1:
            raise ValueError("Invalid staged raw image")
        if sha(source_image) != original:
            raise ValueError("Source image changed during sealing")
        staged.chmod(0o400)
        sealed = sha(staged)
        # Atomic no-clobber publication also protects an existing baseline or source.
        os.link(staged, dest_image)
    return original, sealed, before


def boot_failure_diagnostics(session: Any, error: Exception) -> dict[str, str]:
    """Capture a bounded log tail before session cleanup removes its sandbox."""
    log = getattr(session, "serial_log", None)
    tail = ""
    if isinstance(log, (str, os.PathLike)) and log:
        try:
            with Path(log).open("rb") as stream:
                stream.seek(max(0, os.fstat(stream.fileno()).st_size - 2048))
                tail = stream.read(2048).decode(errors="replace")
        except OSError:
            pass
    return {"error": redact(f"{type(error).__name__}: {error}"[:400]), "serial_tail": redact(tail)}


_FAILURES = (ValueError, OSError, RuntimeError, RepairError, subprocess.SubprocessError)


def _boot_trial(session: Any, readiness: ReadinessSpec, target: str,
                digest: str, process_name: str | None) -> dict[str, str] | None:
    try:
        session.start(wait_ready=False)
        if session.wait_for_ready(readiness) is False:
            raise TimeoutError("Trial readiness failed")
        if session.verify_live_target_digest(target, digest) is not True:
            raise RuntimeError("Live target digest mismatch")
        live = session.check_service_alive(readiness=readiness, process_name=process_name)
        if not (live.available and live.probe_healthy() and live.service_alive_after
                and not live.serial_crash_signals):
            raise RuntimeError(f"Service liveness failed, signals={live.serial_crash_signals}")
        return None
    except _FAILURES as exc:
        return boot_failure_diagnostics(session, exc)
    finally:
        try:
            if hasattr(session, "stop"):
                session.stop()
        finally:
            if hasattr(session, "close"):
                session.close()


def run_phase0r_rehost_repair(
    *, config: FirmAECaseConfig, target_rel: str, readiness: ReadinessSpec, work_dir: Path,
    propose_hooks_fn: Callable[[Mapping[str, Any]], Sequence[_Edit] | None],
    session_factory: Callable[[FirmAECaseConfig, Path], Any],
    initial_diagnostics: Mapping[str, Any] | None = None, process_name: str | None = None,
    max_rounds: int = 3, mount_backend: MountBackend = "auto", image_editor: _Editor | None = None,
) -> RehostRepairResult:
    """Try bounded environment-only repairs and reseal the winner from the original."""
    if type(max_rounds) is not int or not 1 <= max_rounds <= MAX_PHASE0R_ROUNDS:
        raise ValueError("Invalid Phase 0R max_rounds")
    work_dir = work_dir.resolve()
    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    report = work_dir / "phase0r_result.json"
    if report == config.image_path.resolve():
        raise ValueError("Phase 0R report would overwrite the original image")
    original = sha(config.image_path)
    final = work_dir / "sealed_baseline.raw"
    diagnostics = dict(initial_diagnostics or {})
    target_sha = ""

    def finish(reason: str, sealed: str | None = None) -> RehostRepairResult:
        applied = {edit.path for edit in hooks} if sealed else set()
        if _FIXES in applied:
            # The mounted editor also installs the invocation in postFixInit.
            applied.add(_POST)
        result = RehostRepairResult(
            attempted=True, succeeded=sealed is not None, rounds_used=round_idx,
            original_image_sha256=original, sealed_image_path=str(final) if sealed else None,
            sealed_image_sha256=sealed, target_sha256=target_sha,
            applied_hooks=tuple(sorted(applied)), reason=reason,
        )
        save_json(report, result.to_dict())
        report.chmod(0o444)
        return result

    def seal(destination: Path, sandbox: Path) -> tuple[str, str, str]:
        return seal_prepared_baseline_image(
            config.image_path, destination, target_rel=target_rel, hooks=hooks, config=config,
            sandbox_dir=sandbox, mount_backend=mount_backend, image_editor=image_editor,
        )

    for round_idx in range(1, max_rounds + 1):
        trial_dir = work_dir / f"trial_round_{round_idx}"
        disk = trial_dir / "trial.raw"
        try:
            proposal = propose_hooks_fn(diagnostics)
            if not proposal:
                return finish("No rehost hooks proposed")
            hooks = validate_rehost_hook_edits(proposal, target_rel=target_rel)
            trial_dir.mkdir(mode=0o700)
            try:
                source, _, target_sha = seal(disk, trial_dir / "staging")
                if source != original:
                    return finish("Original image changed before trial")
                trial = replace(config, image_path=disk, image_source="raw_base")
                failure = _boot_trial(session_factory(trial, trial_dir / "session"), readiness,
                                      target_rel, target_sha, process_name)
            finally:
                disk.unlink(missing_ok=True)
            if failure is None:
                source, sealed, target = seal(final, work_dir / "staging")
                if source != original or target != target_sha:
                    final.unlink()
                    return finish("Final source or target digest differs from trial")
                return finish("Trial passed and clean baseline sealed", sealed)
            diagnostics = failure
        except _FAILURES as exc:
            diagnostics = boot_failure_diagnostics(None, exc)
        diagnostics["round"] = round_idx
    return finish(diagnostics["error"])
