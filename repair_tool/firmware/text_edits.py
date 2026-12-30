"""Unique-match text edits shared by the controller and legacy patcher."""
from difflib import SequenceMatcher, unified_diff

from ..errors import RepairError


def changed_line_count(original, updated) -> tuple[int, int]:
    """Count deleted plus inserted lines and the number of deleted lines."""
    old, new = original.splitlines(keepends=True), updated.splitlines(keepends=True)
    matches = SequenceMatcher(None, old, new, autojunk=False).get_matching_blocks()
    retained = sum(block.size for block in matches)
    return len(old) + len(new) - 2 * retained, len(old) - retained


def replay_text_edits(original: str, edits: object) -> str:
    """Require each declared replacement to match exactly once, in order."""
    if not isinstance(edits, list) or not edits:
        raise RepairError("model_output_invalid", "Proposal must provide 1..8 non-empty edits")
    if len(edits) > 8:
        raise RepairError("model_output_invalid", "At most 8 edits allowed per proposal")
    updated = original
    for idx, item in enumerate(edits):
        if not isinstance(item, dict) or set(item) - {"old", "new", "reason"}:
            raise RepairError("model_output_invalid", f"Edit {idx + 1} has unsupported keys")
        old, new = item.get("old"), item.get("new")
        if not isinstance(old, str) or not old or not isinstance(new, str):
            raise RepairError("model_output_invalid", f"Edit {idx + 1} needs nonempty 'old' and str 'new'")
        count = updated.count(old)
        if count != 1:
            raise RepairError(
                "model_output_invalid",
                f"Edit {idx + 1} matched {count} times; 'old' must match exactly once")
        updated = updated.replace(old, new, 1)
    if updated == original:
        raise RepairError("model_output_invalid", "Proposed edits made no textual changes")
    return updated


def apply_text_edits(original: str, edits: object, *, max_changed_lines: int = 200,
                     enforce_line_limit: bool = True) -> str | tuple[str, tuple[str, ...]]:
    """Return legacy text in strict mode, or the edited text and advisory findings for V3."""
    updated = replay_text_edits(original, edits)
    if enforce_line_limit:
        # Preserve the legacy unified diff treatment of line endings and header lines.
        diff = unified_diff(original.splitlines(), updated.splitlines(), n=0, lineterm="")
        changed = sum(1 for line in diff if line.startswith(("+", "-"))
                      and not line.startswith(("+++", "---")))
        if changed > max_changed_lines:
            raise RepairError("model_output_invalid",
                              f"Changed line count {changed} exceeds limit {max_changed_lines}")
        return updated
    changed, _ = changed_line_count(original, updated)
    if changed > max_changed_lines:
        return updated, (f"Changed line count {changed} exceeds limit {max_changed_lines}",)
    return updated, ()
