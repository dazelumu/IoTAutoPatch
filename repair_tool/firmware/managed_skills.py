"""Managed Rules and Checked-C derived Expert Skills registry (Design-1).

The 9 packaged ``SKILL.md`` playbooks under ``repair_tool/firmware/skills/``
are the single source of truth for built-in rules (no duplicated Python
definitions). Causal root-cause attribution lives exclusively in
``cve_attribution.py``.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..errors import RepairError
from .patch_primitives import PATCH_PRIMITIVE_KINDS

MANAGED_SKILL_SCHEMA = "managed-skill-v1"
VALID_SITE_POLICIES = frozenset({"dominator_or_full_cutset", "sink_local", "entry_gate"})
VALID_SKILL_LAYERS = frozenset({"L1_discovery", "L2_remediation", "L3_verification"})
PACKAGED_SKILLS_DIR = Path(__file__).resolve().parent / "skills"

_TOOL_NAME_CANONICAL = {
    "analyze_endpoint_impact_scope": "analyze_cfg_and_paths",
}


@dataclass(frozen=True)
class ExpertSkill:
    """Dual-mode CWE repair rule derived from Checked-C and root-cause patterns."""

    skill_id: str
    title: str
    applicable_cwes: tuple[str, ...]
    root_cause_pattern: str
    checked_c_invariant: dict[str, str]
    mandatory_tools: tuple[str, ...]
    site_selection_policy: str
    allowed_primitives: tuple[str, ...]
    forbid_const_return_on_live_value: bool
    required_verifiers: tuple[str, ...]
    guidance: str
    layer: str = "L2_remediation"
    playbook_markdown: str = ""

    def payload(self) -> dict[str, Any]:
        """Serialize the full skill specification for inspection or JSON export."""
        return {
            "schema": MANAGED_SKILL_SCHEMA,
            "skill_id": self.skill_id,
            "layer": self.layer,
            "title": self.title,
            "applicable_cwes": list(self.applicable_cwes),
            "root_cause_pattern": self.root_cause_pattern,
            "checked_c_invariant": dict(self.checked_c_invariant),
            "mandatory_tools": list(self.mandatory_tools),
            "site_selection_policy": self.site_selection_policy,
            "allowed_primitives": list(self.allowed_primitives),
            "forbid_const_return_on_live_value": self.forbid_const_return_on_live_value,
            "required_verifiers": list(self.required_verifiers),
            "guidance": self.guidance,
            "playbook_markdown": self.playbook_markdown,
        }

    def prompt_directive(self) -> dict[str, Any]:
        """Return a compact directive block suitable for LLM planner prompts."""
        directive: dict[str, Any] = {
            "skill_id": self.skill_id,
            "layer": self.layer,
            "title": self.title,
            "applicable_cwes": list(self.applicable_cwes),
            "checked_c_invariant": dict(self.checked_c_invariant),
            "mandatory_tools": list(self.mandatory_tools),
            "site_selection_policy": self.site_selection_policy,
            "allowed_primitives": list(self.allowed_primitives),
            "required_verifiers": list(self.required_verifiers),
            "guidance": self.guidance,
        }
        if self.playbook_markdown:
            directive["playbook"] = self.playbook_markdown
        return directive


def validate_skill_spec(spec: dict[str, Any]) -> ExpertSkill:
    """Validate and convert a raw YAML/JSON dictionary into an ExpertSkill."""
    if not isinstance(spec, dict):
        raise RepairError("model_output_invalid", "Skill spec must be a mapping")
    required = {
        "skill_id", "title", "applicable_cwes", "root_cause_pattern",
        "checked_c_invariant", "mandatory_tools", "site_selection_policy",
        "allowed_primitives", "guidance",
    }
    missing = sorted(required - set(spec))
    if missing:
        raise RepairError("preparation_failed", f"Skill spec missing fields: {missing}")
    policy = spec["site_selection_policy"]
    if policy not in VALID_SITE_POLICIES:
        raise RepairError("preparation_failed", f"Unsupported site_selection_policy: {policy!r}")
    primitives = tuple(str(item) for item in spec["allowed_primitives"])
    bad_prims = [item for item in primitives if item not in PATCH_PRIMITIVE_KINDS]
    if not primitives or bad_prims:
        raise RepairError(
            "preparation_failed",
            f"Skill {spec['skill_id']} has unsupported primitives: {bad_prims}",
        )
    cwes = tuple(str(item).upper() for item in spec["applicable_cwes"])
    if not cwes:
        raise RepairError("preparation_failed", f"Skill {spec['skill_id']} needs applicable_cwes")
    invariant = spec["checked_c_invariant"]
    if not isinstance(invariant, dict):
        raise RepairError("preparation_failed", "checked_c_invariant must be a mapping")
    required_verifiers = tuple(
        str(item) for item in spec.get(
            "required_verifiers",
            ("verify_symbolic_diff", "verify_klaus_guided_fuzz", "verify_equivalence_matrix"),
        )
    )
    layer = str(spec.get("layer", "L2_remediation"))
    if layer not in VALID_SKILL_LAYERS:
        raise RepairError("preparation_failed", f"Unsupported skill layer: {layer!r}")
    return ExpertSkill(
        skill_id=str(spec["skill_id"]),
        title=str(spec["title"]),
        applicable_cwes=cwes,
        root_cause_pattern=str(spec["root_cause_pattern"]),
        checked_c_invariant={str(k): str(v) for k, v in invariant.items()},
        mandatory_tools=tuple(str(item) for item in spec["mandatory_tools"]),
        site_selection_policy=str(policy),
        allowed_primitives=primitives,
        forbid_const_return_on_live_value=bool(spec.get("forbid_const_return_on_live_value", True)),
        required_verifiers=required_verifiers,
        guidance=str(spec["guidance"]),
        layer=layer,
        playbook_markdown=str(spec.get("playbook_markdown") or ""),
    )


def parse_skill_markdown(text: str) -> ExpertSkill:
    """Parse a YAML-frontmatter ``SKILL.md`` playbook into an ExpertSkill."""
    if not isinstance(text, str) or not text.startswith("---"):
        raise RepairError("preparation_failed", "SKILL.md must begin with YAML frontmatter '---'")
    parts = text.split("---", 2)
    if len(parts) < 3:
        raise RepairError("preparation_failed", "SKILL.md YAML frontmatter is missing closing '---'")
    try:
        spec = yaml.safe_load(parts[1])
    except yaml.YAMLError as exc:
        raise RepairError("preparation_failed", f"Invalid YAML frontmatter in SKILL.md: {exc}") from exc
    if not isinstance(spec, dict):
        raise RepairError("preparation_failed", "SKILL.md frontmatter must be a mapping")
    spec["playbook_markdown"] = parts[2].strip()
    return validate_skill_spec(spec)


def _overlay_skills_from_dir(registry: dict[str, ExpertSkill], directory: Path) -> None:
    """Load ``SKILL.md`` and ``*.yaml``/``*.yml`` skill cards recursively from ``directory``."""
    for path in sorted(directory.rglob("SKILL.md")):
        try:
            skill = parse_skill_markdown(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            raise RepairError("preparation_failed", f"Cannot read skill file {path}: {exc}") from exc
        registry[skill.skill_id] = skill
    for path in sorted(list(directory.rglob("*.yaml")) + list(directory.rglob("*.yml"))):
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise RepairError("preparation_failed", f"Cannot read skill file {path}: {exc}") from exc
        specs = loaded if isinstance(loaded, list) else [loaded]
        for spec in specs:
            skill = validate_skill_spec(spec)
            registry[skill.skill_id] = skill


def builtin_expert_skills() -> dict[str, ExpertSkill]:
    """Load the canonical built-in expert rules from packaged ``SKILL.md`` playbooks."""
    registry: dict[str, ExpertSkill] = {}
    if not PACKAGED_SKILLS_DIR.is_dir():
        raise RepairError("preparation_failed", f"Packaged skills directory missing: {PACKAGED_SKILLS_DIR}")
    _overlay_skills_from_dir(registry, PACKAGED_SKILLS_DIR)
    return registry


def load_skill_registry(
    custom_dir: str | Path | None = None,
    *,
    layer: str | None = None,
) -> dict[str, ExpertSkill]:
    """Load packaged ``SKILL.md`` playbooks and optional custom YAML/Markdown overlays."""
    registry = builtin_expert_skills()
    if custom_dir is not None:
        directory = Path(custom_dir)
        if not directory.is_dir():
            raise RepairError("preparation_failed", f"Custom skills directory not found: {directory}")
        _overlay_skills_from_dir(registry, directory)
    if layer is not None:
        if layer not in VALID_SKILL_LAYERS:
            raise RepairError("preparation_failed", f"Unsupported skill layer filter: {layer!r}")
        return {sid: skill for sid, skill in registry.items() if skill.layer == layer}
    return registry


def distill_skill_markdown(
    *,
    skill_id: str,
    title: str,
    layer: str,
    applicable_cwes: list[str],
    root_cause_pattern: str,
    allowed_primitives: list[str],
    lessons_learned: str,
    output_dir: str | Path,
) -> Path:
    """Persist a newly distilled ``SKILL.md`` playbook without modifying controller code."""
    if layer not in VALID_SKILL_LAYERS:
        raise RepairError("preparation_failed", f"Unsupported skill layer: {layer!r}")
    safe_id = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in skill_id.strip())
    if not safe_id:
        raise RepairError("preparation_failed", "skill_id must be non-empty")
    frontmatter = {
        "skill_id": safe_id,
        "layer": layer,
        "title": title,
        "applicable_cwes": [str(c).upper() for c in applicable_cwes],
        "root_cause_pattern": root_cause_pattern,
        "checked_c_invariant": {
            "pointer_model": "distilled_contract",
            "safety_predicate": "see playbook lessons below",
        },
        "mandatory_tools": ["analyze_cfg_and_paths", "inspect_site_contract"],
        "site_selection_policy": "dominator_or_full_cutset",
        "allowed_primitives": allowed_primitives,
        "forbid_const_return_on_live_value": True,
        "required_verifiers": [
            "verify_symbolic_diff",
            "verify_klaus_guided_fuzz",
            "verify_equivalence_matrix",
        ],
        "guidance": lessons_learned.strip().splitlines()[0] if lessons_learned.strip() else title,
    }
    text = (
        "---\n"
        + yaml.safe_dump(frontmatter, sort_keys=False, allow_unicode=True).strip()
        + "\n---\n"
        + f"# {title}\n\n"
        + lessons_learned.strip()
        + "\n"
    )
    parse_skill_markdown(text)
    target = Path(output_dir) / safe_id / "SKILL.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def match_skill_for_cwe(
    cwe_id: str,
    registry: dict[str, ExpertSkill],
    *,
    layer: str | None = "L2_remediation",
) -> ExpertSkill | None:
    """Resolve the first ExpertSkill matching a normalized CWE identifier and layer."""
    target = str(cwe_id or "").strip().upper()
    for skill in registry.values():
        if layer is not None and skill.layer != layer:
            continue
        if target in skill.applicable_cwes:
            return skill
    if layer is not None:
        return match_skill_for_cwe(cwe_id, registry, layer=None)
    return None


def consult_managed_rules(
    registry: dict[str, ExpertSkill],
    *,
    cwe_id: str | None = None,
    query: str | None = None,
) -> list[dict[str, Any]]:
    """Return matching human-authored Checked-C / CWE managed rules for agent consultation."""
    target_cwe = str(cwe_id or "").strip().upper()
    needle = str(query or "").strip().lower()
    matched: list[dict[str, Any]] = []
    for skill in registry.values():
        if target_cwe and target_cwe not in skill.applicable_cwes and "CWE-ALL" not in skill.applicable_cwes:
            continue
        if needle:
            haystack = " ".join([
                skill.skill_id,
                skill.title,
                skill.root_cause_pattern,
                skill.guidance,
                skill.playbook_markdown,
            ]).lower()
            if needle not in haystack:
                continue
        matched.append(skill.prompt_directive())
    return matched


def _canonical_tool(name: str) -> str:
    return _TOOL_NAME_CANONICAL.get(name, name)


def enforce_skill_contract(
    skill: ExpertSkill,
    *,
    completed_tools: set[str],
    edits: list[dict[str, Any]],
    site_contracts: dict[int, dict[str, Any]],
    cutset_plan: dict[str, Any] | None = None,
    strict_tool_order: bool = True,
) -> dict[str, Any]:
    """Verify mandatory tools, primitive safety, and cutset completeness under a Managed Rule."""
    violations: list[dict[str, Any]] = []
    if strict_tool_order:
        done = {_canonical_tool(t) for t in completed_tools}
        missing_tools = [tool for tool in skill.mandatory_tools if _canonical_tool(tool) not in done]
        if missing_tools:
            violations.append({
                "rule": "mandatory_tools_missing",
                "missing_tools": missing_tools,
                "message": f"Skill {skill.skill_id} requires running {missing_tools} before staging.",
            })

    edited_sites: set[int] = set()
    for idx, edit in enumerate(edits):
        site = edit.get("site")
        if isinstance(site, int):
            edited_sites.add(site)
        primitive = edit.get("primitive")
        prim_kind = primitive.get("kind") if isinstance(primitive, dict) else None
        if prim_kind is not None and prim_kind not in skill.allowed_primitives:
            violations.append({
                "rule": "disallowed_primitive",
                "edit_index": idx,
                "site": site,
                "primitive": prim_kind,
                "allowed_primitives": list(skill.allowed_primitives),
                "message": (
                    f"Primitive {prim_kind!r} is disallowed under {skill.skill_id}; "
                    f"allowed: {list(skill.allowed_primitives)}"
                ),
            })
        if skill.forbid_const_return_on_live_value and prim_kind == "const_return":
            contract = site_contracts.get(site, {}) if isinstance(site, int) else {}
            ret_usage = contract.get("return_value_usage") or {}
            if ret_usage.get("dead_on_fallthrough") is False:
                violations.append({
                    "rule": "const_return_on_live_value",
                    "edit_index": idx,
                    "site": site,
                    "message": (
                        f"Site {site:#x} has a live return value on fallthrough; "
                        "const_return is prohibited by skill contract."
                    ),
                })

    if skill.site_selection_policy == "dominator_or_full_cutset" and isinstance(cutset_plan, dict):
        required_sinks = [
            int(item["site"]) for item in cutset_plan.get("multi_sink_cutset", [])
            if isinstance(item, dict) and isinstance(item.get("site"), int)
        ]
        dominators = {
            int(item["site"]) for item in cutset_plan.get("common_dominator_candidates", [])
            if isinstance(item, dict) and isinstance(item.get("site"), int)
        }
        if len(required_sinks) > 1:
            covered_by_dominator = bool(edited_sites & dominators)
            uncovered = [s for s in required_sinks if s not in edited_sites]
            if not covered_by_dominator and uncovered:
                violations.append({
                    "rule": "incomplete_multi_sink_cutset",
                    "uncovered_sites": uncovered,
                    "dominator_candidates": sorted(dominators),
                    "message": (
                        f"Endpoint has {len(required_sinks)} reachable hazard sinks; "
                        f"patch a common dominator or cover remaining sites {[hex(s) for s in uncovered]}."
                    ),
                })

    return {"passed": not violations, "skill_id": skill.skill_id, "violations": violations}
