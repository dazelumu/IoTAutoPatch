"""Multi-turn autonomous repair agent with sliding-window working memory.

Replaces rigid single-turn state-machine prompts with an open-ended ReAct /
tool-calling loop where the model keeps full causal memory across turns,
reasons explicitly over decompiled control/data flow and verification
counterexamples, and freely chooses which deterministic controller tool to run.
"""
from __future__ import annotations

from collections.abc import Callable
import copy
import json
from pathlib import Path
from typing import Any

from ..errors import RepairError

_BULKY_KEYS = frozenset({
    "pseudo_c",
    "pseudo_lines",
    "blocks",
    "edges",
    "cases",
    "instructions",
    "raw_body",
    "body_preview",
})


def _compact_value(value: Any, *, depth: int = 0) -> Any:
    """Fold bulky historical tool payloads while keeping addresses, IDs, and verdicts."""
    if depth >= 3:
        if isinstance(value, (dict, list)):
            return f"<{type(value).__name__}:{len(value)}>"
        return value
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key in _BULKY_KEYS:
                size = len(item) if isinstance(item, (str, list, dict)) else 1
                out[key] = f"<compacted:{size}>"
            else:
                out[key] = _compact_value(item, depth=depth + 1)
        return out
    if isinstance(value, list):
        if len(value) > 6:
            return [_compact_value(item, depth=depth + 1) for item in value[:4]] + [
                f"<compacted_more:{len(value) - 4}>"
            ]
        return [_compact_value(item, depth=depth + 1) for item in value]
    if isinstance(value, str) and len(value) > 240:
        return value[:200] + f"...<+{len(value) - 200} chars>"
    return value


def parse_agent_tool_calls(raw: Any) -> list[dict[str, Any]]:
    """Normalize an assistant reply or native multi-tool-call dict into a list of actions."""
    if isinstance(raw, dict) and isinstance(raw.get("tool_calls"), list) and raw["tool_calls"]:
        thought = str(raw.get("thought") or raw.get("content") or "")
        actions: list[dict[str, Any]] = []
        for idx, call in enumerate(raw["tool_calls"]):
            func = call.get("function") if isinstance(call, dict) else None
            if not (isinstance(func, dict) and isinstance(func.get("name"), str) and func["name"]):
                continue
            raw_args = func.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                except ValueError as exc:
                    raise RepairError("model_output_invalid", f"Invalid tool_call arguments JSON: {exc}") from exc
            elif isinstance(raw_args, dict):
                parsed_args = raw_args
            else:
                raise RepairError("model_output_invalid", "tool_call arguments must be JSON object")
            actions.append({
                "id": str(call.get("id") or f"call_{idx + 1}"),
                "thought": thought if idx == 0 else "",
                "tool": str(func["name"]),
                "args": parsed_args,
            })
        if not actions:
            raise RepairError("model_output_invalid", "tool_calls contained no valid function invocation")
        return actions
    if isinstance(raw, dict) and isinstance(raw.get("tool"), str) and raw["tool"]:
        args = raw.get("args", {})
        if not isinstance(args, dict):
            raise RepairError("model_output_invalid", "Agent action 'args' must be an object")
        return [{
            "id": str(raw.get("id") or "call_json"),
            "thought": str(raw.get("thought") or ""),
            "tool": str(raw["tool"]),
            "args": args,
        }]
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            if len(lines) >= 3 and lines[-1].strip().startswith("```"):
                text = "\n".join(lines[1:-1]).strip()
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise RepairError("model_output_invalid", f"Agent output is not valid JSON: {exc}") from exc
        return parse_agent_tool_calls(data)
    raise RepairError("model_output_invalid", "Agent action requires a non-empty 'tool' field")


def parse_agent_tool_call(raw: Any) -> dict[str, Any]:
    """Normalize an assistant reply into the first ``{thought, tool, args}`` dict."""
    action = parse_agent_tool_calls(raw)[0]
    return {"thought": action["thought"], "tool": action["tool"], "args": action["args"]}


class WorkingMemory:
    """Sliding-window multi-turn conversation memory for autonomous repair agents."""

    def __init__(self, *, window_turns: int = 8) -> None:
        """Initialize empty turn memory keeping ``window_turns`` recent turns verbatim."""
        self.window_turns = max(1, int(window_turns))
        self.turns: list[dict[str, Any]] = []
        self.compacted_turns = 0

    def append(
        self,
        *,
        step: int,
        thought: str,
        tool: str,
        args: dict[str, Any],
        result: dict[str, Any],
        call_id: str | None = None,
        batch_id: int | None = None,
    ) -> None:
        """Record one completed assistant tool invocation and its controller observation."""
        self.turns.append({
            "step": step,
            "thought": thought,
            "tool": tool,
            "args": copy.deepcopy(args),
            "result": copy.deepcopy(result),
            "call_id": call_id or f"call_{step}",
            "batch_id": batch_id,
        })

    def build_messages(
        self,
        *,
        initial_context: dict[str, Any],
        tool_specs: list[dict[str, Any]],
        rules_summary: list[dict[str, Any]] | None = None,
        native_tools: bool = False,
    ) -> list[dict[str, Any]]:
        """Render multi-turn OpenAI chat messages with older bulky payloads compacted."""
        bootstrap: dict[str, Any] = {
            "task": (
                "Autonomously investigate this firmware vulnerability, identify ALL reachable "
                "trigger paths and hazard sinks under the endpoint, commit causal root-cause "
                "attribution, synthesize a minimal Checked-C safe patch (using primitives or "
                "custom freestanding C), pass all 3D reliability checks (symbolic_diff, "
                "klaus_fuzz, equivalence_matrix), and call commit_final_verification."
            ),
            "context": initial_context,
            "tools": tool_specs,
        }
        if rules_summary:
            bootstrap["managed_rules_index"] = rules_summary
        messages: list[dict[str, Any]] = [
            {"role": "user", "content": json.dumps(bootstrap, ensure_ascii=False)}
        ]
        cutoff = max(0, len(self.turns) - self.window_turns)
        self.compacted_turns = cutoff
        if not native_tools:
            for idx, turn in enumerate(self.turns):
                compacted = idx < cutoff
                assistant_obj = {
                    "thought": turn["thought"] if not compacted else turn["thought"][:180],
                    "tool": turn["tool"],
                    "args": _compact_value(turn["args"]) if compacted else turn["args"],
                }
                obs_payload = _compact_value(turn["result"]) if compacted else turn["result"]
                messages.append({"role": "assistant", "content": json.dumps(assistant_obj, ensure_ascii=False)})
                messages.append({
                    "role": "user",
                    "content": json.dumps({
                        "step": turn["step"],
                        "tool": turn["tool"],
                        "compacted": compacted,
                        "observation": obs_payload,
                    }, ensure_ascii=False),
                })
            return messages

        idx = 0
        total = len(self.turns)
        while idx < total:
            first = self.turns[idx]
            group = [first]
            batch_id = first.get("batch_id")
            if batch_id is not None:
                while idx + len(group) < total and self.turns[idx + len(group)].get("batch_id") == batch_id:
                    group.append(self.turns[idx + len(group)])
            tool_calls_payload: list[dict[str, Any]] = []
            tool_messages: list[dict[str, Any]] = []
            thought_text = ""
            for offset, turn in enumerate(group):
                pos = idx + offset
                compacted = pos < cutoff
                if not thought_text and turn["thought"]:
                    thought_text = turn["thought"] if not compacted else turn["thought"][:180]
                cid = str(turn.get("call_id") or f"call_{turn['step']}")
                args_obj = _compact_value(turn["args"]) if compacted else turn["args"]
                obs_payload = _compact_value(turn["result"]) if compacted else turn["result"]
                tool_calls_payload.append({
                    "id": cid,
                    "type": "function",
                    "function": {
                        "name": turn["tool"],
                        "arguments": json.dumps(args_obj, ensure_ascii=False),
                    },
                })
                tool_messages.append({
                    "role": "tool",
                    "tool_call_id": cid,
                    "content": json.dumps({
                        "step": turn["step"],
                        "tool": turn["tool"],
                        "compacted": compacted,
                        "observation": obs_payload,
                    }, ensure_ascii=False),
                })
            messages.append({
                "role": "assistant",
                "content": thought_text,
                "tool_calls": tool_calls_payload,
            })
            messages.extend(tool_messages)
            idx += len(group)
        return messages


class AutonomousRepairAgent:
    """Free tool-calling multi-turn repair agent running over a deterministic ToolBox."""

    def __init__(self, *, max_steps: int = 32, window_turns: int = 8) -> None:
        """Configure step budget and sliding-window memory retention."""
        self.max_steps = max(1, int(max_steps))
        self.memory = WorkingMemory(window_turns=window_turns)

    def run(
        self,
        *,
        initial_context: dict[str, Any],
        tool_specs: list[dict[str, Any]],
        dispatch_fn: Callable[[str, dict[str, Any]], dict[str, Any]],
        chat_fn: Callable[[int, list[dict[str, Any]]], Any],
        rules_summary: list[dict[str, Any]] | None = None,
        seal_tools: frozenset[str] = frozenset({"commit_final_verification", "submit_for_final_verdict"}),
        native_tools: bool = False,
    ) -> dict[str, Any]:
        """Run the multi-turn ReAct tool-calling loop until sealed or budget exhausted."""
        sealed = False
        parse_errors = 0
        steps_executed = 0
        batch_counter = 0

        while steps_executed < self.max_steps and not sealed:
            batch_counter += 1
            next_step = steps_executed + 1
            messages = self.memory.build_messages(
                initial_context=initial_context,
                tool_specs=tool_specs,
                rules_summary=rules_summary,
                native_tools=native_tools,
            )
            raw_reply = chat_fn(next_step, messages)
            try:
                actions = parse_agent_tool_calls(raw_reply)
            except RepairError as exc:
                parse_errors += 1
                steps_executed += 1
                self.memory.append(
                    step=steps_executed,
                    thought="parse_error",
                    tool="invalid_json",
                    args={},
                    result={"ok": False, "error": str(exc)},
                    call_id=f"call_err_{steps_executed}",
                    batch_id=batch_counter,
                )
                if parse_errors >= 3:
                    raise
                continue
            parse_errors = 0
            for action in actions:
                if steps_executed >= self.max_steps:
                    break
                steps_executed += 1
                result = dispatch_fn(action["tool"], action["args"])
                self.memory.append(
                    step=steps_executed,
                    thought=action["thought"],
                    tool=action["tool"],
                    args=action["args"],
                    result=result,
                    call_id=action.get("id") or f"call_{steps_executed}",
                    batch_id=batch_counter,
                )
                if action["tool"] in seal_tools and result.get("ok"):
                    sealed = True
                    break

        return {
            "sealed": sealed,
            "steps_executed": steps_executed,
            "compacted_turns": self.memory.compacted_turns,
            "turns_recorded": len(self.memory.turns),
        }
