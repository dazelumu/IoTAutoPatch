"""Summarize repair outcomes, paired comparisons and controlled verifier trials."""
from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from statistics import mean, median
from typing import Any

from .v3_verifier import CLOSED_FAIL_TAGS

_Rows = Sequence[Mapping[str, Any]]


def load_dataset_manifest(manifest_path: Path) -> list[dict[str, object]]:
    """Read a non-empty JSON array of case records with string case IDs."""
    rows = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not rows:
        raise ValueError("Expected a non-empty list of cases")
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or not isinstance(row.get("case_id"), str):
            raise ValueError(f"Expected an object with a string case_id at index {index}")
    return rows


def _passed(row: Mapping[str, object], key: str) -> bool:
    verdict = row.get(key)
    if verdict not in ("PASS", "FAIL"):
        raise ValueError(f"Expected PASS or FAIL for {key}")
    return verdict == "PASS"


def _rate(count: int, total: int) -> float:
    return count / total if total else 0.0


def _grouped(
    rows: _Rows, key: str, summarize: Callable[[_Rows], Mapping[str, object]],
) -> dict[str, Mapping[str, object]]:
    groups: defaultdict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        label = row.get(key)
        if key == "architecture" and not label:
            label = row.get("arch")
        groups[label or "unknown"].append(row)
    return {label: summarize(group) for label, group in sorted(groups.items())}


def _outcomes(rows: _Rows) -> dict[str, object]:
    total = len(rows)
    passed = sum(_passed(row, "verdict") for row in rows)
    return dict(total=total, passed=passed, failed=total - passed, pass_rate=_rate(passed, total))


def _rq1(rows: _Rows) -> dict[str, object]:
    result = _outcomes(rows)
    histogram = dict.fromkeys(sorted(CLOSED_FAIL_TAGS), 0)
    for row in rows:
        tag = row.get("fail_tag")
        if row["verdict"] == "FAIL" and tag:
            histogram[tag] = histogram.get(tag, 0) + 1
    result["fail_tag_histogram"] = histogram
    result["by_vuln_class"] = _grouped(rows, "vuln_class", _outcomes)
    result["by_architecture"] = _grouped(rows, "architecture", _outcomes)
    result["by_artifact_kind"] = _grouped(rows, "artifact_kind", _outcomes)
    for key, name in (("rounds_used", "rounds"), ("duration_seconds", "duration_seconds")):
        values = [value for row in rows if type(value := row.get(key)) in (int, float)
                  and math.isfinite(value)]
        result[f"mean_{name}"] = mean(values) if values else None
        result[f"median_{name}"] = median(values) if values else None
    return result


def _rq2(rows: _Rows) -> dict[str, int]:
    both = multi_only = single_only = coverage = 0
    for row in rows:
        multi = _passed(row, "multi_verdict")
        single = _passed(row, "single_verdict")
        both += multi and single
        multi_only += multi and not single
        single_only += single and not multi
        coverage += not single and row.get("single_fail_tag") == "FAIL_COVERAGE"
    return dict(total_pairs=len(rows), multi_pass=both + multi_only, single_pass=both + single_only,
                both_pass=both, multi_only_pass=multi_only, single_only_pass=single_only,
                single_fail_coverage_count=coverage)


def _confusion(rows: Sequence[Mapping[str, object]], *,
               include_mutation: bool = True) -> dict[str, int | float]:
    tp = tn = fp = fn = 0
    equivalent_mutants = dynamic_killed = structural_killed = inconclusive_count = 0
    for row in rows:
        expected = row.get("expected_pass")
        if not isinstance(expected, bool):
            raise ValueError("Expected a boolean for expected_pass")
        observed = _passed(row, "observed_verdict")
        equivalent = row.get("equivalent", False)
        if not isinstance(equivalent, bool):
            raise ValueError("Expected a boolean for equivalent")
        tag = row.get("observed_fail_tag")
        if not observed and tag in ("FAIL_EVIDENCE", "FAIL_INFRA"):
            inconclusive_count += 1
            continue
        if equivalent:
            equivalent_mutants += 1
            continue
        if expected:
            tp += observed
            fn += not observed
        elif observed:
            fp += 1
        else:
            tn += 1
            dynamic_killed += tag in ("FAIL_SAFETY", "FAIL_FUNCTIONAL", "FAIL_STATE_CORRUPTION")
            structural_killed += tag in ("FAIL_LOCAL_EQUIV", "FAIL_COVERAGE", "FAIL_GENERATION")
    mutants = tn + fp
    result: dict[str, int | float] = dict(
        total=len(rows), tp=tp, tn=tn, fp=fp, fn=fn,
        false_accept_rate=_rate(fp, mutants), false_reject_rate=_rate(fn, fn + tp))
    if include_mutation:
        result.update(equivalent_mutants=equivalent_mutants, mutation_score=_rate(tn, mutants),
                      dynamic_killed=dynamic_killed, structural_killed=structural_killed,
                      inconclusive_count=inconclusive_count,
                      dynamic_mutation_score=_rate(dynamic_killed, mutants),
                      structural_rejection_rate=_rate(structural_killed, mutants))
    return result


def aggregate_rq_metrics(results: _Rows, *, paired_rq2: _Rows = (),
                         controlled_rq3: _Rows = ()) -> dict[str, dict[str, Any]]:
    """Summarize runs, pairs and controlled trials with PASS as the positive class.

    Count the primary failure tag per failed run. Missing groups use "unknown",
    empty rates use 0.0 and absent numeric measurements yield None. Equivalent
    mutants count toward total trials but are excluded from the confusion matrix.
    """
    rq3: dict[str, Any] = _confusion(controlled_rq3)
    # Keep the original seven fields in each per-defect record.
    rq3["by_defect"] = _grouped(controlled_rq3, "defect_kind",
                                lambda rows: _confusion(rows, include_mutation=False))
    return {"rq1": _rq1(results), "rq2": _rq2(paired_rq2), "rq3": rq3}


def _cell(value: object) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.2f}"
    return " ".join(str(value).splitlines()).replace("\\", "\\\\").replace("|", r"\|")


def _table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    lines: list[Sequence[object]] = [headers, ["---"] * len(headers)]
    lines.extend(rows)
    return "\n".join("| " + " | ".join(map(_cell, row)) + " |" for row in lines)


def render_rq_markdown(summary: Mapping[str, Mapping[str, Any]]) -> str:
    """Render the three research questions as GitHub-flavored Markdown tables."""
    rq1, rq2, rq3 = (summary[key] for key in ("rq1", "rq2", "rq3"))
    outcomes = [("Overall", "All", rq1)]
    for label, key in (("Vulnerability class", "by_vuln_class"), ("Architecture", "by_architecture"),
                       ("Artifact kind", "by_artifact_kind")):
        outcomes.extend((label, name, row) for name, row in rq1.get(key, {}).items())

    trials = [("Overall", rq3), *rq3["by_defect"].items()]
    sections = [
        "## RQ1 — Repair outcomes",
        _table(["Group", "Value", "Total", "Passed", "Failed", "Pass rate"],
               [(label, name, row["total"], row["passed"], row["failed"], f'{row["pass_rate"]:.2%}')
                for label, name, row in outcomes]),
        _table(["Measure", "Mean", "Median"],
               [("Rounds", rq1["mean_rounds"], rq1["median_rounds"]),
                ("Duration (seconds)", rq1["mean_duration_seconds"], rq1["median_duration_seconds"])]),
        _table(["Failure tag", "Count"], rq1["fail_tag_histogram"].items()),
        "## RQ2 — Paired repairs",
        _table(["Pairs", "Multi pass", "Single pass", "Both pass", "Multi only", "Single only",
                "Single coverage failures"],
               [(rq2["total_pairs"], rq2["multi_pass"], rq2["single_pass"], rq2["both_pass"],
                 rq2["multi_only_pass"], rq2["single_only_pass"], rq2["single_fail_coverage_count"])]),
        "## RQ3 — Controlled verifier trials",
        _table(["Defect", "Total", "TP", "TN", "FP", "FN", "False accept rate", "False reject rate",
                "Mutation score"],
               [(name, row["total"], row["tp"], row["tn"], row["fp"], row["fn"],
                 f'{row["false_accept_rate"]:.2%}', f'{row["false_reject_rate"]:.2%}',
                 f'{_rate(row["tn"], row["tn"] + row["fp"]):.2%}')
                for name, row in trials]),
    ]
    return "\n\n".join(sections) + "\n"
