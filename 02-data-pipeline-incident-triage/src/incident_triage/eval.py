"""Benchmark evaluation harness for incident correlation, severity, and runbook retrieval."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from .correlator import correlate_incidents
from .ingest import detect_metric_anomalies, load_log_events, load_metric_points
from .models import EvalScenarioResult, TriageEvaluationReport, TriageValidationError
from .runbooks import RunbookMatcher, load_runbooks


def _load_inline_or_file_logs(scenario: dict[str, Any], base_dir: Path) -> list[Any]:
    if "logs" in scenario:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_file = Path(tmp_dir) / "logs.jsonl"
            lines = [json.dumps(item) for item in scenario["logs"]]
            tmp_file.write_text("\n".join(lines), encoding="utf-8")
            return load_log_events(tmp_file)
    if "logs_path" in scenario:
        return load_log_events((base_dir / str(scenario["logs_path"])).resolve())
    raise TriageValidationError(f"Scenario {scenario.get('scenario_id')!r} requires 'logs' or 'logs_path'.")


def _load_inline_or_file_metrics(scenario: dict[str, Any], base_dir: Path) -> list[Any]:
    if "metrics" in scenario:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_file = Path(tmp_dir) / "metrics.json"
            tmp_file.write_text(json.dumps(scenario["metrics"]), encoding="utf-8")
            return load_metric_points(tmp_file)
    if "metrics_path" in scenario and scenario["metrics_path"]:
        return load_metric_points((base_dir / str(scenario["metrics_path"])).resolve())
    return []


def evaluate_triage_scenarios(
    scenarios_path: str | Path,
    runbooks_dir: str | Path,
    *,
    top_k: int = 3,
    window_minutes: int = 15,
) -> TriageEvaluationReport:
    """Evaluate correlation accuracy, severity classification, and runbook Recall@k/MRR."""
    if top_k <= 0:
        raise TriageValidationError("top_k must be positive.")

    scenario_file = Path(scenarios_path)
    if not scenario_file.exists():
        raise TriageValidationError(f"Scenarios file does not exist: {scenario_file}")

    try:
        raw_scenarios = json.loads(scenario_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise TriageValidationError(f"Malformed scenarios JSON in {scenario_file}: {exc}") from exc

    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise TriageValidationError(f"Scenarios file {scenario_file} must be a non-empty JSON array.")

    sections = load_runbooks(runbooks_dir)
    matcher = RunbookMatcher(sections)
    base_dir = scenario_file.parent

    results: list[EvalScenarioResult] = []
    count_hits = 0
    severity_hits = 0
    hypothesis_hits = 0
    recall_hits = 0
    reciprocal_ranks: list[float] = []

    for idx, scenario in enumerate(raw_scenarios, start=1):
        if not isinstance(scenario, dict):
            raise TriageValidationError(f"Scenario #{idx} must be a JSON object.")

        scenario_id = str(scenario.get("scenario_id", f"scenario-{idx}")).strip()
        expected_count = int(scenario["expected_incident_count"])
        expected_severity = str(scenario["expected_top_severity"]).strip()
        expected_runbook_id = str(scenario["expected_runbook_id"]).strip()
        expected_hypothesis_kw = str(scenario.get("expected_hypothesis_keyword", "")).strip().lower()

        logs = _load_inline_or_file_logs(scenario, base_dir)
        metrics = _load_inline_or_file_metrics(scenario, base_dir)
        anomalies = detect_metric_anomalies(metrics)
        incidents = correlate_incidents(logs, anomalies, window_minutes=window_minutes)

        actual_count = len(incidents)
        top_incident = incidents[0] if incidents else None
        actual_severity = top_incident.severity if top_incident else None

        matched_ids: tuple[str, ...] = ()
        runbook_rank: int | None = None
        hypothesis_matched = False

        if top_incident is not None:
            matches = matcher.match(top_incident, top_k=top_k)
            matched_ids = tuple(match.runbook_id for match in matches)
            for rank_idx, match in enumerate(matches, start=1):
                if match.runbook_id == expected_runbook_id:
                    runbook_rank = rank_idx
                    break
            if expected_hypothesis_kw:
                hypothesis_matched = any(
                    expected_hypothesis_kw in hyp.lower() for hyp in top_incident.hypotheses
                )
            else:
                hypothesis_matched = bool(top_incident.hypotheses)

        count_ok = actual_count == expected_count
        severity_ok = actual_severity == expected_severity
        runbook_ok = runbook_rank is not None

        if count_ok:
            count_hits += 1
        if severity_ok:
            severity_hits += 1
        if hypothesis_matched:
            hypothesis_hits += 1
        if runbook_ok:
            recall_hits += 1
        reciprocal_ranks.append(1.0 / runbook_rank if runbook_rank is not None else 0.0)

        passed = count_ok and severity_ok and runbook_ok and hypothesis_matched
        results.append(
            EvalScenarioResult(
                scenario_id=scenario_id,
                passed=passed,
                expected_incident_count=expected_count,
                actual_incident_count=actual_count,
                expected_top_severity=expected_severity,
                actual_top_severity=actual_severity,
                expected_runbook_id=expected_runbook_id,
                matched_runbook_ids=matched_ids,
                runbook_rank=runbook_rank,
                hypothesis_matched=hypothesis_matched,
            )
        )

    total = len(results)
    return TriageEvaluationReport(
        top_k=top_k,
        scenario_count=total,
        pass_rate=sum(1 for item in results if item.passed) / total,
        incident_count_accuracy=count_hits / total,
        severity_accuracy=severity_hits / total,
        hypothesis_hit_rate=hypothesis_hits / total,
        runbook_recall_at_k=recall_hits / total,
        runbook_mrr=sum(reciprocal_ranks) / total,
        scenarios=tuple(results),
    )


def render_eval_markdown(report: TriageEvaluationReport) -> str:
    """Render a TriageEvaluationReport as a concise Markdown benchmark table."""
    lines = [
        "# Incident Triage & Runbook Benchmark",
        "",
        f"- **Scenarios Evaluated**: `{report.scenario_count}` (`top_k={report.top_k}`)",
        f"- **Overall Pass Rate**: `{report.pass_rate:.2%}`",
        f"- **Incident Count Accuracy**: `{report.incident_count_accuracy:.2%}`",
        f"- **Severity Accuracy**: `{report.severity_accuracy:.2%}`",
        f"- **Hypothesis Hit Rate**: `{report.hypothesis_hit_rate:.2%}`",
        f"- **Runbook Recall@{report.top_k}**: `{report.runbook_recall_at_k:.2%}`",
        f"- **Runbook MRR**: `{report.runbook_mrr:.4f}`",
        "",
        "| Scenario | Passed | Incidents (Exp/Act) | Top Severity (Exp/Act) | Expected Runbook | Rank | Hypothesis |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in report.scenarios:
        rank_str = str(item.runbook_rank) if item.runbook_rank is not None else "miss"
        lines.append(
            f"| `{item.scenario_id}` | {'yes' if item.passed else 'no'} | "
            f"{item.expected_incident_count} / {item.actual_incident_count} | "
            f"{item.expected_top_severity} / {item.actual_top_severity or 'none'} | "
            f"`{item.expected_runbook_id}` | {rank_str} | "
            f"{'yes' if item.hypothesis_matched else 'no'} |"
        )
    return "\n".join(lines)
