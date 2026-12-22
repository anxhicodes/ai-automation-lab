"""JSON and Markdown reporting utilities for pipeline incident triage."""

from __future__ import annotations

import json
from pathlib import Path

from .models import IncidentReport, format_utc_timestamp


def render_triage_markdown(report: IncidentReport) -> str:
    """Render an IncidentReport as a human-readable Markdown postmortem summary."""
    lines = [
        "# Data Pipeline Incident Triage Report",
        "",
        f"- **Generated At**: `{report.generated_at}`",
        f"- **Logs Analyzed**: `{report.total_logs}`",
        f"- **Metric Samples**: `{report.total_metrics}` (`{report.total_anomalies}` anomalies)",
        f"- **Correlated Incidents**: `{len(report.incidents)}`",
        "",
    ]

    if not report.incidents:
        lines.append("No correlated incidents or metric anomalies detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "## Incident Summary",
            "",
            "| Incident ID | Severity | Status | Pipeline | Errors / Warnings | Anomalies | Window (UTC) |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for inc in report.incidents:
        window_str = (
            f"{format_utc_timestamp(inc.window_start)} .. {format_utc_timestamp(inc.window_end)}"
        )
        lines.append(
            f"| `{inc.incident_id}` | **{inc.severity}** | `{inc.status}` | `{inc.pipeline}` | "
            f"{inc.log_error_count} / {inc.log_warning_count} | {len(inc.anomalies)} | {window_str} |"
        )

    for inc in report.incidents:
        lines.extend(
            [
                "",
                f"## {inc.incident_id} — {inc.title}",
                "",
                f"- **Severity**: `{inc.severity}`",
                f"- **Status**: `{inc.status}`",
                f"- **Services**: {', '.join(f'`{s}`' for s in inc.affected_services) or 'none'}",
                f"- **Error Codes**: {', '.join(f'`{c}`' for c in inc.error_codes) or 'none'}",
                "",
                "### Root-Cause Hypotheses",
                "",
            ]
        )
        for hypothesis in inc.hypotheses:
            lines.append(f"- {hypothesis}")

        lines.extend(["", "### Correlated Timeline", ""])
        for event in inc.timeline:
            lines.append(
                f"- `{format_utc_timestamp(event.timestamp)}` [{event.source} / `{event.kind}`] {event.summary}"
            )

        if inc.runbook_matches:
            lines.extend(["", "### Matched Runbooks", ""])
            for match in inc.runbook_matches:
                signals = ", ".join(match.matched_signals) if match.matched_signals else "keyword match"
                lines.append(
                    f"- **{match.title}** (`{match.source_path}` — *{match.section}*, "
                    f"score `{match.score:.2f}`, signals: {signals})"
                )
                for action in match.remediation_actions:
                    approval_label = "requires approval" if action.requires_approval else "auto-allowed in dry-run"
                    lines.append(
                        f"  - Action `{action.action_id}` ({action.risk_level}, {approval_label}): "
                        f"{action.title} -> `{' '.join(action.command)}`"
                    )

    if report.executions:
        lines.extend(
            [
                "",
                "## Remediation Executions",
                "",
                "| Incident ID | Action ID | Mode | Status | Attempts | Verified | Risk | Audit Hash |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for exc in report.executions:
            mode = "dry-run" if exc.dry_run else "live"
            verified_str = "n/a" if exc.verified is None else ("yes" if exc.verified else "no")
            lines.append(
                f"| `{exc.incident_id}` | `{exc.action_id}` | {mode} | `{exc.status}` | "
                f"{exc.attempts} | {verified_str} | `{exc.risk_level}` | `{exc.audit_hash[:12]}` |"
            )

    return "\n".join(lines)


def write_triage_report(report: IncidentReport, output_path: str | Path, *, fmt: str = "json") -> Path:
    """Write an IncidentReport to disk in JSON or Markdown format."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "markdown":
        target.write_text(render_triage_markdown(report) + "\n", encoding="utf-8")
    else:
        target.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    return target
