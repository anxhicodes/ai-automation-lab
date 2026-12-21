"""JSON and Markdown reporting helpers for workflow runs."""

from __future__ import annotations

import json
from pathlib import Path

from .models import WorkflowRunReport


def render_markdown_report(report: WorkflowRunReport) -> str:
    """Render a WorkflowRunReport into a clean Markdown execution summary."""
    lines = [
        f"# Workflow Execution Report — {report.workflow_name}",
        "",
        f"- **Run ID**: `{report.run_id}`",
        f"- **Workflow ID**: `{report.workflow_id}`",
        f"- **Status**: `{report.status.upper()}` (dry_run=`{report.dry_run}`)",
        f"- **Steps**: {report.steps_total} total · {report.steps_succeeded} succeeded · "
        f"{report.steps_failed} failed · {report.steps_blocked} blocked · {report.steps_skipped} skipped",
        f"- **Audit Hash**: `{report.audit_hash}`",
        f"- **Execution Waves**: `{len(report.execution_waves)}`",
        "",
        "| Step ID | Tool | Risk | Policy | Result | Attempts | Duration (ms) | Summary |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | ---: | :--- |",
    ]
    for step in report.steps:
        policy_badge = "allow" if step.policy.allowed else "deny"
        lines.append(
            f"| `{step.step_id}` | `{step.tool_name}` | {step.policy.risk_level} | "
            f"{policy_badge} | `{step.result.status}` | {step.attempts} | {step.result.duration_ms:.2f} | "
            f"{step.result.summary} |"
        )
    return "\n".join(lines) + "\n"


def write_report_file(content: str, output_path: str | Path) -> Path:
    """Write JSON or Markdown report content to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    return path


def format_report_json(report: WorkflowRunReport) -> str:
    """Serialize a WorkflowRunReport as indented JSON."""
    return json.dumps(report.to_dict(), indent=2)
