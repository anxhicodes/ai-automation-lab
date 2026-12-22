"""Prometheus text exposition and JSON metrics export for workflow audit ledgers."""

from __future__ import annotations

from collections import Counter
from contextlib import closing
from pathlib import Path
import sqlite3
from typing import Any

from .engine import AuditStore


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    pairs = [f'{k}="{_escape_label_value(v)}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(pairs) + "}"


def collect_workflow_metrics(audit_db: str | Path) -> dict[str, Any]:
    """Aggregate execution, policy, retry, and duration metrics from the audit database."""
    store = AuditStore(audit_db)
    runs_by_status: Counter[str] = Counter()
    runs_by_workflow: Counter[tuple[str, str]] = Counter()
    steps_by_status: Counter[str] = Counter()
    steps_by_tool: Counter[tuple[str, str]] = Counter()
    policy_decisions: Counter[tuple[str, str]] = Counter()
    total_attempts = 0
    total_duration_ms = 0.0
    dry_runs_total = 0
    runs_total = 0
    steps_total = 0

    with closing(sqlite3.connect(store.db_path)) as conn:
        conn.row_factory = sqlite3.Row
        for row in conn.execute(
            "SELECT workflow_id, status, dry_run FROM workflow_runs"
        ).fetchall():
            runs_total += 1
            status = str(row["status"])
            workflow_id = str(row["workflow_id"])
            runs_by_status[status] += 1
            runs_by_workflow[(workflow_id, status)] += 1
            if int(row["dry_run"]):
                dry_runs_total += 1

        for row in conn.execute(
            """
            SELECT tool_name, policy_allowed, policy_risk, result_status, attempts, duration_ms
            FROM workflow_step_logs
            """
        ).fetchall():
            steps_total += 1
            tool_name = str(row["tool_name"])
            result_status = str(row["result_status"])
            allowed = "allowed" if int(row["policy_allowed"]) else "blocked"
            risk = str(row["policy_risk"])
            steps_by_status[result_status] += 1
            steps_by_tool[(tool_name, result_status)] += 1
            policy_decisions[(allowed, risk)] += 1
            total_attempts += int(row["attempts"])
            total_duration_ms += float(row["duration_ms"])

    retries_total = max(0, total_attempts - steps_total)
    return {
        "runs_total": runs_total,
        "dry_runs_total": dry_runs_total,
        "runs_by_status": dict(sorted(runs_by_status.items())),
        "runs_by_workflow": [
            {"workflow_id": wf, "status": st, "count": count}
            for (wf, st), count in sorted(runs_by_workflow.items())
        ],
        "steps_total": steps_total,
        "steps_by_status": dict(sorted(steps_by_status.items())),
        "steps_by_tool": [
            {"tool_name": tool, "status": st, "count": count}
            for (tool, st), count in sorted(steps_by_tool.items())
        ],
        "policy_decisions": [
            {"decision": dec, "risk_level": risk, "count": count}
            for (dec, risk), count in sorted(policy_decisions.items())
        ],
        "step_attempts_total": total_attempts,
        "step_retries_total": retries_total,
        "step_duration_seconds_total": round(total_duration_ms / 1000.0, 6),
    }


def render_prometheus_metrics(snapshot: dict[str, Any]) -> str:
    """Render workflow metrics snapshot in Prometheus text exposition format v0.0.4."""
    lines = [
        "# HELP ops_workflow_runs_total Total number of recorded workflow runs.",
        "# TYPE ops_workflow_runs_total counter",
        f"ops_workflow_runs_total {snapshot['runs_total']}",
        "# HELP ops_workflow_dry_runs_total Total number of workflow runs executed in dry-run mode.",
        "# TYPE ops_workflow_dry_runs_total counter",
        f"ops_workflow_dry_runs_total {snapshot['dry_runs_total']}",
        "# HELP ops_workflow_runs_by_status_total Workflow runs grouped by terminal status.",
        "# TYPE ops_workflow_runs_by_status_total counter",
    ]
    for status, count in snapshot["runs_by_status"].items():
        lines.append(f"ops_workflow_runs_by_status_total{_format_labels({'status': status})} {count}")

    lines.extend(
        [
            "# HELP ops_workflow_runs_by_workflow_total Workflow runs grouped by workflow_id and status.",
            "# TYPE ops_workflow_runs_by_workflow_total counter",
        ]
    )
    for item in snapshot["runs_by_workflow"]:
        labels = {"workflow_id": item["workflow_id"], "status": item["status"]}
        lines.append(f"ops_workflow_runs_by_workflow_total{_format_labels(labels)} {item['count']}")

    lines.extend(
        [
            "# HELP ops_workflow_steps_total Total number of logged workflow step executions.",
            "# TYPE ops_workflow_steps_total counter",
            f"ops_workflow_steps_total {snapshot['steps_total']}",
            "# HELP ops_workflow_steps_by_status_total Workflow steps grouped by execution status.",
            "# TYPE ops_workflow_steps_by_status_total counter",
        ]
    )
    for status, count in snapshot["steps_by_status"].items():
        lines.append(f"ops_workflow_steps_by_status_total{_format_labels({'status': status})} {count}")

    lines.extend(
        [
            "# HELP ops_workflow_steps_by_tool_total Workflow steps grouped by tool_name and status.",
            "# TYPE ops_workflow_steps_by_tool_total counter",
        ]
    )
    for item in snapshot["steps_by_tool"]:
        labels = {"tool_name": item["tool_name"], "status": item["status"]}
        lines.append(f"ops_workflow_steps_by_tool_total{_format_labels(labels)} {item['count']}")

    lines.extend(
        [
            "# HELP ops_workflow_policy_decisions_total Policy guardrail evaluations by decision and risk level.",
            "# TYPE ops_workflow_policy_decisions_total counter",
        ]
    )
    for item in snapshot["policy_decisions"]:
        labels = {"decision": item["decision"], "risk_level": item["risk_level"]}
        lines.append(f"ops_workflow_policy_decisions_total{_format_labels(labels)} {item['count']}")

    lines.extend(
        [
            "# HELP ops_workflow_step_attempts_total Cumulative step execution attempts including retries.",
            "# TYPE ops_workflow_step_attempts_total counter",
            f"ops_workflow_step_attempts_total {snapshot['step_attempts_total']}",
            "# HELP ops_workflow_step_retries_total Total retry attempts across all logged steps.",
            "# TYPE ops_workflow_step_retries_total counter",
            f"ops_workflow_step_retries_total {snapshot['step_retries_total']}",
            "# HELP ops_workflow_step_duration_seconds_total Cumulative execution time of workflow steps in seconds.",
            "# TYPE ops_workflow_step_duration_seconds_total counter",
            f"ops_workflow_step_duration_seconds_total {snapshot['step_duration_seconds_total']:.6f}",
        ]
    )
    return "\n".join(lines) + "\n"
