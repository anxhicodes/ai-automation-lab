"""Prometheus text exposition and JSON metrics export for incident triage audit ledgers."""

from __future__ import annotations

from collections import Counter
from contextlib import closing
from pathlib import Path
import sqlite3
from typing import Any

from .remediation import TriageAuditStore


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    pairs = [f'{k}="{_escape_label_value(v)}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(pairs) + "}"


def collect_triage_metrics(audit_db: str | Path) -> dict[str, Any]:
    """Aggregate incident lifecycle and remediation metrics from the triage audit ledger."""
    store = TriageAuditStore(audit_db)
    incidents_by_severity: Counter[str] = Counter()
    incidents_by_status: Counter[str] = Counter()
    incidents_by_pipeline: Counter[tuple[str, str]] = Counter()
    executions_by_status: Counter[str] = Counter()
    executions_by_risk: Counter[tuple[str, str]] = Counter()
    incidents_total = 0
    occurrences_total = 0
    executions_total = 0
    dry_run_executions_total = 0
    attempts_total = 0
    verified_passed = 0
    verified_failed = 0

    with closing(sqlite3.connect(store.db_path)) as conn:
        conn.row_factory = sqlite3.Row
        for row in conn.execute(
            "SELECT pipeline, severity, status, occurrence_count FROM triage_incidents"
        ).fetchall():
            incidents_total += 1
            pipeline = str(row["pipeline"])
            severity = str(row["severity"])
            status = str(row["status"])
            occurrences_total += int(row["occurrence_count"])
            incidents_by_severity[severity] += 1
            incidents_by_status[status] += 1
            incidents_by_pipeline[(pipeline, severity)] += 1

        for row in conn.execute(
            "SELECT risk_level, dry_run, status, attempts, verified FROM remediation_executions"
        ).fetchall():
            executions_total += 1
            risk_level = str(row["risk_level"])
            status = str(row["status"])
            executions_by_status[status] += 1
            executions_by_risk[(risk_level, status)] += 1
            attempts_total += int(row["attempts"])
            if int(row["dry_run"]):
                dry_run_executions_total += 1
            if row["verified"] is not None:
                if int(row["verified"]):
                    verified_passed += 1
                else:
                    verified_failed += 1

    retries_total = max(0, attempts_total - executions_total)
    return {
        "incidents_total": incidents_total,
        "incident_occurrences_total": occurrences_total,
        "incidents_by_severity": dict(sorted(incidents_by_severity.items())),
        "incidents_by_status": dict(sorted(incidents_by_status.items())),
        "incidents_by_pipeline": [
            {"pipeline": pipe, "severity": sev, "count": count}
            for (pipe, sev), count in sorted(incidents_by_pipeline.items())
        ],
        "executions_total": executions_total,
        "dry_run_executions_total": dry_run_executions_total,
        "executions_by_status": dict(sorted(executions_by_status.items())),
        "executions_by_risk": [
            {"risk_level": risk, "status": st, "count": count}
            for (risk, st), count in sorted(executions_by_risk.items())
        ],
        "execution_attempts_total": attempts_total,
        "execution_retries_total": retries_total,
        "verification_passed_total": verified_passed,
        "verification_failed_total": verified_failed,
    }


def render_prometheus_metrics(snapshot: dict[str, Any]) -> str:
    """Render incident triage metrics snapshot in Prometheus text exposition format v0.0.4."""
    lines = [
        "# HELP incident_triage_incidents_total Total unique incidents tracked in the audit ledger.",
        "# TYPE incident_triage_incidents_total gauge",
        f"incident_triage_incidents_total {snapshot['incidents_total']}",
        "# HELP incident_triage_incident_occurrences_total Sum of deduplicated incident occurrences.",
        "# TYPE incident_triage_incident_occurrences_total counter",
        f"incident_triage_incident_occurrences_total {snapshot['incident_occurrences_total']}",
        "# HELP incident_triage_incidents_by_severity Tracked incidents grouped by severity.",
        "# TYPE incident_triage_incidents_by_severity gauge",
    ]
    for severity, count in snapshot["incidents_by_severity"].items():
        lines.append(
            f"incident_triage_incidents_by_severity{_format_labels({'severity': severity})} {count}"
        )

    lines.extend(
        [
            "# HELP incident_triage_incidents_by_status Tracked incidents grouped by lifecycle status.",
            "# TYPE incident_triage_incidents_by_status gauge",
        ]
    )
    for status, count in snapshot["incidents_by_status"].items():
        lines.append(
            f"incident_triage_incidents_by_status{_format_labels({'status': status})} {count}"
        )

    lines.extend(
        [
            "# HELP incident_triage_incidents_by_pipeline Tracked incidents grouped by pipeline and severity.",
            "# TYPE incident_triage_incidents_by_pipeline gauge",
        ]
    )
    for item in snapshot["incidents_by_pipeline"]:
        labels = {"pipeline": item["pipeline"], "severity": item["severity"]}
        lines.append(f"incident_triage_incidents_by_pipeline{_format_labels(labels)} {item['count']}")

    lines.extend(
        [
            "# HELP incident_triage_executions_total Total recorded remediation action executions.",
            "# TYPE incident_triage_executions_total counter",
            f"incident_triage_executions_total {snapshot['executions_total']}",
            "# HELP incident_triage_dry_run_executions_total Total remediation executions run in dry-run mode.",
            "# TYPE incident_triage_dry_run_executions_total counter",
            f"incident_triage_dry_run_executions_total {snapshot['dry_run_executions_total']}",
            "# HELP incident_triage_executions_by_status_total Remediation executions grouped by status.",
            "# TYPE incident_triage_executions_by_status_total counter",
        ]
    )
    for status, count in snapshot["executions_by_status"].items():
        lines.append(
            f"incident_triage_executions_by_status_total{_format_labels({'status': status})} {count}"
        )

    lines.extend(
        [
            "# HELP incident_triage_executions_by_risk_total Remediation executions grouped by risk level and status.",
            "# TYPE incident_triage_executions_by_risk_total counter",
        ]
    )
    for item in snapshot["executions_by_risk"]:
        labels = {"risk_level": item["risk_level"], "status": item["status"]}
        lines.append(
            f"incident_triage_executions_by_risk_total{_format_labels(labels)} {item['count']}"
        )

    lines.extend(
        [
            "# HELP incident_triage_execution_attempts_total Total remediation execution attempts including retries.",
            "# TYPE incident_triage_execution_attempts_total counter",
            f"incident_triage_execution_attempts_total {snapshot['execution_attempts_total']}",
            "# HELP incident_triage_execution_retries_total Total retry attempts across remediation executions.",
            "# TYPE incident_triage_execution_retries_total counter",
            f"incident_triage_execution_retries_total {snapshot['execution_retries_total']}",
            "# HELP incident_triage_verification_total Post-remediation verification outcomes.",
            "# TYPE incident_triage_verification_total counter",
            f'incident_triage_verification_total{{outcome="passed"}} {snapshot["verification_passed_total"]}',
            f'incident_triage_verification_total{{outcome="failed"}} {snapshot["verification_failed_total"]}',
        ]
    )
    return "\n".join(lines) + "\n"
