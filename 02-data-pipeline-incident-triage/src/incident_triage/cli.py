"""Command-line interface for data pipeline incident correlation, runbook triage, and remediation."""

from __future__ import annotations

import argparse
import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .correlator import correlate_incidents
from .ingest import detect_metric_anomalies, load_log_events, load_metric_points
from .models import IncidentCase, IncidentReport, RemediationExecution, format_utc_timestamp
from .remediation import RemediationPolicyGuard, RemediationRunner, TriageAuditStore
from .reporter import render_triage_markdown, write_triage_report
from .runbooks import RunbookMatcher, load_runbooks


def build_triage_report(
    *,
    logs_path: str | Path,
    metrics_path: str | Path | None = None,
    runbooks_dir: str | Path | None = None,
    window_minutes: int = 15,
    z_threshold: float = 2.5,
    drift_pct_threshold: float = 40.0,
    top_k_runbooks: int = 2,
    execute_remediation: bool = False,
    dry_run: bool = True,
    workspace_root: str | Path = ".",
    approved_actions: set[str] | None = None,
    audit_db_path: str | Path | None = None,
) -> IncidentReport:
    """Run end-to-end log/metric ingestion, correlation, runbook matching, and optional remediation."""
    logs = load_log_events(logs_path)
    metrics = load_metric_points(metrics_path) if metrics_path else []
    anomalies = detect_metric_anomalies(
        metrics,
        z_threshold=z_threshold,
        drift_pct_threshold=drift_pct_threshold,
    )
    incidents = correlate_incidents(logs, anomalies, window_minutes=window_minutes)

    if runbooks_dir:
        sections = load_runbooks(runbooks_dir)
        matcher = RunbookMatcher(sections)
        enriched: list[IncidentCase] = []
        for incident in incidents:
            matches = tuple(matcher.match(incident, top_k=top_k_runbooks))
            enriched.append(replace(incident, runbook_matches=matches))
        incidents = enriched

    generated_at = format_utc_timestamp(datetime.now(timezone.utc))
    audit_store = TriageAuditStore(audit_db_path) if audit_db_path else None
    if audit_store is not None:
        for incident in incidents:
            audit_store.record_incident(incident, recorded_at=generated_at)

    executions: list[RemediationExecution] = []
    if execute_remediation:
        guard = RemediationPolicyGuard(workspace_root)
        runner = RemediationRunner(guard, audit_store=audit_store)
        for incident in incidents:
            for match in incident.runbook_matches:
                for action in match.remediation_actions:
                    executions.append(
                        runner.run_action(
                            incident.incident_id,
                            action,
                            dry_run=dry_run,
                            approved_actions=approved_actions,
                        )
                    )

    return IncidentReport(
        generated_at=generated_at,
        total_logs=len(logs),
        total_metrics=len(metrics),
        total_anomalies=len(anomalies),
        incidents=tuple(incidents),
        executions=tuple(executions),
    )


def _create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="incident-triage",
        description="Correlate data pipeline logs and metrics, match runbooks, and simulate or run guardrailed remediations.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    correlate_cmd = sub.add_parser("correlate", help="Correlate logs and metrics into incidents.")
    correlate_cmd.add_argument("--logs", required=True, help="Path to JSONL or JSON logs file.")
    correlate_cmd.add_argument("--metrics", help="Optional path to CSV or JSON metrics file.")
    correlate_cmd.add_argument("--window-minutes", type=int, default=15)
    correlate_cmd.add_argument("--format", choices=("json", "markdown"), default="markdown")
    correlate_cmd.add_argument("--output", help="Optional output file path.")

    triage_cmd = sub.add_parser("triage", help="Correlate incidents and match operational runbooks.")
    triage_cmd.add_argument("--logs", required=True, help="Path to JSONL or JSON logs file.")
    triage_cmd.add_argument("--metrics", help="Optional path to CSV or JSON metrics file.")
    triage_cmd.add_argument("--runbooks", required=True, help="Directory of Markdown runbooks.")
    triage_cmd.add_argument("--window-minutes", type=int, default=15)
    triage_cmd.add_argument("--top-k", type=int, default=2)
    triage_cmd.add_argument("--audit-db", help="Optional SQLite audit database path.")
    triage_cmd.add_argument("--format", choices=("json", "markdown"), default="markdown")
    triage_cmd.add_argument("--output", help="Optional output file path.")

    remediate_cmd = sub.add_parser(
        "remediate",
        help="Run or dry-run matched remediation actions under policy guardrails.",
    )
    remediate_cmd.add_argument("--logs", required=True, help="Path to JSONL or JSON logs file.")
    remediate_cmd.add_argument("--metrics", help="Optional path to CSV or JSON metrics file.")
    remediate_cmd.add_argument("--runbooks", required=True, help="Directory of Markdown runbooks.")
    remediate_cmd.add_argument("--workspace", default=".", help="Confined workspace root directory.")
    remediate_cmd.add_argument("--audit-db", help="Optional SQLite audit database path.")
    remediate_cmd.add_argument("--dry-run", action="store_true", help="Simulate remediation actions only.")
    remediate_cmd.add_argument(
        "--approve",
        action="append",
        default=[],
        help="Explicitly approve a high-impact action_id (repeatable).",
    )
    remediate_cmd.add_argument("--format", choices=("json", "markdown"), default="markdown")
    remediate_cmd.add_argument("--output", help="Optional output file path.")

    history_cmd = sub.add_parser("history", help="Inspect recorded triage incidents and remediation history.")
    history_cmd.add_argument("--audit-db", required=True, help="Path to SQLite audit database.")
    history_cmd.add_argument("--limit", type=int, default=20)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _create_parser()
    args = parser.parse_args(argv)

    if args.command == "history":
        store = TriageAuditStore(args.audit_db)
        print(json.dumps(store.list_history(limit=args.limit), indent=2))
        return 0

    if args.command == "correlate":
        report = build_triage_report(
            logs_path=args.logs,
            metrics_path=args.metrics,
            window_minutes=args.window_minutes,
        )
    elif args.command == "triage":
        report = build_triage_report(
            logs_path=args.logs,
            metrics_path=args.metrics,
            runbooks_dir=args.runbooks,
            window_minutes=args.window_minutes,
            top_k_runbooks=args.top_k,
            audit_db_path=args.audit_db,
        )
    else:
        report = build_triage_report(
            logs_path=args.logs,
            metrics_path=args.metrics,
            runbooks_dir=args.runbooks,
            execute_remediation=True,
            dry_run=args.dry_run,
            workspace_root=args.workspace,
            approved_actions=set(args.approve),
            audit_db_path=args.audit_db,
        )

    if args.output:
        write_triage_report(report, args.output, fmt=args.format)

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_triage_markdown(report))
    return 0
