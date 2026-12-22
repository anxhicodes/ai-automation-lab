"""Command-line interface for data pipeline incident correlation, runbook triage, and remediation."""

from __future__ import annotations

import argparse
import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .correlator import correlate_incidents
from .eval import evaluate_triage_scenarios, render_eval_markdown
from .ingest import detect_metric_anomalies, load_log_events, load_metric_points
from .metrics import collect_triage_metrics, render_prometheus_metrics
from .models import (
    IncidentCase,
    IncidentReport,
    RemediationExecution,
    TriageValidationError,
    VALID_INCIDENT_STATUSES,
    format_utc_timestamp,
)
from .remediation import (
    RemediationPolicyGuard,
    RemediationRunner,
    TriageAuditStore,
    derive_incident_status,
)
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
    verify: bool = False,
    workspace_root: str | Path = ".",
    approved_actions: set[str] | None = None,
    incident_ids: set[str] | None = None,
    action_ids: set[str] | None = None,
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
        updated_incidents: list[IncidentCase] = []
        for incident in incidents:
            if incident_ids and incident.incident_id not in incident_ids:
                updated_incidents.append(incident)
                continue

            inc_execs: list[RemediationExecution] = []
            for match in incident.runbook_matches:
                for action in match.remediation_actions:
                    if action_ids and action.action_id not in action_ids:
                        continue
                    res = runner.run_action(
                        incident.incident_id,
                        action,
                        dry_run=dry_run,
                        approved_actions=approved_actions,
                        verify=verify,
                    )
                    inc_execs.append(res)
                    executions.append(res)

            derived_status = derive_incident_status(inc_execs, dry_run=dry_run)
            if audit_store is not None and inc_execs:
                audit_store.update_incident_status(
                    incident.incident_id,
                    derived_status,
                    updated_at=generated_at,
                )
            updated_incidents.append(replace(incident, status=derived_status))
        incidents = updated_incidents

    return IncidentReport(
        generated_at=generated_at,
        total_logs=len(logs),
        total_metrics=len(metrics),
        total_anomalies=len(anomalies),
        incidents=tuple(incidents),
        executions=tuple(executions),
    )


def _render_history_markdown(history: dict[str, list[dict[str, object]]]) -> str:
    lines = ["# Incident Triage Audit History", ""]
    incidents = history.get("incidents", [])
    executions = history.get("executions", [])

    lines.extend(
        [
            "## Tracked Incidents",
            "",
            "| Incident ID | Pipeline | Severity | Status | Occurrences | Resolution Note |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for item in incidents:
        note = str(item.get("resolution_note") or "") or "-"
        lines.append(
            f"| `{item['incident_id']}` | `{item['pipeline']}` | `{item['severity']}` | "
            f"`{item['status']}` | {item['occurrence_count']} | {note} |"
        )

    lines.extend(
        [
            "",
            "## Recent Remediation Executions",
            "",
            "| Incident ID | Action ID | Status | Attempts | Verified | Executed At | Audit Hash |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for exc in executions:
        verified = exc.get("verified")
        verified_str = "n/a" if verified is None else ("yes" if verified else "no")
        lines.append(
            f"| `{exc['incident_id']}` | `{exc['action_id']}` | `{exc['status']}` | "
            f"{exc['attempts']} | {verified_str} | `{exc['executed_at']}` | `{str(exc['audit_hash'])[:12]}` |"
        )
    return "\n".join(lines)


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
        "--verify",
        action="store_true",
        help="Execute runbook verification_command after remediation succeeds.",
    )
    remediate_cmd.add_argument(
        "--incident-id",
        action="append",
        default=[],
        help="Filter remediation to specific incident_id(s) (repeatable).",
    )
    remediate_cmd.add_argument(
        "--action-id",
        action="append",
        default=[],
        help="Filter remediation to specific action_id(s) (repeatable).",
    )
    remediate_cmd.add_argument(
        "--approve",
        action="append",
        default=[],
        help="Explicitly approve a high-impact action_id (repeatable).",
    )
    remediate_cmd.add_argument("--format", choices=("json", "markdown"), default="markdown")
    remediate_cmd.add_argument("--output", help="Optional output file path.")

    resolve_cmd = sub.add_parser("resolve", help="Mark a recorded incident as resolved in the audit ledger.")
    resolve_cmd.add_argument("--audit-db", required=True, help="Path to SQLite audit database.")
    resolve_cmd.add_argument("--incident-id", required=True, help="Incident ID to mark resolved.")
    resolve_cmd.add_argument("--note", default="", help="Optional resolution summary note.")

    history_cmd = sub.add_parser("history", help="Inspect recorded triage incidents and remediation history.")
    history_cmd.add_argument("--audit-db", required=True, help="Path to SQLite audit database.")
    history_cmd.add_argument("--limit", type=int, default=20)
    history_cmd.add_argument("--status", choices=VALID_INCIDENT_STATUSES, help="Filter incidents by status.")
    history_cmd.add_argument("--format", choices=("json", "markdown"), default="json")

    eval_cmd = sub.add_parser("eval", help="Evaluate triage correlation and runbook matching accuracy.")
    eval_cmd.add_argument("--scenarios", required=True, help="Path to benchmark scenarios JSON.")
    eval_cmd.add_argument("--runbooks", required=True, help="Directory of Markdown runbooks.")
    eval_cmd.add_argument("--top-k", type=int, default=3)
    eval_cmd.add_argument("--window-minutes", type=int, default=15)
    eval_cmd.add_argument("--format", choices=("json", "markdown"), default="markdown")
    eval_cmd.add_argument("--output", help="Optional output file path.")

    metrics_cmd = sub.add_parser(
        "metrics", help="Export incident triage metrics in Prometheus or JSON format."
    )
    metrics_cmd.add_argument("--audit-db", required=True, help="Path to SQLite audit database.")
    metrics_cmd.add_argument("--format", choices=("prometheus", "json"), default="prometheus")
    metrics_cmd.add_argument("--output", help="Optional output file path.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _create_parser()
    args = parser.parse_args(argv)

    if args.command == "history":
        store = TriageAuditStore(args.audit_db)
        history = store.list_history(limit=args.limit, status=args.status)
        if args.format == "markdown":
            print(_render_history_markdown(history))
        else:
            print(json.dumps(history, indent=2))
        return 0

    if args.command == "resolve":
        store = TriageAuditStore(args.audit_db)
        updated = store.update_incident_status(
            args.incident_id,
            "resolved",
            resolution_note=args.note,
        )
        if not updated:
            raise TriageValidationError(f"Incident {args.incident_id!r} not found in audit database.")
        print(json.dumps({"incident_id": args.incident_id, "status": "resolved", "note": args.note}, indent=2))
        return 0

    if args.command == "eval":
        eval_report = evaluate_triage_scenarios(
            args.scenarios,
            args.runbooks,
            top_k=args.top_k,
            window_minutes=args.window_minutes,
        )
        rendered = (
            json.dumps(eval_report.to_dict(), indent=2)
            if args.format == "json"
            else render_eval_markdown(eval_report)
        )
        if args.output:
            target = Path(args.output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
        return 0

    if args.command == "metrics":
        snapshot = collect_triage_metrics(args.audit_db)
        rendered = (
            json.dumps(snapshot, indent=2)
            if args.format == "json"
            else render_prometheus_metrics(snapshot).rstrip("\n")
        )
        if args.output:
            target = Path(args.output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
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
            verify=args.verify,
            workspace_root=args.workspace,
            approved_actions=set(args.approve),
            incident_ids=set(args.incident_id) if args.incident_id else None,
            action_ids=set(args.action_id) if args.action_id else None,
            audit_db_path=args.audit_db,
        )

    if args.output:
        write_triage_report(report, args.output, fmt=args.format)

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_triage_markdown(report))
    return 0
