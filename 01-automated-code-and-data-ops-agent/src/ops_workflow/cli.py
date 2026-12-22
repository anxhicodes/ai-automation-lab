"""Command-line interface for validating, running, and auditing operational workflows."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json

from .engine import (
    AuditStore,
    WorkflowEngine,
    export_workflow_json_schema,
    load_workflow_spec,
)
from .metrics import collect_workflow_metrics, render_prometheus_metrics
from .reporter import format_report_json, render_markdown_report, write_report_file


def build_parser() -> argparse.ArgumentParser:
    """Construct the ops-workflow CLI parser."""
    parser = argparse.ArgumentParser(
        prog="ops-workflow",
        description="Guardrailed code and data operations workflow engine CLI.",
    )
    parser.add_argument(
        "--audit-db",
        default="logs/ops_audit.db",
        help="Path to SQLite workflow audit ledger (defaults to logs/ops_audit.db).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate", help="Validate workflow DAG, tool schemas, and policy guardrails."
    )
    validate_parser.add_argument("--workflow", required=True, help="Path to workflow JSON file.")
    validate_parser.add_argument("--workspace", default=None, help="Optional workspace root override.")
    validate_parser.add_argument("--approve-high-risk", action="store_true")

    run_parser = subparsers.add_parser(
        "run", help="Execute a workflow DAG with policy guardrails and audit logging."
    )
    run_parser.add_argument("--workflow", required=True, help="Path to workflow JSON file.")
    run_parser.add_argument("--workspace", default=None, help="Optional workspace root override.")
    run_parser.add_argument("--dry-run", action="store_true", help="Preview actions without mutating files.")
    run_parser.add_argument(
        "--approve-high-risk",
        action="store_true",
        help="Grant explicit approval for high-risk or approval-gated steps.",
    )
    run_parser.add_argument(
        "--approve-step",
        action="append",
        default=[],
        help="Grant explicit approval to a specific step_id (repeatable).",
    )
    run_parser.add_argument(
        "--max-workers",
        type=int,
        default=4,
        help="Maximum parallel steps per DAG wave (defaults to 4; 1 for sequential).",
    )
    run_parser.add_argument("--format", choices=("json", "markdown"), default="json")
    run_parser.add_argument("--output", default=None, help="Optional output file path.")

    history_parser = subparsers.add_parser(
        "history", help="Display recent workflow runs recorded in the SQLite audit ledger."
    )
    history_parser.add_argument("--limit", type=int, default=20)

    schema_parser = subparsers.add_parser(
        "schema", help="Export JSON Schema (Draft 2020-12) for workflow specifications."
    )
    schema_parser.add_argument("--output", default=None, help="Optional output JSON file path.")

    metrics_parser = subparsers.add_parser(
        "metrics", help="Export workflow execution metrics in Prometheus or JSON format."
    )
    metrics_parser.add_argument("--format", choices=("prometheus", "json"), default="prometheus")
    metrics_parser.add_argument("--output", default=None, help="Optional output file path.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate":
        spec = load_workflow_spec(args.workflow, workspace_override=args.workspace)
        engine = WorkflowEngine()
        summary = engine.validate(
            spec,
            approve_high_risk=args.approve_high_risk,
            dry_run=not args.approve_high_risk,
        )
        print(json.dumps(summary, indent=2))
        return 0 if summary["valid"] else 1

    if args.command == "run":
        spec = load_workflow_spec(args.workflow, workspace_override=args.workspace)
        engine = WorkflowEngine(audit_db=args.audit_db)
        report = engine.run(
            spec,
            dry_run=args.dry_run,
            approved_steps=set(args.approve_step),
            approve_high_risk=args.approve_high_risk,
            max_workers=args.max_workers,
        )
        rendered = (
            render_markdown_report(report)
            if args.format == "markdown"
            else format_report_json(report)
        )
        if args.output:
            write_report_file(rendered, args.output)
        print(rendered.rstrip("\n"))
        return 0 if report.status == "passed" else 1

    if args.command == "history":
        store = AuditStore(args.audit_db)
        print(json.dumps(store.list_runs(limit=args.limit), indent=2))
        return 0

    if args.command == "schema":
        rendered = json.dumps(export_workflow_json_schema(), indent=2)
        if args.output:
            write_report_file(rendered, args.output)
        print(rendered)
        return 0

    if args.command == "metrics":
        snapshot = collect_workflow_metrics(args.audit_db)
        rendered = (
            json.dumps(snapshot, indent=2)
            if args.format == "json"
            else render_prometheus_metrics(snapshot).rstrip("\n")
        )
        if args.output:
            write_report_file(rendered + "\n", args.output)
        print(rendered)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
