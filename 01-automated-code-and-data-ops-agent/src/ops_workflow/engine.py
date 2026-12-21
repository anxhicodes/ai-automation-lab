"""DAG workflow parser, dependency scheduler, guardrail gatekeeper, and SQLite audit ledger."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from typing import Any
import uuid

from .guardrails import PolicyGuard
from .models import (
    PolicyDecision,
    StepExecution,
    ToolResult,
    WorkflowRunReport,
    WorkflowSpec,
    WorkflowStep,
)
from .tools import ToolRegistry, build_default_registry


class WorkflowValidationError(ValueError):
    """Raised when a workflow specification is malformed or has an invalid DAG."""


def load_workflow_spec(
    workflow_path: str | Path, *, workspace_override: str | Path | None = None
) -> WorkflowSpec:
    """Load and validate a WorkflowSpec from a JSON file."""
    path = Path(workflow_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Workflow specification not found: {path}")

    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise WorkflowValidationError("Workflow JSON root must be an object.")

    for req_key in ("workflow_id", "name", "workspace_root", "steps"):
        if req_key not in raw:
            raise WorkflowValidationError(f"Workflow JSON missing required key '{req_key}'.")

    if workspace_override is not None:
        workspace_root = Path(workspace_override).resolve()
    else:
        raw_root = Path(str(raw["workspace_root"]))
        workspace_root = (
            raw_root.resolve()
            if raw_root.is_absolute()
            else (path.parent / raw_root).resolve()
        )

    raw_steps = raw["steps"]
    if not isinstance(raw_steps, list) or not raw_steps:
        raise WorkflowValidationError("Workflow 'steps' must be a non-empty list.")

    steps: list[WorkflowStep] = []
    for entry in raw_steps:
        if not isinstance(entry, dict) or "step_id" not in entry or "tool_name" not in entry:
            raise WorkflowValidationError("Each step must define 'step_id' and 'tool_name'.")
        steps.append(
            WorkflowStep(
                step_id=str(entry["step_id"]),
                tool_name=str(entry["tool_name"]),
                params=dict(entry.get("params", {})),
                depends_on=[str(dep) for dep in entry.get("depends_on", [])],
                timeout_seconds=float(entry.get("timeout_seconds", 30.0)),
                allow_failure=bool(entry.get("allow_failure", False)),
                require_approval=bool(entry.get("require_approval", False)),
                max_retries=int(entry.get("max_retries", 0)),
                retry_backoff_seconds=float(entry.get("retry_backoff_seconds", 0.25)),
                retry_backoff_multiplier=float(entry.get("retry_backoff_multiplier", 2.0)),
            )
        )

    spec = WorkflowSpec(
        workflow_id=str(raw["workflow_id"]),
        name=str(raw["name"]),
        description=str(raw.get("description", "")),
        workspace_root=str(workspace_root),
        steps=steps,
    )
    validate_workflow_dag(spec)
    return spec


def compute_execution_waves(spec: WorkflowSpec) -> list[list[WorkflowStep]]:
    """Group workflow steps into deterministic parallelizable topological waves."""
    by_id: dict[str, WorkflowStep] = {}
    order_index: dict[str, int] = {}
    for idx, step in enumerate(spec.steps):
        if step.step_id in by_id:
            raise WorkflowValidationError(f"Duplicate step_id '{step.step_id}'.")
        by_id[step.step_id] = step
        order_index[step.step_id] = idx

    in_degree: dict[str, int] = {step.step_id: 0 for step in spec.steps}
    dependents: dict[str, list[str]] = {step.step_id: [] for step in spec.steps}

    for step in spec.steps:
        seen_deps: set[str] = set()
        for dep in step.depends_on:
            if dep not in by_id:
                raise WorkflowValidationError(
                    f"Step '{step.step_id}' depends on unknown step '{dep}'."
                )
            if dep == step.step_id:
                raise WorkflowValidationError(f"Step '{step.step_id}' cannot depend on itself.")
            if dep in seen_deps:
                continue
            seen_deps.add(dep)
            in_degree[step.step_id] += 1
            dependents[dep].append(step.step_id)

    current_wave_ids = [
        step.step_id for step in spec.steps if in_degree[step.step_id] == 0
    ]
    waves: list[list[WorkflowStep]] = []
    processed = 0

    while current_wave_ids:
        wave_steps = [by_id[step_id] for step_id in current_wave_ids]
        waves.append(wave_steps)
        processed += len(wave_steps)

        next_wave_ids: list[str] = []
        for step_id in current_wave_ids:
            for child in dependents[step_id]:
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    next_wave_ids.append(child)
        current_wave_ids = sorted(next_wave_ids, key=lambda sid: order_index[sid])

    if processed != len(spec.steps):
        raise WorkflowValidationError("Workflow dependencies contain a cycle.")
    return waves


def validate_workflow_dag(spec: WorkflowSpec) -> list[WorkflowStep]:
    """Verify unique step IDs, valid dependencies, and acyclicity; return topological order."""
    return [step for wave in compute_execution_waves(spec) for step in wave]


def export_workflow_json_schema(registry: ToolRegistry | None = None) -> dict[str, Any]:
    """Generate a JSON Schema (Draft 2020-12) describing workflow specifications."""
    active_registry = registry or build_default_registry()
    tool_enum = sorted(active_registry.tool_names)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/anxhicodes/ai-automation-lab/schemas/workflow.schema.json",
        "title": "Code & Data Operations Workflow Specification",
        "type": "object",
        "additionalProperties": False,
        "required": ["workflow_id", "name", "workspace_root", "steps"],
        "properties": {
            "workflow_id": {"type": "string", "minLength": 1},
            "name": {"type": "string", "minLength": 1},
            "description": {"type": "string"},
            "workspace_root": {"type": "string", "minLength": 1},
            "steps": {
                "type": "array",
                "minItems": 1,
                "items": {"$ref": "#/$defs/workflowStep"},
            },
        },
        "$defs": {
            "workflowStep": {
                "type": "object",
                "additionalProperties": False,
                "required": ["step_id", "tool_name"],
                "properties": {
                    "step_id": {"type": "string", "minLength": 1},
                    "tool_name": {"type": "string", "enum": tool_enum},
                    "params": {"type": "object"},
                    "depends_on": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                        "uniqueItems": True,
                    },
                    "timeout_seconds": {
                        "type": "number",
                        "exclusiveMinimum": 0,
                        "maximum": 300,
                        "default": 30.0,
                    },
                    "allow_failure": {"type": "boolean", "default": False},
                    "require_approval": {"type": "boolean", "default": False},
                    "max_retries": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5,
                        "default": 0,
                    },
                    "retry_backoff_seconds": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 30,
                        "default": 0.25,
                    },
                    "retry_backoff_multiplier": {
                        "type": "number",
                        "minimum": 1.0,
                        "maximum": 10.0,
                        "default": 2.0,
                    },
                },
            }
        },
    }


class AuditStore:
    """SQLite persistence layer recording immutable workflow run and step audit trails."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workflow_runs (
                    run_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    workspace_root TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    dry_run INTEGER NOT NULL,
                    steps_total INTEGER NOT NULL,
                    steps_succeeded INTEGER NOT NULL,
                    steps_failed INTEGER NOT NULL,
                    steps_blocked INTEGER NOT NULL,
                    steps_skipped INTEGER NOT NULL,
                    audit_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workflow_step_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
                    step_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    policy_allowed INTEGER NOT NULL,
                    policy_risk TEXT NOT NULL,
                    policy_reason TEXT NOT NULL,
                    result_status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 1,
                    duration_ms REAL NOT NULL,
                    summary TEXT NOT NULL,
                    outputs_json TEXT NOT NULL
                )
                """
            )
            cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(workflow_step_logs)").fetchall()
            }
            if "attempts" not in cols:
                conn.execute(
                    "ALTER TABLE workflow_step_logs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 1"
                )

    def record_run(self, report: WorkflowRunReport) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO workflow_runs (
                    run_id, workflow_id, workflow_name, workspace_root, started_at, finished_at,
                    status, dry_run, steps_total, steps_succeeded, steps_failed,
                    steps_blocked, steps_skipped, audit_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.run_id,
                    report.workflow_id,
                    report.workflow_name,
                    report.workspace_root,
                    report.started_at,
                    report.finished_at,
                    report.status,
                    int(report.dry_run),
                    report.steps_total,
                    report.steps_succeeded,
                    report.steps_failed,
                    report.steps_blocked,
                    report.steps_skipped,
                    report.audit_hash,
                ),
            )
            for step in report.steps:
                conn.execute(
                    """
                    INSERT INTO workflow_step_logs (
                        run_id, step_id, tool_name, policy_allowed, policy_risk, policy_reason,
                        result_status, attempts, duration_ms, summary, outputs_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.run_id,
                        step.step_id,
                        step.tool_name,
                        int(step.policy.allowed),
                        step.policy.risk_level,
                        step.policy.reason,
                        step.result.status,
                        step.attempts,
                        step.result.duration_ms,
                        step.result.summary,
                        json.dumps(step.result.outputs, sort_keys=True),
                    ),
                )

    def list_runs(self, *, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, workflow_id, workflow_name, started_at, finished_at,
                       status, dry_run, steps_total, steps_succeeded, steps_failed,
                       steps_blocked, steps_skipped, audit_hash
                FROM workflow_runs
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {**dict(row), "dry_run": bool(row["dry_run"])}
            for row in rows
        ]


class WorkflowEngine:
    """Executes DAG workflows through PolicyGuard and ToolRegistry with audit logging."""

    def __init__(
        self,
        *,
        registry: ToolRegistry | None = None,
        audit_db: str | Path | None = None,
    ) -> None:
        self.registry = registry or build_default_registry()
        self.audit_store = AuditStore(audit_db) if audit_db else None

    def validate(
        self,
        spec: WorkflowSpec,
        *,
        approved_steps: set[str] | None = None,
        approve_high_risk: bool = False,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Validate DAG topology, tool contracts, and policy guardrails without executing."""
        ordered = validate_workflow_dag(spec)
        waves = compute_execution_waves(spec)
        guard = PolicyGuard(
            spec.workspace_root,
            approved_steps=approved_steps,
            approve_high_risk=approve_high_risk,
            dry_run=dry_run,
        )
        step_checks: list[dict[str, Any]] = []
        all_valid = True
        for step in ordered:
            try:
                self.registry.validate_params(step.tool_name, step.params)
                param_error = None
            except ValueError as exc:
                param_error = str(exc)
                all_valid = False

            decision = guard.evaluate(step, self.registry.tool_names)
            if not decision.allowed:
                all_valid = False
            step_checks.append(
                {
                    "step_id": step.step_id,
                    "tool_name": step.tool_name,
                    "param_error": param_error,
                    "policy": decision.to_dict(),
                }
            )
        return {
            "workflow_id": spec.workflow_id,
            "valid": all_valid,
            "execution_order": [s.step_id for s in ordered],
            "execution_waves": [[s.step_id for s in wave] for wave in waves],
            "steps": step_checks,
        }

    def _execute_step_with_retries(
        self,
        step: WorkflowStep,
        workspace: Path,
        decision: PolicyDecision,
        *,
        dry_run: bool,
        sleep_fn: Callable[[float], None],
    ) -> StepExecution:
        attempts = 0
        last_result = ToolResult(
            tool_name=step.tool_name,
            status="failed",
            duration_ms=0.0,
            summary="Step did not execute.",
        )
        max_attempts = 1 if dry_run else 1 + max(0, step.max_retries)
        for attempt_idx in range(max_attempts):
            attempts = attempt_idx + 1
            try:
                last_result = self.registry.execute(
                    step.tool_name,
                    workspace,
                    step.params,
                    timeout_seconds=step.timeout_seconds,
                    dry_run=dry_run,
                )
            except Exception as exc:
                last_result = ToolResult(
                    tool_name=step.tool_name,
                    status="failed",
                    duration_ms=0.0,
                    summary=f"Tool execution raised {type(exc).__name__}: {exc}",
                )

            if last_result.status == "succeeded" or attempt_idx + 1 >= max_attempts:
                break

            delay = step.retry_backoff_seconds * (step.retry_backoff_multiplier ** attempt_idx)
            if delay > 0:
                sleep_fn(delay)

        return StepExecution(
            step_id=step.step_id,
            tool_name=step.tool_name,
            policy=decision,
            result=last_result,
            attempts=attempts,
        )

    def run(
        self,
        spec: WorkflowSpec,
        *,
        dry_run: bool = False,
        approved_steps: set[str] | None = None,
        approve_high_risk: bool = False,
        max_workers: int = 4,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> WorkflowRunReport:
        """Execute workflow DAG waves in parallel with policy guardrails, retries, and audit logging."""
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1.")

        waves = compute_execution_waves(spec)
        workspace = Path(spec.workspace_root).resolve()
        guard = PolicyGuard(
            workspace,
            approved_steps=approved_steps,
            approve_high_risk=approve_high_risk,
            dry_run=dry_run,
        )

        run_id = f"run-{uuid.uuid4().hex[:12]}"
        started_at = datetime.now(timezone.utc).isoformat()
        executions: list[StepExecution] = []
        halting_failures: set[str] = set()

        for wave in waves:
            wave_results: dict[str, StepExecution] = {}
            runnable: list[tuple[WorkflowStep, PolicyDecision]] = []

            for step in wave:
                failed_deps = [dep for dep in step.depends_on if dep in halting_failures]
                if failed_deps:
                    halting_failures.add(step.step_id)
                    wave_results[step.step_id] = StepExecution(
                        step_id=step.step_id,
                        tool_name=step.tool_name,
                        policy=PolicyDecision(
                            allowed=False,
                            reason=f"Skipped because upstream step(s) {failed_deps} did not succeed.",
                            risk_level="low",
                        ),
                        result=ToolResult(
                            tool_name=step.tool_name,
                            status="skipped",
                            duration_ms=0.0,
                            summary=f"Skipped due to upstream failure/block in {failed_deps}.",
                        ),
                        attempts=0,
                    )
                    continue

                decision = guard.evaluate(step, self.registry.tool_names)
                if not decision.allowed:
                    halting_failures.add(step.step_id)
                    wave_results[step.step_id] = StepExecution(
                        step_id=step.step_id,
                        tool_name=step.tool_name,
                        policy=decision,
                        result=ToolResult(
                            tool_name=step.tool_name,
                            status="blocked",
                            duration_ms=0.0,
                            summary=decision.reason,
                        ),
                        attempts=0,
                    )
                    continue

                runnable.append((step, decision))

            if max_workers == 1 or len(runnable) <= 1:
                for step, decision in runnable:
                    step_exec = self._execute_step_with_retries(
                        step,
                        workspace,
                        decision,
                        dry_run=dry_run,
                        sleep_fn=sleep_fn,
                    )
                    wave_results[step.step_id] = step_exec
            else:
                workers = min(max_workers, len(runnable))
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    future_map = {
                        pool.submit(
                            self._execute_step_with_retries,
                            step,
                            workspace,
                            decision,
                            dry_run=dry_run,
                            sleep_fn=sleep_fn,
                        ): step.step_id
                        for step, decision in runnable
                    }
                    for future, step_id in future_map.items():
                        wave_results[step_id] = future.result()

            for step in wave:
                step_exec = wave_results[step.step_id]
                if step_exec.result.status != "succeeded" and not step.allow_failure:
                    halting_failures.add(step.step_id)
                executions.append(step_exec)

        finished_at = datetime.now(timezone.utc).isoformat()
        succeeded = sum(1 for item in executions if item.result.status == "succeeded")
        failed = sum(1 for item in executions if item.result.status == "failed")
        blocked = sum(1 for item in executions if item.result.status == "blocked")
        skipped = sum(1 for item in executions if item.result.status == "skipped")

        if blocked > 0:
            overall_status = "blocked"
        elif failed > 0:
            overall_status = "failed"
        else:
            overall_status = "passed"

        hash_input = json.dumps(
            {
                "run_id": run_id,
                "workflow_id": spec.workflow_id,
                "status": overall_status,
                "steps": [
                    {
                        "step_id": s.step_id,
                        "status": s.result.status,
                        "allowed": s.policy.allowed,
                        "attempts": s.attempts,
                    }
                    for s in executions
                ],
            },
            sort_keys=True,
        )
        audit_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()

        report = WorkflowRunReport(
            run_id=run_id,
            workflow_id=spec.workflow_id,
            workflow_name=spec.name,
            workspace_root=str(workspace),
            started_at=started_at,
            finished_at=finished_at,
            status=overall_status,
            dry_run=dry_run,
            steps_total=len(executions),
            steps_succeeded=succeeded,
            steps_failed=failed,
            steps_blocked=blocked,
            steps_skipped=skipped,
            audit_hash=audit_hash,
            steps=executions,
            execution_waves=[[step.step_id for step in wave] for wave in waves],
        )
        if self.audit_store is not None:
            self.audit_store.record_run(report)
        return report
