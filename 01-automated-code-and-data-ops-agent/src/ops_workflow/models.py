"""Typed workflow, policy decision, tool execution, and audit report models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class WorkflowStep:
    """Single declarative step inside an operational workflow DAG."""

    step_id: str
    tool_name: str
    params: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    timeout_seconds: float = 30.0
    allow_failure: bool = False
    require_approval: bool = False
    max_retries: int = 0
    retry_backoff_seconds: float = 0.25
    retry_backoff_multiplier: float = 2.0


@dataclass(frozen=True)
class WorkflowSpec:
    """Validated workflow definition loaded from JSON or constructed programmatically."""

    workflow_id: str
    name: str
    description: str
    workspace_root: str
    steps: list[WorkflowStep]


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a step against safety and confinement guardrails."""

    allowed: bool
    reason: str
    risk_level: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "risk_level": self.risk_level,
        }


@dataclass(frozen=True)
class ToolResult:
    """Structured output returned by an operational tool handler."""

    tool_name: str
    status: str
    duration_ms: float
    summary: str
    outputs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "summary": self.summary,
            "outputs": self.outputs,
        }


@dataclass(frozen=True)
class StepExecution:
    """Combined policy and execution record for one workflow step."""

    step_id: str
    tool_name: str
    policy: PolicyDecision
    result: ToolResult
    attempts: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "tool_name": self.tool_name,
            "attempts": self.attempts,
            "policy": self.policy.to_dict(),
            "result": self.result.to_dict(),
        }


@dataclass(frozen=True)
class WorkflowRunReport:
    """End-to-end audit report for a workflow execution."""

    run_id: str
    workflow_id: str
    workflow_name: str
    workspace_root: str
    started_at: str
    finished_at: str
    status: str
    dry_run: bool
    steps_total: int
    steps_succeeded: int
    steps_failed: int
    steps_blocked: int
    steps_skipped: int
    audit_hash: str
    steps: list[StepExecution]
    execution_waves: list[list[str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "workflow_id": self.workflow_id,
            "workflow_name": self.workflow_name,
            "workspace_root": self.workspace_root,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "status": self.status,
            "dry_run": self.dry_run,
            "steps_total": self.steps_total,
            "steps_succeeded": self.steps_succeeded,
            "steps_failed": self.steps_failed,
            "steps_blocked": self.steps_blocked,
            "steps_skipped": self.steps_skipped,
            "audit_hash": self.audit_hash,
            "execution_waves": self.execution_waves,
            "steps": [step.to_dict() for step in self.steps],
        }
