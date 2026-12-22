"""Typed domain models and timestamp/validation helpers for incident triage."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
VALID_SEVERITIES = ("SEV1", "SEV2", "SEV3", "SEV4")
VALID_RISK_LEVELS = ("read_only", "reversible", "high_impact")
VALID_INCIDENT_STATUSES = ("open", "mitigated", "needs_approval", "failed", "resolved")


class TriageValidationError(ValueError):
    """Raised when input logs, metrics, runbooks, or remediation plans fail validation."""


class GuardrailViolationError(PermissionError):
    """Raised when a remediation action violates workspace or command safety policies."""


def parse_utc_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        raise TriageValidationError("Timestamp must be a non-empty ISO-8601 string.")
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise TriageValidationError(f"Invalid ISO-8601 timestamp: {raw!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_timestamp(dt: datetime) -> str:
    """Format a datetime as a canonical UTC ISO-8601 string with Z suffix."""
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class LogEvent:
    """Normalized structured log event emitted by a data pipeline."""

    timestamp: datetime
    pipeline: str
    service: str
    level: str
    event_code: str
    message: str
    run_id: str | None = None
    stage: str | None = None
    duration_ms: float | None = None
    row_count: int | None = None
    error_type: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_signal(self) -> bool:
        """Return True when the log level indicates a warning or failure."""
        return self.level in ("WARNING", "ERROR", "CRITICAL")

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": format_utc_timestamp(self.timestamp),
            "pipeline": self.pipeline,
            "service": self.service,
            "level": self.level,
            "event_code": self.event_code,
            "message": self.message,
            "run_id": self.run_id,
            "stage": self.stage,
            "duration_ms": self.duration_ms,
            "row_count": self.row_count,
            "error_type": self.error_type,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class MetricPoint:
    """Normalized time-series metric sample for a pipeline."""

    timestamp: datetime
    pipeline: str
    metric_name: str
    value: float
    unit: str = ""
    baseline: float | None = None
    threshold_max: float | None = None
    threshold_min: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": format_utc_timestamp(self.timestamp),
            "pipeline": self.pipeline,
            "metric_name": self.metric_name,
            "value": self.value,
            "unit": self.unit,
            "baseline": self.baseline,
            "threshold_max": self.threshold_max,
            "threshold_min": self.threshold_min,
        }


@dataclass(frozen=True)
class MetricAnomaly:
    """Detected threshold breach or statistical drift on a pipeline metric."""

    timestamp: datetime
    pipeline: str
    metric_name: str
    value: float
    baseline: float | None
    threshold_breached: str
    deviation_pct: float | None
    z_score: float | None
    severity_score: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": format_utc_timestamp(self.timestamp),
            "pipeline": self.pipeline,
            "metric_name": self.metric_name,
            "value": self.value,
            "baseline": self.baseline,
            "threshold_breached": self.threshold_breached,
            "deviation_pct": self.deviation_pct,
            "z_score": self.z_score,
            "severity_score": self.severity_score,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class TimelineEvent:
    """Unified chronological timeline entry from correlated logs or metric anomalies."""

    timestamp: datetime
    source: str
    kind: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": format_utc_timestamp(self.timestamp),
            "source": self.source,
            "kind": self.kind,
            "summary": self.summary,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class RemediationAction:
    """Single actionable step extracted from a matched operational runbook."""

    action_id: str
    title: str
    command: list[str]
    risk_level: str
    requires_approval: bool
    verification_hint: str = ""
    max_retries: int = 0
    retry_backoff_seconds: float = 0.0
    verification_command: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action_id": self.action_id,
            "title": self.title,
            "command": list(self.command),
            "risk_level": self.risk_level,
            "requires_approval": self.requires_approval,
            "verification_hint": self.verification_hint,
            "max_retries": self.max_retries,
            "retry_backoff_seconds": self.retry_backoff_seconds,
        }
        if self.verification_command is not None:
            payload["verification_command"] = list(self.verification_command)
        return payload


@dataclass(frozen=True)
class RunbookMatch:
    """Ranked operational runbook section matched to an incident case."""

    runbook_id: str
    title: str
    section: str
    source_path: str
    score: float
    matched_signals: tuple[str, ...]
    summary: str
    remediation_actions: tuple[RemediationAction, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "runbook_id": self.runbook_id,
            "title": self.title,
            "section": self.section,
            "source_path": self.source_path,
            "score": round(self.score, 4),
            "matched_signals": list(self.matched_signals),
            "summary": self.summary,
            "remediation_actions": [action.to_dict() for action in self.remediation_actions],
        }


@dataclass(frozen=True)
class IncidentCase:
    """Correlated data pipeline incident combining log bursts and metric anomalies."""

    incident_id: str
    pipeline: str
    severity: str
    title: str
    window_start: datetime
    window_end: datetime
    affected_services: tuple[str, ...]
    affected_stages: tuple[str, ...]
    run_ids: tuple[str, ...]
    error_codes: tuple[str, ...]
    log_error_count: int
    log_warning_count: int
    anomalies: tuple[MetricAnomaly, ...]
    hypotheses: tuple[str, ...]
    timeline: tuple[TimelineEvent, ...]
    runbook_matches: tuple[RunbookMatch, ...] = ()
    status: str = "open"

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "pipeline": self.pipeline,
            "severity": self.severity,
            "status": self.status,
            "title": self.title,
            "window_start": format_utc_timestamp(self.window_start),
            "window_end": format_utc_timestamp(self.window_end),
            "affected_services": list(self.affected_services),
            "affected_stages": list(self.affected_stages),
            "run_ids": list(self.run_ids),
            "error_codes": list(self.error_codes),
            "log_error_count": self.log_error_count,
            "log_warning_count": self.log_warning_count,
            "anomalies": [anomaly.to_dict() for anomaly in self.anomalies],
            "hypotheses": list(self.hypotheses),
            "timeline": [event.to_dict() for event in self.timeline],
            "runbook_matches": [match.to_dict() for match in self.runbook_matches],
        }


@dataclass(frozen=True)
class RemediationExecution:
    """Outcome record for a simulated or executed remediation action."""

    incident_id: str
    action_id: str
    title: str
    command: list[str]
    risk_level: str
    dry_run: bool
    status: str
    returncode: int
    stdout: str
    stderr: str
    executed_at: str
    audit_hash: str
    attempts: int = 1
    verified: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "action_id": self.action_id,
            "title": self.title,
            "command": list(self.command),
            "risk_level": self.risk_level,
            "dry_run": self.dry_run,
            "status": self.status,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "executed_at": self.executed_at,
            "audit_hash": self.audit_hash,
            "attempts": self.attempts,
            "verified": self.verified,
        }


@dataclass(frozen=True)
class EvalScenarioResult:
    """Evaluation outcome for a single benchmark triage scenario."""

    scenario_id: str
    passed: bool
    expected_incident_count: int
    actual_incident_count: int
    expected_top_severity: str
    actual_top_severity: str | None
    expected_runbook_id: str
    matched_runbook_ids: tuple[str, ...]
    runbook_rank: int | None
    hypothesis_matched: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "passed": self.passed,
            "expected_incident_count": self.expected_incident_count,
            "actual_incident_count": self.actual_incident_count,
            "expected_top_severity": self.expected_top_severity,
            "actual_top_severity": self.actual_top_severity,
            "expected_runbook_id": self.expected_runbook_id,
            "matched_runbook_ids": list(self.matched_runbook_ids),
            "runbook_rank": self.runbook_rank,
            "hypothesis_matched": self.hypothesis_matched,
        }


@dataclass(frozen=True)
class TriageEvaluationReport:
    """Aggregate accuracy and retrieval metrics across triage benchmark scenarios."""

    top_k: int
    scenario_count: int
    pass_rate: float
    incident_count_accuracy: float
    severity_accuracy: float
    hypothesis_hit_rate: float
    runbook_recall_at_k: float
    runbook_mrr: float
    scenarios: tuple[EvalScenarioResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "top_k": self.top_k,
            "scenario_count": self.scenario_count,
            "pass_rate": round(self.pass_rate, 4),
            "incident_count_accuracy": round(self.incident_count_accuracy, 4),
            "severity_accuracy": round(self.severity_accuracy, 4),
            "hypothesis_hit_rate": round(self.hypothesis_hit_rate, 4),
            "runbook_recall_at_k": round(self.runbook_recall_at_k, 4),
            "runbook_mrr": round(self.runbook_mrr, 4),
            "scenarios": [item.to_dict() for item in self.scenarios],
        }


@dataclass(frozen=True)
class IncidentReport:
    """Top-level triage report summarizing correlated incidents and remediation activity."""

    generated_at: str
    total_logs: int
    total_metrics: int
    total_anomalies: int
    incidents: tuple[IncidentCase, ...]
    executions: tuple[RemediationExecution, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        severity_counts = {sev: 0 for sev in VALID_SEVERITIES}
        for incident in self.incidents:
            severity_counts[incident.severity] = severity_counts.get(incident.severity, 0) + 1
        return {
            "generated_at": self.generated_at,
            "total_logs": self.total_logs,
            "total_metrics": self.total_metrics,
            "total_anomalies": self.total_anomalies,
            "incident_count": len(self.incidents),
            "severity_counts": severity_counts,
            "incidents": [incident.to_dict() for incident in self.incidents],
            "executions": [execution.to_dict() for execution in self.executions],
        }
