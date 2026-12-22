"""Guardrailed remediation policy checks, execution runner, and SQLite audit store."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterator

from .models import (
    GuardrailViolationError,
    IncidentCase,
    RemediationAction,
    RemediationExecution,
    format_utc_timestamp,
)
from datetime import datetime, timezone


FORBIDDEN_SHELL_CHARS = (";", "|", "&", "`", "$", ">", "<", "\n", "\r")
FORBIDDEN_PATH_TOKENS = (".env", ".pem", ".key", "secrets/")


class RemediationPolicyGuard:
    """Policy engine enforcing workspace confinement, command allowlists, and approval gates."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        allowed_executables: tuple[str, ...] = ("python", "python3"),
        timeout_seconds: float = 30.0,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.allowed_executables = allowed_executables
        self.timeout_seconds = timeout_seconds

    def validate_path(self, raw_path: str | Path) -> Path:
        """Resolve a path inside workspace_root and reject traversal or secret targets."""
        candidate_text = str(raw_path).strip()
        lowered = candidate_text.lower()
        for forbidden in FORBIDDEN_PATH_TOKENS:
            if forbidden in lowered:
                raise GuardrailViolationError(
                    f"Access to sensitive path token {forbidden!r} is forbidden: {candidate_text}"
                )
        target = (self.workspace_root / candidate_text).resolve()
        try:
            target.relative_to(self.workspace_root)
        except ValueError as exc:
            raise GuardrailViolationError(
                f"Path escapes workspace root {self.workspace_root}: {raw_path}"
            ) from exc
        return target

    def validate_command(self, tokens: list[str]) -> list[str]:
        """Validate tokenized command against executable allowlist and shell metacharacters."""
        if not tokens:
            raise GuardrailViolationError("Remediation command cannot be empty.")

        executable = Path(tokens[0]).name
        if executable not in self.allowed_executables:
            raise GuardrailViolationError(
                f"Executable {tokens[0]!r} is not in allowlist {self.allowed_executables}."
            )

        for token in tokens:
            for char in FORBIDDEN_SHELL_CHARS:
                if char in token:
                    raise GuardrailViolationError(
                        f"Forbidden shell metacharacter {char!r} found in command token {token!r}."
                    )
            lowered = token.lower()
            for forbidden in FORBIDDEN_PATH_TOKENS:
                if forbidden in lowered:
                    raise GuardrailViolationError(
                        f"Sensitive path reference {forbidden!r} blocked in argument {token!r}."
                    )
            if token.startswith("/") or ".." in Path(token).parts:
                if token != sys.executable:
                    raise GuardrailViolationError(
                        f"Absolute or parent-traversal path argument blocked: {token!r}"
                    )

        normalized = list(tokens)
        if executable in ("python", "python3"):
            normalized[0] = sys.executable
        return normalized

    def authorize_action(
        self,
        action: RemediationAction,
        *,
        dry_run: bool,
        approved_actions: set[str] | None = None,
    ) -> list[str]:
        """Validate command safety and enforce approval gate for non-dry-run high-impact steps."""
        normalized_cmd = self.validate_command(action.command)
        approved = approved_actions or set()
        if not dry_run and action.requires_approval and action.action_id not in approved:
            raise GuardrailViolationError(
                f"Remediation action {action.action_id!r} ({action.risk_level}) requires explicit approval."
            )
        return normalized_cmd


def _compute_audit_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class TriageAuditStore:
    """SQLite audit ledger persisting correlated incidents and remediation executions."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                yield conn

    def _init_schema(self) -> None:
        with self._transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS triage_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    pipeline TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS remediation_executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    dry_run INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    returncode INTEGER NOT NULL,
                    command_json TEXT NOT NULL,
                    stdout TEXT NOT NULL,
                    stderr TEXT NOT NULL,
                    executed_at TEXT NOT NULL,
                    audit_hash TEXT NOT NULL
                )
                """
            )

    def record_incident(self, incident: IncidentCase, *, recorded_at: str) -> None:
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO triage_incidents (
                    incident_id, pipeline, severity, title,
                    window_start, window_end, payload_json, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident.incident_id,
                    incident.pipeline,
                    incident.severity,
                    incident.title,
                    format_utc_timestamp(incident.window_start),
                    format_utc_timestamp(incident.window_end),
                    json.dumps(incident.to_dict(), sort_keys=True),
                    recorded_at,
                ),
            )

    def record_execution(self, execution: RemediationExecution) -> None:
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO remediation_executions (
                    incident_id, action_id, title, risk_level, dry_run, status,
                    returncode, command_json, stdout, stderr, executed_at, audit_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution.incident_id,
                    execution.action_id,
                    execution.title,
                    execution.risk_level,
                    1 if execution.dry_run else 0,
                    execution.status,
                    execution.returncode,
                    json.dumps(execution.command),
                    execution.stdout,
                    execution.stderr,
                    execution.executed_at,
                    execution.audit_hash,
                ),
            )

    def list_history(self, *, limit: int = 20) -> dict[str, list[dict[str, Any]]]:
        with self._transaction() as conn:
            incidents = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT incident_id, pipeline, severity, title, window_start, window_end, recorded_at
                    FROM triage_incidents
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            ]
            executions = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT incident_id, action_id, title, risk_level, dry_run, status,
                           returncode, executed_at, audit_hash
                    FROM remediation_executions
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            ]
        return {"incidents": incidents, "executions": executions}


class RemediationRunner:
    """Executes or simulates matched runbook remediation actions under policy guardrails."""

    def __init__(
        self,
        guard: RemediationPolicyGuard,
        *,
        audit_store: TriageAuditStore | None = None,
    ) -> None:
        self.guard = guard
        self.audit_store = audit_store

    def run_action(
        self,
        incident_id: str,
        action: RemediationAction,
        *,
        dry_run: bool = True,
        approved_actions: set[str] | None = None,
    ) -> RemediationExecution:
        """Simulate or execute a single remediation action and optionally log it."""
        executed_at = format_utc_timestamp(datetime.now(timezone.utc))
        try:
            cmd = self.guard.authorize_action(
                action,
                dry_run=dry_run,
                approved_actions=approved_actions,
            )
        except GuardrailViolationError as exc:
            execution = self._build_execution(
                incident_id=incident_id,
                action=action,
                command=action.command,
                dry_run=dry_run,
                status="blocked",
                returncode=1,
                stdout="",
                stderr=str(exc),
                executed_at=executed_at,
            )
            if self.audit_store is not None:
                self.audit_store.record_execution(execution)
            return execution

        if dry_run:
            execution = self._build_execution(
                incident_id=incident_id,
                action=action,
                command=cmd,
                dry_run=True,
                status="simulated",
                returncode=0,
                stdout=f"[DRY-RUN] Verified command: {' '.join(cmd)}",
                stderr="",
                executed_at=executed_at,
            )
            if self.audit_store is not None:
                self.audit_store.record_execution(execution)
            return execution

        completed = subprocess.run(
            cmd,
            cwd=str(self.guard.workspace_root),
            capture_output=True,
            text=True,
            timeout=self.guard.timeout_seconds,
            check=False,
        )
        status = "succeeded" if completed.returncode == 0 else "failed"
        execution = self._build_execution(
            incident_id=incident_id,
            action=action,
            command=cmd,
            dry_run=False,
            status=status,
            returncode=completed.returncode,
            stdout=completed.stdout.strip(),
            stderr=completed.stderr.strip(),
            executed_at=executed_at,
        )
        if self.audit_store is not None:
            self.audit_store.record_execution(execution)
        return execution

    @staticmethod
    def _build_execution(
        *,
        incident_id: str,
        action: RemediationAction,
        command: list[str],
        dry_run: bool,
        status: str,
        returncode: int,
        stdout: str,
        stderr: str,
        executed_at: str,
    ) -> RemediationExecution:
        audit_hash = _compute_audit_hash(
            {
                "incident_id": incident_id,
                "action_id": action.action_id,
                "command": command,
                "dry_run": dry_run,
                "status": status,
                "returncode": returncode,
                "executed_at": executed_at,
            }
        )
        return RemediationExecution(
            incident_id=incident_id,
            action_id=action.action_id,
            title=action.title,
            command=list(command),
            risk_level=action.risk_level,
            dry_run=dry_run,
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            executed_at=executed_at,
            audit_hash=audit_hash,
        )
