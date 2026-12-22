"""Guardrailed remediation policy checks, execution runner, and SQLite audit store."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from .models import (
    GuardrailViolationError,
    IncidentCase,
    RemediationAction,
    RemediationExecution,
    TriageValidationError,
    VALID_INCIDENT_STATUSES,
    format_utc_timestamp,
)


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
        max_retries_limit: int = 5,
        max_backoff_seconds: float = 30.0,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.allowed_executables = allowed_executables
        self.timeout_seconds = timeout_seconds
        self.max_retries_limit = max_retries_limit
        self.max_backoff_seconds = max_backoff_seconds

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

    def validate_action_bounds(self, action: RemediationAction) -> None:
        """Ensure retry counts and backoff delays stay within configured policy bounds."""
        if action.max_retries < 0 or action.max_retries > self.max_retries_limit:
            raise GuardrailViolationError(
                f"Action {action.action_id!r} max_retries={action.max_retries} exceeds limit {self.max_retries_limit}."
            )
        if action.retry_backoff_seconds < 0.0 or action.retry_backoff_seconds > self.max_backoff_seconds:
            raise GuardrailViolationError(
                f"Action {action.action_id!r} retry_backoff_seconds={action.retry_backoff_seconds} "
                f"exceeds limit {self.max_backoff_seconds}."
            )

    def authorize_action(
        self,
        action: RemediationAction,
        *,
        dry_run: bool,
        approved_actions: set[str] | None = None,
    ) -> list[str]:
        """Validate command safety, retry bounds, and approval gate for high-impact steps."""
        self.validate_action_bounds(action)
        normalized_cmd = self.validate_command(action.command)
        if action.verification_command is not None:
            self.validate_command(action.verification_command)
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
    """SQLite audit ledger persisting deduplicated incidents, lifecycle states, and executions."""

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
                    status TEXT NOT NULL DEFAULT 'open',
                    title TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL DEFAULT 1,
                    resolution_note TEXT NOT NULL DEFAULT '',
                    recorded_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT ''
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
                    attempts INTEGER NOT NULL DEFAULT 1,
                    verified INTEGER,
                    command_json TEXT NOT NULL,
                    stdout TEXT NOT NULL,
                    stderr TEXT NOT NULL,
                    executed_at TEXT NOT NULL,
                    audit_hash TEXT NOT NULL
                )
                """
            )
            self._migrate_columns(conn)

    @staticmethod
    def _migrate_columns(conn: sqlite3.Connection) -> None:
        inc_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(triage_incidents)").fetchall()
        }
        if "status" not in inc_cols:
            conn.execute("ALTER TABLE triage_incidents ADD COLUMN status TEXT NOT NULL DEFAULT 'open'")
        if "occurrence_count" not in inc_cols:
            conn.execute(
                "ALTER TABLE triage_incidents ADD COLUMN occurrence_count INTEGER NOT NULL DEFAULT 1"
            )
        if "resolution_note" not in inc_cols:
            conn.execute(
                "ALTER TABLE triage_incidents ADD COLUMN resolution_note TEXT NOT NULL DEFAULT ''"
            )
        if "updated_at" not in inc_cols:
            conn.execute("ALTER TABLE triage_incidents ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''")

        exec_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(remediation_executions)").fetchall()
        }
        if "attempts" not in exec_cols:
            conn.execute(
                "ALTER TABLE remediation_executions ADD COLUMN attempts INTEGER NOT NULL DEFAULT 1"
            )
        if "verified" not in exec_cols:
            conn.execute("ALTER TABLE remediation_executions ADD COLUMN verified INTEGER")

    def record_incident(self, incident: IncidentCase, *, recorded_at: str) -> None:
        with self._transaction() as conn:
            existing = conn.execute(
                """
                SELECT id, occurrence_count, status
                FROM triage_incidents
                WHERE incident_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (incident.incident_id,),
            ).fetchone()
            payload_json = json.dumps(incident.to_dict(), sort_keys=True)
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO triage_incidents (
                        incident_id, pipeline, severity, status, title,
                        window_start, window_end, payload_json, occurrence_count,
                        resolution_note, recorded_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        incident.incident_id,
                        incident.pipeline,
                        incident.severity,
                        incident.status,
                        incident.title,
                        format_utc_timestamp(incident.window_start),
                        format_utc_timestamp(incident.window_end),
                        payload_json,
                        1,
                        "",
                        recorded_at,
                        recorded_at,
                    ),
                )
            else:
                next_status = existing["status"] if existing["status"] == "resolved" else incident.status
                conn.execute(
                    """
                    UPDATE triage_incidents
                    SET pipeline = ?,
                        severity = ?,
                        status = ?,
                        title = ?,
                        window_start = ?,
                        window_end = ?,
                        payload_json = ?,
                        occurrence_count = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        incident.pipeline,
                        incident.severity,
                        next_status,
                        incident.title,
                        format_utc_timestamp(incident.window_start),
                        format_utc_timestamp(incident.window_end),
                        payload_json,
                        int(existing["occurrence_count"]) + 1,
                        recorded_at,
                        existing["id"],
                    ),
                )

    def update_incident_status(
        self,
        incident_id: str,
        status: str,
        *,
        resolution_note: str = "",
        updated_at: str | None = None,
    ) -> bool:
        if status not in VALID_INCIDENT_STATUSES:
            raise TriageValidationError(
                f"Invalid incident status {status!r}; expected one of {VALID_INCIDENT_STATUSES}."
            )
        ts = updated_at or format_utc_timestamp(datetime.now(timezone.utc))
        with self._transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE triage_incidents
                SET status = ?,
                    resolution_note = CASE WHEN ? != '' THEN ? ELSE resolution_note END,
                    updated_at = ?
                WHERE incident_id = ?
                """,
                (status, resolution_note, resolution_note, ts, incident_id),
            )
            return cursor.rowcount > 0

    def record_execution(self, execution: RemediationExecution) -> None:
        verified_int = None if execution.verified is None else (1 if execution.verified else 0)
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO remediation_executions (
                    incident_id, action_id, title, risk_level, dry_run, status,
                    returncode, attempts, verified, command_json, stdout, stderr,
                    executed_at, audit_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution.incident_id,
                    execution.action_id,
                    execution.title,
                    execution.risk_level,
                    1 if execution.dry_run else 0,
                    execution.status,
                    execution.returncode,
                    execution.attempts,
                    verified_int,
                    json.dumps(execution.command),
                    execution.stdout,
                    execution.stderr,
                    execution.executed_at,
                    execution.audit_hash,
                ),
            )

    def list_history(
        self,
        *,
        limit: int = 20,
        status: str | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        if status is not None and status not in VALID_INCIDENT_STATUSES:
            raise TriageValidationError(
                f"Invalid status filter {status!r}; expected one of {VALID_INCIDENT_STATUSES}."
            )
        with self._transaction() as conn:
            if status is not None:
                incident_rows = conn.execute(
                    """
                    SELECT incident_id, pipeline, severity, status, title,
                           window_start, window_end, occurrence_count,
                           resolution_note, recorded_at, updated_at
                    FROM triage_incidents
                    WHERE status = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (status, limit),
                ).fetchall()
            else:
                incident_rows = conn.execute(
                    """
                    SELECT incident_id, pipeline, severity, status, title,
                           window_start, window_end, occurrence_count,
                           resolution_note, recorded_at, updated_at
                    FROM triage_incidents
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()

            executions = [
                {
                    **dict(row),
                    "verified": None if row["verified"] is None else bool(row["verified"]),
                }
                for row in conn.execute(
                    """
                    SELECT incident_id, action_id, title, risk_level, dry_run, status,
                           returncode, attempts, verified, executed_at, audit_hash
                    FROM remediation_executions
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            ]
        return {
            "incidents": [dict(row) for row in incident_rows],
            "executions": executions,
        }


def derive_incident_status(executions: list[RemediationExecution], *, dry_run: bool) -> str:
    """Derive incident lifecycle status from its remediation execution outcomes."""
    if not executions:
        return "open"
    if any(item.status == "failed" or item.verified is False for item in executions):
        return "failed"
    if any(item.status == "blocked" for item in executions):
        return "needs_approval"
    if not dry_run and all(item.status == "succeeded" for item in executions):
        return "mitigated"
    return "open"


class RemediationRunner:
    """Executes or simulates matched runbook remediation actions under policy guardrails."""

    def __init__(
        self,
        guard: RemediationPolicyGuard,
        *,
        audit_store: TriageAuditStore | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.guard = guard
        self.audit_store = audit_store
        self.sleep_fn = sleep_fn

    def run_action(
        self,
        incident_id: str,
        action: RemediationAction,
        *,
        dry_run: bool = True,
        approved_actions: set[str] | None = None,
        verify: bool = False,
    ) -> RemediationExecution:
        """Simulate or execute a single remediation action with retries and optional verification."""
        executed_at = format_utc_timestamp(datetime.now(timezone.utc))
        try:
            cmd = self.guard.authorize_action(
                action,
                dry_run=dry_run,
                approved_actions=approved_actions,
            )
            verify_cmd = (
                self.guard.validate_command(action.verification_command)
                if action.verification_command is not None
                else None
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
                attempts=1,
                verified=None,
            )
            if self.audit_store is not None:
                self.audit_store.record_execution(execution)
            return execution

        if dry_run:
            verify_note = (
                f"; verification ready: {' '.join(verify_cmd)}" if (verify and verify_cmd) else ""
            )
            execution = self._build_execution(
                incident_id=incident_id,
                action=action,
                command=cmd,
                dry_run=True,
                status="simulated",
                returncode=0,
                stdout=f"[DRY-RUN] Verified command: {' '.join(cmd)}{verify_note}",
                stderr="",
                executed_at=executed_at,
                attempts=1,
                verified=True if (verify and verify_cmd) else None,
            )
            if self.audit_store is not None:
                self.audit_store.record_execution(execution)
            return execution

        attempts = 0
        completed: subprocess.CompletedProcess[str] | None = None
        max_attempts = 1 + action.max_retries
        for attempt_idx in range(1, max_attempts + 1):
            attempts = attempt_idx
            completed = subprocess.run(
                cmd,
                cwd=str(self.guard.workspace_root),
                capture_output=True,
                text=True,
                timeout=self.guard.timeout_seconds,
                check=False,
            )
            if completed.returncode == 0:
                break
            if attempt_idx < max_attempts and action.retry_backoff_seconds > 0:
                delay = action.retry_backoff_seconds * (2 ** (attempt_idx - 1))
                self.sleep_fn(delay)

        assert completed is not None
        status = "succeeded" if completed.returncode == 0 else "failed"
        stdout = completed.stdout.strip()
        stderr = completed.stderr.strip()
        verified: bool | None = None

        if status == "succeeded" and verify and verify_cmd is not None:
            verify_proc = subprocess.run(
                verify_cmd,
                cwd=str(self.guard.workspace_root),
                capture_output=True,
                text=True,
                timeout=self.guard.timeout_seconds,
                check=False,
            )
            verified = verify_proc.returncode == 0
            if verify_proc.stdout.strip():
                stdout = f"{stdout}\n[VERIFY] {verify_proc.stdout.strip()}".strip()
            if not verified:
                status = "failed"
                verify_err = verify_proc.stderr.strip() or f"Verification exited with code {verify_proc.returncode}."
                stderr = f"{stderr}\n[VERIFY] {verify_err}".strip()

        execution = self._build_execution(
            incident_id=incident_id,
            action=action,
            command=cmd,
            dry_run=False,
            status=status,
            returncode=completed.returncode,
            stdout=stdout,
            stderr=stderr,
            executed_at=executed_at,
            attempts=attempts,
            verified=verified,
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
        attempts: int,
        verified: bool | None,
    ) -> RemediationExecution:
        audit_hash = _compute_audit_hash(
            {
                "incident_id": incident_id,
                "action_id": action.action_id,
                "command": command,
                "dry_run": dry_run,
                "status": status,
                "returncode": returncode,
                "attempts": attempts,
                "verified": verified,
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
            attempts=attempts,
            verified=verified,
        )
