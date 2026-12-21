"""Safety, path-confinement, secret-protection, and approval policy guardrails."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from .models import PolicyDecision, WorkflowStep

SENSITIVE_PATH_PARTS: frozenset[str] = frozenset(
    {".env", ".git", "secrets", "credentials", "id_rsa", "id_ed25519"}
)
SENSITIVE_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx"})
PATH_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "target_path",
        "dataset_path",
        "baseline_path",
        "candidate_path",
        "sql_path",
        "tests_dir",
        "output_path",
        "repo_path",
    }
)
ALLOWED_COMMAND_BINARIES: frozenset[str] = frozenset({"python3", "python", "git", "ruff", "pytest"})
SHELL_METACHARS_RE = re.compile(r"[;&|`$]|\$\(|\n|\r")
FORBIDDEN_GIT_FLAGS: frozenset[str] = frozenset({"--force", "-f", "--hard", "push", "reset", "clean"})

TOOL_RISK_LEVELS: dict[str, str] = {
    "inspect_repo": "low",
    "validate_csv_dataset": "low",
    "check_code_hygiene": "low",
    "lint_python_style": "low",
    "diff_csv_snapshots": "low",
    "verify_sql_schema": "low",
    "run_python_tests": "medium",
    "write_json_report": "high",
}


class GuardrailViolation(ValueError):
    """Raised when a path or command violates workspace confinement or security policy."""


def resolve_confined_path(workspace_root: Path, raw_path: str) -> Path:
    """Resolve raw_path strictly inside workspace_root, rejecting escapes and sensitive targets."""
    if not raw_path or not isinstance(raw_path, str):
        raise GuardrailViolation("Path argument must be a non-empty string.")
    if "\x00" in raw_path:
        raise GuardrailViolation("Null bytes are forbidden in paths.")

    root_resolved = workspace_root.resolve()
    candidate = Path(raw_path)
    resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (root_resolved / candidate).resolve()
    )

    try:
        rel = resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise GuardrailViolation(
            f"Path '{raw_path}' escapes workspace root '{root_resolved}'."
        ) from exc

    for part in rel.parts:
        lowered = part.lower()
        if lowered in SENSITIVE_PATH_PARTS or lowered.startswith(".env"):
            raise GuardrailViolation(f"Access to sensitive path segment '{part}' is blocked.")
    if resolved.suffix.lower() in SENSITIVE_EXTENSIONS:
        raise GuardrailViolation(
            f"Access to sensitive key/certificate file '{resolved.name}' is blocked."
        )
    return resolved


def validate_command_tokens(tokens: list[str]) -> None:
    """Validate an argv command list against the binary allowlist and metacharacter bans."""
    if not tokens:
        raise GuardrailViolation("Command token list cannot be empty.")
    binary = Path(tokens[0]).name.lower()
    if binary not in ALLOWED_COMMAND_BINARIES:
        raise GuardrailViolation(f"Executable '{tokens[0]}' is outside the command allowlist.")

    for tok in tokens:
        if SHELL_METACHARS_RE.search(tok):
            raise GuardrailViolation(f"Disallowed shell metacharacter in argument '{tok}'.")
        if binary == "git" and tok.lower() in FORBIDDEN_GIT_FLAGS:
            raise GuardrailViolation(f"Destructive or mutating git token '{tok}' is blocked.")


class PolicyGuard:
    """Pre-execution guardrail evaluator for workflow steps."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        approved_steps: set[str] | None = None,
        approve_high_risk: bool = False,
        dry_run: bool = False,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.approved_steps = approved_steps or set()
        self.approve_high_risk = approve_high_risk
        self.dry_run = dry_run

    def evaluate(self, step: WorkflowStep, registered_tools: set[str]) -> PolicyDecision:
        """Return a PolicyDecision indicating whether step may execute."""
        if step.tool_name not in registered_tools:
            return PolicyDecision(
                allowed=False,
                reason=f"Unknown tool '{step.tool_name}' is not registered.",
                risk_level="high",
            )

        risk_level = TOOL_RISK_LEVELS.get(step.tool_name, "high")

        for key in PATH_PARAM_KEYS:
            if key in step.params and step.params[key] is not None:
                raw_val = step.params[key]
                try:
                    resolve_confined_path(self.workspace_root, str(raw_val))
                except GuardrailViolation as exc:
                    return PolicyDecision(
                        allowed=False,
                        reason=str(exc),
                        risk_level="high",
                    )

        if "command" in step.params:
            raw_cmd: Any = step.params["command"]
            if not isinstance(raw_cmd, list) or not all(isinstance(x, str) for x in raw_cmd):
                return PolicyDecision(
                    allowed=False,
                    reason="Parameter 'command' must be a list of string tokens.",
                    risk_level="high",
                )
            try:
                validate_command_tokens(raw_cmd)
            except GuardrailViolation as exc:
                return PolicyDecision(
                    allowed=False,
                    reason=str(exc),
                    risk_level="high",
                )

        if step.timeout_seconds <= 0 or step.timeout_seconds > 300:
            return PolicyDecision(
                allowed=False,
                reason="Step timeout_seconds must be within (0, 300].",
                risk_level=risk_level,
            )

        if step.max_retries < 0 or step.max_retries > 5:
            return PolicyDecision(
                allowed=False,
                reason="Step max_retries must be within [0, 5].",
                risk_level=risk_level,
            )

        if step.retry_backoff_seconds < 0 or step.retry_backoff_seconds > 30:
            return PolicyDecision(
                allowed=False,
                reason="Step retry_backoff_seconds must be within [0, 30].",
                risk_level=risk_level,
            )

        if step.retry_backoff_multiplier < 1.0 or step.retry_backoff_multiplier > 10.0:
            return PolicyDecision(
                allowed=False,
                reason="Step retry_backoff_multiplier must be within [1.0, 10.0].",
                risk_level=risk_level,
            )

        needs_approval = step.require_approval or risk_level == "high"
        if needs_approval and not self.dry_run:
            if not (self.approve_high_risk or step.step_id in self.approved_steps):
                return PolicyDecision(
                    allowed=False,
                    reason=(
                        f"Step '{step.step_id}' ({risk_level}-risk / approval-gated) requires "
                        "explicit approval (--approve-high-risk) or dry-run mode."
                    ),
                    risk_level=risk_level,
                )

        return PolicyDecision(
            allowed=True,
            reason="Passed workspace confinement, allowlist, and approval gates.",
            risk_level=risk_level,
        )
