"""Structured operational tool registry for repository, data, test, and hygiene checks."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Callable
import csv
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

from .guardrails import resolve_confined_path
from .models import ToolResult

ToolHandler = Callable[[Path, dict[str, Any], float, bool], ToolResult]

_SECRET_PATTERN = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----|sk-[A-Za-z0-9]{24,})"
)
_UNITTEST_RAN_RE = re.compile(r"Ran (\d+) tests? in ([0-9.]+)s")


@dataclass(frozen=True)
class ToolDefinition:
    """Metadata and parameter contract for a registered workflow tool."""

    name: str
    description: str
    required_params: tuple[str, ...]
    handler: ToolHandler


def _inspect_repo(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    target = resolve_confined_path(workspace_root, str(params.get("target_path", ".")))
    max_file_kb = int(params.get("max_file_kb", 512))

    if not target.exists() or not target.is_dir():
        return ToolResult(
            tool_name="inspect_repo",
            status="failed",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"Target directory does not exist: {target}",
        )

    ext_counts: Counter[str] = Counter()
    oversized: list[str] = []
    total_files = 0
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in {".git", "__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        total_files += 1
        ext = path.suffix.lower() or "<no_ext>"
        ext_counts[ext] += 1
        size_kb = path.stat().st_size / 1024.0
        if size_kb > max_file_kb:
            oversized.append(f"{path.relative_to(workspace_root).as_posix()} ({size_kb:.1f} KB)")

    git_clean: bool | None = None
    git_dirty_files: list[str] = []
    if (target / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(target), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode == 0:
            lines = [line for line in proc.stdout.splitlines() if line.strip()]
            git_dirty_files = lines
            git_clean = len(lines) == 0

    status = "succeeded" if not oversized else "failed"
    summary = (
        f"Scanned {total_files} files across {len(ext_counts)} extensions"
        + (f"; {len(oversized)} oversized file(s)." if oversized else ".")
    )
    return ToolResult(
        tool_name="inspect_repo",
        status=status,
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=summary,
        outputs={
            "total_files": total_files,
            "extensions": dict(sorted(ext_counts.items())),
            "oversized_files": oversized,
            "git_clean": git_clean,
            "git_dirty_entries": git_dirty_files,
        },
    )


def _validate_csv_dataset(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    dataset_path = resolve_confined_path(workspace_root, str(params["dataset_path"]))
    required_columns = [str(col) for col in params.get("required_columns", [])]
    unique_columns = [str(col) for col in params.get("unique_columns", [])]
    max_null_pct = float(params.get("max_null_pct", 5.0))
    min_rows = int(params.get("min_rows", 1))

    if not dataset_path.exists() or not dataset_path.is_file():
        return ToolResult(
            tool_name="validate_csv_dataset",
            status="failed",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"CSV dataset not found: {dataset_path}",
        )

    with dataset_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)

    failures: list[str] = []
    missing_cols = [col for col in required_columns if col not in fieldnames]
    if missing_cols:
        failures.append(f"Missing required column(s): {missing_cols}")
    if len(rows) < min_rows:
        failures.append(f"Row count {len(rows)} is below min_rows={min_rows}.")

    null_rates: dict[str, float] = {}
    if rows and fieldnames:
        for col in fieldnames:
            null_count = sum(1 for row in rows if (row.get(col) or "").strip() == "")
            pct = round((null_count / len(rows)) * 100.0, 2)
            null_rates[col] = pct
            if pct > max_null_pct:
                failures.append(
                    f"Column '{col}' null rate {pct}% exceeds max_null_pct={max_null_pct}%."
                )

    for col in unique_columns:
        if col not in fieldnames:
            failures.append(f"Unique column '{col}' missing from CSV header.")
            continue
        vals = [(row.get(col) or "").strip() for row in rows]
        dupes = len(vals) - len(set(vals))
        if dupes > 0:
            failures.append(f"Column '{col}' contains {dupes} duplicate value(s).")

    status = "succeeded" if not failures else "failed"
    summary = (
        f"Validated {len(rows)} rows across {len(fieldnames)} columns with zero violations."
        if not failures
        else "; ".join(failures)
    )
    return ToolResult(
        tool_name="validate_csv_dataset",
        status=status,
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=summary,
        outputs={
            "row_count": len(rows),
            "columns": fieldnames,
            "null_rates_pct": null_rates,
            "violations": failures,
        },
    )


def _check_code_hygiene(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    target = resolve_confined_path(workspace_root, str(params.get("target_path", ".")))
    if not target.exists() or not target.is_dir():
        return ToolResult(
            tool_name="check_code_hygiene",
            status="failed",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"Target directory not found: {target}",
        )

    py_files_checked = 0
    syntax_errors: list[str] = []
    secret_findings: list[str] = []

    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in {".git", "__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        rel = path.relative_to(workspace_root).as_posix()
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        if _SECRET_PATTERN.search(content):
            secret_findings.append(rel)

        if path.suffix.lower() == ".py":
            py_files_checked += 1
            try:
                ast.parse(content, filename=rel)
            except SyntaxError as exc:
                syntax_errors.append(f"{rel}:{exc.lineno}: {exc.msg}")

    issues = syntax_errors + [f"Potential credential pattern in {f}" for f in secret_findings]
    status = "succeeded" if not issues else "failed"
    summary = (
        f"Checked {py_files_checked} Python files: AST syntax clean, zero secret patterns."
        if not issues
        else "; ".join(issues)
    )
    return ToolResult(
        tool_name="check_code_hygiene",
        status=status,
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=summary,
        outputs={
            "python_files_checked": py_files_checked,
            "syntax_errors": syntax_errors,
            "secret_findings": secret_findings,
        },
    )


def _run_python_tests(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    tests_dir = resolve_confined_path(workspace_root, str(params.get("tests_dir", "tests")))
    top_dir = resolve_confined_path(workspace_root, str(params.get("target_path", ".")))

    if not tests_dir.exists() or not tests_dir.is_dir():
        return ToolResult(
            tool_name="run_python_tests",
            status="failed",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"Tests directory not found: {tests_dir}",
        )

    if dry_run:
        return ToolResult(
            tool_name="run_python_tests",
            status="succeeded",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"[DRY-RUN] Would run unittest discovery in '{tests_dir.relative_to(workspace_root)}'.",
            outputs={"dry_run": True, "tests_dir": str(tests_dir)},
        )

    start_arg = (
        str(tests_dir.relative_to(top_dir))
        if tests_dir.is_relative_to(top_dir)
        else str(tests_dir)
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            start_arg,
            "-t",
            ".",
            "-v",
        ],
        cwd=str(top_dir),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    combined_output = f"{proc.stdout}\n{proc.stderr}".strip()
    match = _UNITTEST_RAN_RE.search(combined_output)
    tests_ran = int(match.group(1)) if match else 0
    passed = proc.returncode == 0 and tests_ran > 0
    summary = (
        f"Executed {tests_ran} unit test(s) with exit code {proc.returncode}."
        if tests_ran > 0
        else f"Test discovery failed or found 0 tests (exit code {proc.returncode})."
    )
    return ToolResult(
        tool_name="run_python_tests",
        status="succeeded" if passed else "failed",
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=summary,
        outputs={
            "returncode": proc.returncode,
            "tests_ran": tests_ran,
            "output_tail": combined_output.splitlines()[-12:],
        },
    )


def _write_json_report(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    out_path = resolve_confined_path(workspace_root, str(params["output_path"]))
    payload = params.get("payload", {})
    if not isinstance(payload, dict):
        return ToolResult(
            tool_name="write_json_report",
            status="failed",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary="Parameter 'payload' must be a JSON object.",
        )

    if dry_run:
        return ToolResult(
            tool_name="write_json_report",
            status="succeeded",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"[DRY-RUN] Would write JSON report to '{out_path.relative_to(workspace_root)}'.",
            outputs={"dry_run": True, "output_path": str(out_path)},
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return ToolResult(
        tool_name="write_json_report",
        status="succeeded",
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=f"Wrote JSON report to '{out_path.relative_to(workspace_root)}'.",
        outputs={"output_path": str(out_path), "bytes_written": out_path.stat().st_size},
    )


class ToolRegistry:
    """Registry validating parameter contracts and dispatching operational tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, definition: ToolDefinition) -> None:
        self._tools[definition.name] = definition

    @property
    def tool_names(self) -> set[str]:
        return set(self._tools.keys())

    def validate_params(self, tool_name: str, params: dict[str, Any]) -> None:
        defn = self._tools.get(tool_name)
        if defn is None:
            raise ValueError(f"Unregistered tool: {tool_name}")
        missing = [req for req in defn.required_params if req not in params]
        if missing:
            raise ValueError(f"Tool '{tool_name}' missing required parameter(s): {missing}")

    def execute(
        self,
        tool_name: str,
        workspace_root: Path,
        params: dict[str, Any],
        *,
        timeout_seconds: float = 30.0,
        dry_run: bool = False,
    ) -> ToolResult:
        self.validate_params(tool_name, params)
        defn = self._tools[tool_name]
        return defn.handler(workspace_root, params, timeout_seconds, dry_run)


def build_default_registry() -> ToolRegistry:
    """Construct the default Code & Data Ops ToolRegistry."""
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="inspect_repo",
            description="Scan workspace files, extensions, oversized files, and git status.",
            required_params=(),
            handler=_inspect_repo,
        )
    )
    registry.register(
        ToolDefinition(
            name="validate_csv_dataset",
            description="Validate CSV schema, row counts, null rates, and unique keys.",
            required_params=("dataset_path",),
            handler=_validate_csv_dataset,
        )
    )
    registry.register(
        ToolDefinition(
            name="check_code_hygiene",
            description="Verify Python AST syntax and scan files for secret/credential patterns.",
            required_params=(),
            handler=_check_code_hygiene,
        )
    )
    registry.register(
        ToolDefinition(
            name="run_python_tests",
            description="Run unittest discovery safely with bounded timeout.",
            required_params=(),
            handler=_run_python_tests,
        )
    )
    registry.register(
        ToolDefinition(
            name="write_json_report",
            description="Persist structured JSON operational artifact inside workspace.",
            required_params=("output_path", "payload"),
            handler=_write_json_report,
        )
    )
    return registry
