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
import sqlite3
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
_DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(?:DROP\s+(?:TABLE|VIEW|INDEX|TRIGGER)|TRUNCATE\s+TABLE|DELETE\s+FROM)\b",
    re.IGNORECASE,
)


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


def _find_unused_imports(tree: ast.Module) -> list[tuple[int, str]]:
    """Identify top-level imported symbols unused in the module AST."""
    imported: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if not bound.startswith("_"):
                    imported.setdefault(bound, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                if not bound.startswith("_"):
                    imported.setdefault(bound, node.lineno)

    if not imported:
        return []

    referenced: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Store):
            referenced.add(node.id)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                referenced.add(elt.value)

    return [
        (lineno, name)
        for name, lineno in sorted(imported.items(), key=lambda item: (item[1], item[0]))
        if name not in referenced
    ]


def _lint_python_style(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    target = resolve_confined_path(workspace_root, str(params.get("target_path", ".")))
    max_line_length = int(params.get("max_line_length", 100))
    require_docstrings = bool(params.get("require_docstrings", False))

    if not target.exists() or not target.is_dir():
        return ToolResult(
            tool_name="lint_python_style",
            status="failed",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"Target directory not found: {target}",
        )

    files_checked = 0
    violations: list[str] = []
    for path in sorted(target.rglob("*.py")):
        if any(part in {".git", "__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        files_checked += 1
        rel = path.relative_to(workspace_root).as_posix()
        content = path.read_text(encoding="utf-8")

        for lineno, line in enumerate(content.splitlines(), start=1):
            if line.rstrip(" ") != line:
                violations.append(f"{rel}:{lineno}: trailing whitespace")
            if "\t" in line:
                violations.append(f"{rel}:{lineno}: tab character in indentation or line")
            if len(line) > max_line_length:
                violations.append(
                    f"{rel}:{lineno}: line length {len(line)} exceeds {max_line_length}"
                )

        try:
            tree = ast.parse(content, filename=rel)
        except SyntaxError as exc:
            violations.append(f"{rel}:{exc.lineno}: syntax error ({exc.msg})")
            continue

        for lineno, name in _find_unused_imports(tree):
            violations.append(f"{rel}:{lineno}: unused import '{name}'")

        if require_docstrings:
            if ast.get_docstring(tree) is None and content.strip():
                violations.append(f"{rel}:1: missing module docstring")
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if node.name.startswith("_"):
                        continue
                    if ast.get_docstring(node) is None:
                        violations.append(
                            f"{rel}:{node.lineno}: missing docstring on '{node.name}'"
                        )

    status = "succeeded" if not violations else "failed"
    summary = (
        f"Linted {files_checked} Python file(s) with zero style violations."
        if not violations
        else f"Found {len(violations)} style violation(s) across {files_checked} Python file(s)."
    )
    return ToolResult(
        tool_name="lint_python_style",
        status=status,
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=summary,
        outputs={
            "files_checked": files_checked,
            "violation_count": len(violations),
            "violations": violations[:50],
        },
    )


def _read_csv_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return list(reader.fieldnames or []), list(reader)


def _diff_csv_snapshots(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    baseline_path = resolve_confined_path(workspace_root, str(params["baseline_path"]))
    candidate_path = resolve_confined_path(workspace_root, str(params["candidate_path"]))
    key_column = params.get("key_column")
    fail_on_schema_change = bool(params.get("fail_on_schema_change", True))
    fail_on_value_changes = bool(params.get("fail_on_value_changes", False))
    max_row_delta_pct = params.get("max_row_delta_pct")

    for label, path in (("baseline", baseline_path), ("candidate", candidate_path)):
        if not path.exists() or not path.is_file():
            return ToolResult(
                tool_name="diff_csv_snapshots",
                status="failed",
                duration_ms=round((time.perf_counter() - start) * 1000, 3),
                summary=f"CSV {label} file not found: {path}",
            )

    base_cols, base_rows = _read_csv_rows(baseline_path)
    cand_cols, cand_rows = _read_csv_rows(candidate_path)

    added_cols = [c for c in cand_cols if c not in base_cols]
    removed_cols = [c for c in base_cols if c not in cand_cols]
    schema_changed = bool(added_cols or removed_cols or base_cols != cand_cols)

    base_count = len(base_rows)
    cand_count = len(cand_rows)
    if base_count > 0:
        row_delta_pct = round((abs(cand_count - base_count) / base_count) * 100.0, 2)
    else:
        row_delta_pct = 0.0 if cand_count == 0 else 100.0

    added_keys: list[str] = []
    removed_keys: list[str] = []
    changed_rows: list[dict[str, Any]] = []
    violations: list[str] = []

    if fail_on_schema_change and (added_cols or removed_cols):
        violations.append(
            f"Schema mismatch (added={added_cols}, removed={removed_cols})."
        )

    if max_row_delta_pct is not None and row_delta_pct > float(max_row_delta_pct):
        violations.append(
            f"Row count delta {row_delta_pct}% exceeds max_row_delta_pct={float(max_row_delta_pct)}%."
        )

    if key_column is not None:
        key_col = str(key_column)
        if key_col not in base_cols or key_col not in cand_cols:
            violations.append(f"Key column '{key_col}' must exist in both CSV snapshots.")
        else:
            base_map = {(row.get(key_col) or "").strip(): row for row in base_rows}
            cand_map = {(row.get(key_col) or "").strip(): row for row in cand_rows}
            added_keys = sorted(set(cand_map) - set(base_map))
            removed_keys = sorted(set(base_map) - set(cand_map))
            shared_cols = [c for c in base_cols if c in cand_cols and c != key_col]
            for key in sorted(set(base_map) & set(cand_map)):
                diffs = {}
                for col in shared_cols:
                    b_val = base_map[key].get(col, "")
                    c_val = cand_map[key].get(col, "")
                    if b_val != c_val:
                        diffs[col] = {"baseline": b_val, "candidate": c_val}
                if diffs:
                    changed_rows.append({"key": key, "changes": diffs})
            if fail_on_value_changes and changed_rows:
                violations.append(
                    f"Detected {len(changed_rows)} modified row(s) with fail_on_value_changes=True."
                )

    status = "succeeded" if not violations else "failed"
    summary = (
        f"Compared CSV snapshots ({base_count} -> {cand_count} rows, "
        f"delta={row_delta_pct}%, changed_rows={len(changed_rows)})."
        if not violations
        else "; ".join(violations)
    )
    return ToolResult(
        tool_name="diff_csv_snapshots",
        status=status,
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=summary,
        outputs={
            "baseline_rows": base_count,
            "candidate_rows": cand_count,
            "row_delta_pct": row_delta_pct,
            "schema_changed": schema_changed,
            "added_columns": added_cols,
            "removed_columns": removed_cols,
            "added_keys": added_keys,
            "removed_keys": removed_keys,
            "changed_rows": changed_rows,
            "violations": violations,
        },
    )


def _verify_sql_schema(
    workspace_root: Path, params: dict[str, Any], timeout_seconds: float, dry_run: bool
) -> ToolResult:
    start = time.perf_counter()
    sql_path = resolve_confined_path(workspace_root, str(params["sql_path"]))
    required_tables = [str(t) for t in params.get("required_tables", [])]
    required_columns: dict[str, list[str]] = {
        str(tbl): [str(col) for col in cols]
        for tbl, cols in dict(params.get("required_columns", {})).items()
    }
    require_primary_key = bool(params.get("require_primary_key", True))
    forbid_destructive_ddl = bool(params.get("forbid_destructive_ddl", True))

    if not sql_path.exists() or not sql_path.is_file():
        return ToolResult(
            tool_name="verify_sql_schema",
            status="failed",
            duration_ms=round((time.perf_counter() - start) * 1000, 3),
            summary=f"SQL schema file not found: {sql_path}",
        )

    sql_text = sql_path.read_text(encoding="utf-8")
    violations: list[str] = []
    destructive_hits = _DESTRUCTIVE_SQL_RE.findall(sql_text)
    if forbid_destructive_ddl and destructive_hits:
        violations.append(
            f"Forbidden destructive SQL statement(s) detected: {sorted(set(destructive_hits))}"
        )

    tables_schema: dict[str, list[dict[str, Any]]] = {}
    if not violations:
        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(sql_text)
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            for (table_name,) in rows:
                pragma_rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
                tables_schema[table_name] = [
                    {
                        "name": col_row[1],
                        "type": col_row[2],
                        "notnull": bool(col_row[3]),
                        "pk": bool(col_row[5]),
                    }
                    for col_row in pragma_rows
                ]
        except sqlite3.Error as exc:
            violations.append(f"SQL schema execution error: {exc}")
        finally:
            conn.close()

    missing_tables = [tbl for tbl in required_tables if tbl not in tables_schema]
    if missing_tables:
        violations.append(f"Missing required table(s): {missing_tables}")

    missing_columns: dict[str, list[str]] = {}
    for tbl, expected_cols in required_columns.items():
        if tbl not in tables_schema:
            missing_columns[tbl] = expected_cols
            continue
        present = {col["name"] for col in tables_schema[tbl]}
        absent = [col for col in expected_cols if col not in present]
        if absent:
            missing_columns[tbl] = absent
    if missing_columns:
        violations.append(f"Missing required columns: {missing_columns}")

    tables_without_pk: list[str] = []
    if require_primary_key:
        for tbl, cols in tables_schema.items():
            if not any(col["pk"] for col in cols):
                tables_without_pk.append(tbl)
        if tables_without_pk:
            violations.append(f"Table(s) missing primary key: {tables_without_pk}")

    status = "succeeded" if not violations else "failed"
    summary = (
        f"Verified {len(tables_schema)} SQL table(s) in '{sql_path.relative_to(workspace_root)}'."
        if not violations
        else "; ".join(violations)
    )
    return ToolResult(
        tool_name="verify_sql_schema",
        status=status,
        duration_ms=round((time.perf_counter() - start) * 1000, 3),
        summary=summary,
        outputs={
            "tables": tables_schema,
            "missing_tables": missing_tables,
            "missing_columns": missing_columns,
            "tables_without_pk": tables_without_pk,
            "destructive_statements": destructive_hits,
            "violations": violations,
        },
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
    registry.register(
        ToolDefinition(
            name="lint_python_style",
            description="Check Python files for formatting, line length, unused imports, and docstrings.",
            required_params=(),
            handler=_lint_python_style,
        )
    )
    registry.register(
        ToolDefinition(
            name="diff_csv_snapshots",
            description="Compare two CSV snapshots for schema drift, row count delta, and key-level changes.",
            required_params=("baseline_path", "candidate_path"),
            handler=_diff_csv_snapshots,
        )
    )
    registry.register(
        ToolDefinition(
            name="verify_sql_schema",
            description="Validate SQL DDL syntax, destructive statement bans, required tables/columns, and primary keys.",
            required_params=("sql_path",),
            handler=_verify_sql_schema,
        )
    )
    return registry
