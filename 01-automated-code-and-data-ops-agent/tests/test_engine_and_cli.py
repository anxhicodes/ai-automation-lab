"""Integration tests for DAG validation, WorkflowEngine execution, audit ledger, and CLI."""

import contextlib
import io
import json
from pathlib import Path
import shutil
import tempfile
import threading
import unittest

from ops_workflow.cli import main
from ops_workflow.engine import (
    AuditStore,
    WorkflowEngine,
    WorkflowValidationError,
    compute_execution_waves,
    export_workflow_json_schema,
    load_workflow_spec,
    validate_workflow_dag,
)
from ops_workflow.models import ToolResult, WorkflowSpec, WorkflowStep
from ops_workflow.tools import ToolDefinition, build_default_registry

EXAMPLE_WORKFLOW = Path(__file__).resolve().parent.parent / "examples" / "repo_and_data_ops.json"
FULL_WORKFLOW = Path(__file__).resolve().parent.parent / "examples" / "full_code_and_data_ops.json"
SAMPLE_WORKSPACE = Path(__file__).resolve().parent.parent / "examples" / "sample_workspace"


class TestEngineAndCLI(unittest.TestCase):
    def test_dag_validation_rejects_cycles_and_missing_deps(self) -> None:
        cyclic = WorkflowSpec(
            workflow_id="cycle",
            name="Cycle",
            description="",
            workspace_root=".",
            steps=[
                WorkflowStep(step_id="a", tool_name="inspect_repo", depends_on=["b"]),
                WorkflowStep(step_id="b", tool_name="inspect_repo", depends_on=["a"]),
            ],
        )
        with self.assertRaises(WorkflowValidationError):
            validate_workflow_dag(cyclic)

        missing = WorkflowSpec(
            workflow_id="missing",
            name="Missing",
            description="",
            workspace_root=".",
            steps=[
                WorkflowStep(step_id="a", tool_name="inspect_repo", depends_on=["ghost"]),
            ],
        )
        with self.assertRaises(WorkflowValidationError):
            validate_workflow_dag(missing)

    def test_workflow_blocks_unapproved_step_and_passes_with_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            ws = tmp_path / "workspace"
            shutil.copytree(SAMPLE_WORKSPACE, ws)
            db_path = tmp_path / "audit.db"

            spec = load_workflow_spec(EXAMPLE_WORKFLOW, workspace_override=ws)
            engine = WorkflowEngine(audit_db=db_path)

            blocked_report = engine.run(spec, dry_run=False, approve_high_risk=False)
            self.assertEqual(blocked_report.status, "blocked")
            self.assertEqual(blocked_report.steps_blocked, 1)
            self.assertEqual(blocked_report.steps_succeeded, 4)

            passed_report = engine.run(spec, dry_run=False, approve_high_risk=True)
            self.assertEqual(passed_report.status, "passed")
            self.assertEqual(passed_report.steps_succeeded, 5)
            self.assertTrue((ws / "reports" / "ops_gate_summary.json").exists())

            runs = AuditStore(db_path).list_runs()
            self.assertEqual(len(runs), 2)

    def test_cli_validate_run_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            ws = tmp_path / "workspace"
            shutil.copytree(SAMPLE_WORKSPACE, ws)
            db_path = tmp_path / "cli_audit.db"
            md_out = tmp_path / "report.md"

            val_buf = io.StringIO()
            with contextlib.redirect_stdout(val_buf):
                code = main(
                    [
                        "validate",
                        "--workflow",
                        str(EXAMPLE_WORKFLOW),
                        "--workspace",
                        str(ws),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(val_buf.getvalue())["valid"])

            run_buf = io.StringIO()
            with contextlib.redirect_stdout(run_buf):
                code = main(
                    [
                        "--audit-db",
                        str(db_path),
                        "run",
                        "--workflow",
                        str(EXAMPLE_WORKFLOW),
                        "--workspace",
                        str(ws),
                        "--approve-high-risk",
                        "--format",
                        "markdown",
                        "--output",
                        str(md_out),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue(md_out.exists())
            self.assertIn("# Workflow Execution Report", run_buf.getvalue())

            hist_buf = io.StringIO()
            with contextlib.redirect_stdout(hist_buf):
                code = main(["--audit-db", str(db_path), "history"])
            self.assertEqual(code, 0)
            history = json.loads(hist_buf.getvalue())
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["status"], "passed")

    def test_parallel_wave_execution_and_retry_backoff_injection(self) -> None:
        registry = build_default_registry()
        lock = threading.Lock()
        call_counts: dict[str, int] = {"flaky": 0, "terminal": 0}
        barrier = threading.Barrier(2, timeout=2.0)

        def flaky_tool(ws: Path, params: dict, timeout: float, dry_run: bool) -> ToolResult:
            with lock:
                call_counts["flaky"] += 1
                attempt = call_counts["flaky"]
            if attempt < 3:
                return ToolResult(
                    tool_name="flaky_probe",
                    status="failed",
                    duration_ms=1.0,
                    summary=f"Transient failure #{attempt}",
                )
            return ToolResult(
                tool_name="flaky_probe",
                status="succeeded",
                duration_ms=1.0,
                summary="Recovered on attempt 3",
            )

        def parallel_probe(ws: Path, params: dict, timeout: float, dry_run: bool) -> ToolResult:
            barrier.wait()
            return ToolResult(
                tool_name="parallel_probe",
                status="succeeded",
                duration_ms=1.0,
                summary="Executed concurrently",
            )

        def always_fail(ws: Path, params: dict, timeout: float, dry_run: bool) -> ToolResult:
            with lock:
                call_counts["terminal"] += 1
            return ToolResult(
                tool_name="always_fail",
                status="failed",
                duration_ms=1.0,
                summary="Injected permanent failure",
            )

        registry.register(ToolDefinition("flaky_probe", "Flaky", (), flaky_tool))
        registry.register(ToolDefinition("parallel_probe", "Parallel", (), parallel_probe))
        registry.register(ToolDefinition("always_fail", "Always fail", (), always_fail))

        sleep_delays: list[float] = []
        spec = WorkflowSpec(
            workflow_id="retry-and-parallel",
            name="Retry and Parallel Test",
            description="",
            workspace_root=str(SAMPLE_WORKSPACE),
            steps=[
                WorkflowStep(step_id="branch_a", tool_name="parallel_probe"),
                WorkflowStep(step_id="branch_b", tool_name="parallel_probe"),
                WorkflowStep(
                    step_id="flaky_step",
                    tool_name="flaky_probe",
                    depends_on=["branch_a", "branch_b"],
                    max_retries=2,
                    retry_backoff_seconds=0.5,
                    retry_backoff_multiplier=2.0,
                ),
                WorkflowStep(
                    step_id="failing_step",
                    tool_name="always_fail",
                    depends_on=["flaky_step"],
                    max_retries=1,
                    retry_backoff_seconds=0.25,
                ),
                WorkflowStep(
                    step_id="downstream_skipped",
                    tool_name="inspect_repo",
                    depends_on=["failing_step"],
                ),
            ],
        )

        waves = compute_execution_waves(spec)
        self.assertEqual(
            [[s.step_id for s in wave] for wave in waves],
            [["branch_a", "branch_b"], ["flaky_step"], ["failing_step"], ["downstream_skipped"]],
        )

        engine = WorkflowEngine(registry=registry)
        report = engine.run(
            spec,
            approve_high_risk=True,
            max_workers=2,
            sleep_fn=sleep_delays.append,
        )
        self.assertEqual(report.status, "failed")
        self.assertEqual(report.steps_succeeded, 3)
        self.assertEqual(report.steps_failed, 1)
        self.assertEqual(report.steps_skipped, 1)

        by_id = {step.step_id: step for step in report.steps}
        self.assertEqual(by_id["flaky_step"].attempts, 3)
        self.assertEqual(by_id["flaky_step"].result.status, "succeeded")
        self.assertEqual(by_id["failing_step"].attempts, 2)
        self.assertEqual(by_id["downstream_skipped"].result.status, "skipped")
        self.assertEqual(sleep_delays, [0.5, 1.0, 0.25])

    def test_full_workflow_and_schema_cli_command(self) -> None:
        schema = export_workflow_json_schema()
        tool_enum = schema["$defs"]["workflowStep"]["properties"]["tool_name"]["enum"]
        self.assertIn("lint_python_style", tool_enum)
        self.assertIn("diff_csv_snapshots", tool_enum)
        self.assertIn("verify_sql_schema", tool_enum)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            ws = tmp_path / "workspace"
            shutil.copytree(SAMPLE_WORKSPACE, ws)
            db_path = tmp_path / "full_audit.db"
            schema_out = tmp_path / "workflow.schema.json"

            schema_buf = io.StringIO()
            with contextlib.redirect_stdout(schema_buf):
                code = main(["schema", "--output", str(schema_out)])
            self.assertEqual(code, 0)
            self.assertTrue(schema_out.exists())
            self.assertEqual(json.loads(schema_buf.getvalue())["title"], schema["title"])

            run_buf = io.StringIO()
            with contextlib.redirect_stdout(run_buf):
                code = main(
                    [
                        "--audit-db",
                        str(db_path),
                        "run",
                        "--workflow",
                        str(FULL_WORKFLOW),
                        "--workspace",
                        str(ws),
                        "--approve-high-risk",
                        "--max-workers",
                        "4",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)
            payload = json.loads(run_buf.getvalue())
            self.assertEqual(payload["status"], "passed")
            self.assertEqual(payload["steps_succeeded"], 8)
            self.assertGreaterEqual(len(payload["execution_waves"]), 4)
            self.assertTrue((ws / "reports" / "full_ops_gate_summary.json").exists())


if __name__ == "__main__":
    unittest.main()
