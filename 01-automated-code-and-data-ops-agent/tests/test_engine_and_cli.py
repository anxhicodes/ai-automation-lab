"""Integration tests for DAG validation, WorkflowEngine execution, audit ledger, and CLI."""

import contextlib
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from ops_workflow.cli import main
from ops_workflow.engine import (
    AuditStore,
    WorkflowEngine,
    WorkflowValidationError,
    load_workflow_spec,
    validate_workflow_dag,
)
from ops_workflow.models import WorkflowSpec, WorkflowStep

EXAMPLE_WORKFLOW = Path(__file__).resolve().parent.parent / "examples" / "repo_and_data_ops.json"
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


if __name__ == "__main__":
    unittest.main()
