"""Tests for Prometheus and JSON metrics export from the workflow audit ledger."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ops_workflow.cli import main  # noqa: E402
from ops_workflow.metrics import collect_workflow_metrics, render_prometheus_metrics  # noqa: E402


class TestWorkflowMetrics(unittest.TestCase):
    def test_empty_ledger_metrics_and_prometheus_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ops_audit.db"
            snapshot = collect_workflow_metrics(db_path)
            self.assertEqual(snapshot["runs_total"], 0)
            self.assertEqual(snapshot["steps_total"], 0)
            self.assertEqual(snapshot["step_retries_total"], 0)

            prom = render_prometheus_metrics(snapshot)
            self.assertIn("# TYPE ops_workflow_runs_total counter", prom)
            self.assertIn("ops_workflow_runs_total 0", prom)
            self.assertIn("ops_workflow_step_duration_seconds_total 0.000000", prom)

    def test_metrics_after_dry_run_workflow_cli(self) -> None:
        workflow_path = PROJECT_ROOT / "examples" / "repo_and_data_ops.json"
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ops_audit.db"
            out_path = Path(tmp) / "metrics.prom"

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(
                    [
                        "--audit-db",
                        str(db_path),
                        "run",
                        "--workflow",
                        str(workflow_path),
                        "--dry-run",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)

            json_buf = io.StringIO()
            with redirect_stdout(json_buf):
                code_json = main(["--audit-db", str(db_path), "metrics", "--format", "json"])
            self.assertEqual(code_json, 0)
            snapshot = json.loads(json_buf.getvalue())
            self.assertEqual(snapshot["runs_total"], 1)
            self.assertEqual(snapshot["dry_runs_total"], 1)
            self.assertEqual(snapshot["steps_total"], 5)
            self.assertGreaterEqual(snapshot["step_attempts_total"], 5)
            self.assertIn("passed", snapshot["runs_by_status"])

            prom_buf = io.StringIO()
            with redirect_stdout(prom_buf):
                code_prom = main(
                    [
                        "--audit-db",
                        str(db_path),
                        "metrics",
                        "--format",
                        "prometheus",
                        "--output",
                        str(out_path),
                    ]
                )
            self.assertEqual(code_prom, 0)
            prom_text = prom_buf.getvalue()
            self.assertIn("ops_workflow_runs_total 1", prom_text)
            self.assertIn("ops_workflow_dry_runs_total 1", prom_text)
            self.assertIn('ops_workflow_runs_by_status_total{status="passed"} 1', prom_text)
            self.assertIn("ops_workflow_steps_by_tool_total{", prom_text)
            self.assertIn("ops_workflow_policy_decisions_total{", prom_text)
            self.assertTrue(out_path.exists())


if __name__ == "__main__":
    unittest.main()
