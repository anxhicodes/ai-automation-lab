"""Tests for evaluation harness, retry/backoff runner, verification, and lifecycle tracking."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path

from incident_triage.cli import main
from incident_triage.eval import evaluate_triage_scenarios, render_eval_markdown
from incident_triage.models import GuardrailViolationError, RemediationAction, TriageValidationError
from incident_triage.remediation import RemediationPolicyGuard, RemediationRunner, TriageAuditStore


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = PROJECT_ROOT / "examples"


class EvalAndLifecycleTests(unittest.TestCase):
    def test_evaluation_harness_achieves_perfect_scores_on_benchmark_scenarios(self) -> None:
        report = evaluate_triage_scenarios(
            EXAMPLES_DIR / "eval_scenarios.json",
            EXAMPLES_DIR / "runbooks",
            top_k=3,
        )
        self.assertEqual(report.scenario_count, 4)
        self.assertEqual(report.pass_rate, 1.0)
        self.assertEqual(report.incident_count_accuracy, 1.0)
        self.assertEqual(report.severity_accuracy, 1.0)
        self.assertEqual(report.hypothesis_hit_rate, 1.0)
        self.assertEqual(report.runbook_recall_at_k, 1.0)
        self.assertEqual(report.runbook_mrr, 1.0)

        markdown = render_eval_markdown(report)
        self.assertIn("Incident Triage & Runbook Benchmark", markdown)
        self.assertIn("worker-oom-pressure", markdown)

    def test_runner_retries_transient_failure_and_runs_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            workspace = Path(tmp_dir)
            marker_file = workspace / "attempt_count.txt"
            flaky_script = workspace / "flaky.py"
            flaky_script.write_text(
                "\n".join(
                    [
                        "from pathlib import Path",
                        "import sys",
                        "marker = Path('attempt_count.txt')",
                        "count = int(marker.read_text()) + 1 if marker.exists() else 1",
                        "marker.write_text(str(count))",
                        "if count < 3:",
                        "    print('transient error', file=sys.stderr)",
                        "    raise SystemExit(1)",
                        "print('recovered on attempt 3')",
                    ]
                ),
                encoding="utf-8",
            )
            verify_script = workspace / "verify.py"
            verify_script.write_text("print('verified ok')", encoding="utf-8")

            sleeps: list[float] = []
            guard = RemediationPolicyGuard(workspace)
            store = TriageAuditStore(workspace / "audit.db")
            runner = RemediationRunner(guard, audit_store=store, sleep_fn=sleeps.append)

            action = RemediationAction(
                action_id="flaky-remediation",
                title="Retry flaky step",
                command=["python3", "flaky.py"],
                risk_level="reversible",
                requires_approval=False,
                max_retries=2,
                retry_backoff_seconds=0.5,
                verification_command=["python3", "verify.py"],
            )
            execution = runner.run_action("INC-RETRY", action, dry_run=False, verify=True)

            self.assertEqual(execution.status, "succeeded")
            self.assertEqual(execution.attempts, 3)
            self.assertTrue(execution.verified)
            self.assertEqual(sleeps, [0.5, 1.0])
            self.assertIn("[VERIFY] verified ok", execution.stdout)

    def test_runner_blocks_unsafe_verification_command_and_retry_bounds(self) -> None:
        guard = RemediationPolicyGuard(PROJECT_ROOT)
        unsafe_verify = RemediationAction(
            action_id="unsafe-verify",
            title="Unsafe verification",
            command=["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "schema"],
            risk_level="read_only",
            requires_approval=False,
            verification_command=["bash", "-c", "echo bad"],
        )
        with self.assertRaises(GuardrailViolationError):
            guard.authorize_action(unsafe_verify, dry_run=True)

        bad_retry = RemediationAction(
            action_id="too-many-retries",
            title="Bad retry count",
            command=["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "schema"],
            risk_level="read_only",
            requires_approval=False,
            max_retries=9,
        )
        with self.assertRaises(GuardrailViolationError):
            guard.authorize_action(bad_retry, dry_run=True)

    def test_cli_remediate_filter_verify_resolve_and_eval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "lifecycle.db"
            eval_out = Path(tmp_dir) / "eval.md"

            buf_triage = io.StringIO()
            with redirect_stdout(buf_triage):
                main(
                    [
                        "triage",
                        "--logs",
                        str(EXAMPLES_DIR / "pipeline_logs.jsonl"),
                        "--metrics",
                        str(EXAMPLES_DIR / "pipeline_metrics.csv"),
                        "--runbooks",
                        str(EXAMPLES_DIR / "runbooks"),
                        "--audit-db",
                        str(db_path),
                        "--format",
                        "json",
                    ]
                )
            triage_data = json.loads(buf_triage.getvalue())
            first_incident_id = triage_data["incidents"][0]["incident_id"]

            buf_rem = io.StringIO()
            with redirect_stdout(buf_rem):
                main(
                    [
                        "remediate",
                        "--logs",
                        str(EXAMPLES_DIR / "pipeline_logs.jsonl"),
                        "--metrics",
                        str(EXAMPLES_DIR / "pipeline_metrics.csv"),
                        "--runbooks",
                        str(EXAMPLES_DIR / "runbooks"),
                        "--workspace",
                        str(PROJECT_ROOT),
                        "--audit-db",
                        str(db_path),
                        "--incident-id",
                        first_incident_id,
                        "--action-id",
                        "inspect-schema-contract",
                        "--verify",
                        "--format",
                        "json",
                    ]
                )
            rem_data = json.loads(buf_rem.getvalue())
            self.assertEqual(len(rem_data["executions"]), 1)
            self.assertEqual(rem_data["executions"][0]["status"], "succeeded")
            self.assertTrue(rem_data["executions"][0]["verified"])

            buf_resolve = io.StringIO()
            with redirect_stdout(buf_resolve):
                exit_res = main(
                    [
                        "resolve",
                        "--audit-db",
                        str(db_path),
                        "--incident-id",
                        first_incident_id,
                        "--note",
                        "Upstream contract restored",
                    ]
                )
            self.assertEqual(exit_res, 0)
            resolve_data = json.loads(buf_resolve.getvalue())
            self.assertEqual(resolve_data["status"], "resolved")

            buf_hist = io.StringIO()
            with redirect_stdout(buf_hist):
                main(
                    [
                        "history",
                        "--audit-db",
                        str(db_path),
                        "--status",
                        "resolved",
                        "--format",
                        "markdown",
                    ]
                )
            hist_md = buf_hist.getvalue()
            self.assertIn(first_incident_id, hist_md)
            self.assertIn("Upstream contract restored", hist_md)

            buf_eval = io.StringIO()
            with redirect_stdout(buf_eval):
                exit_eval = main(
                    [
                        "eval",
                        "--scenarios",
                        str(EXAMPLES_DIR / "eval_scenarios.json"),
                        "--runbooks",
                        str(EXAMPLES_DIR / "runbooks"),
                        "--format",
                        "json",
                        "--output",
                        str(eval_out),
                    ]
                )
            self.assertEqual(exit_eval, 0)
            eval_data = json.loads(buf_eval.getvalue())
            self.assertEqual(eval_data["pass_rate"], 1.0)
            self.assertTrue(eval_out.exists())

            with self.assertRaises(TriageValidationError):
                main(
                    [
                        "resolve",
                        "--audit-db",
                        str(db_path),
                        "--incident-id",
                        "INC-DOES-NOT-EXIST",
                    ]
                )

    def test_audit_store_migrates_legacy_v01_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "legacy.db"
            with closing(sqlite3.connect(db_path)) as conn:
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE triage_incidents (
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
                        CREATE TABLE remediation_executions (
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

            store = TriageAuditStore(db_path)
            history = store.list_history(limit=5)
            self.assertEqual(history, {"incidents": [], "executions": []})


if __name__ == "__main__":
    unittest.main()
