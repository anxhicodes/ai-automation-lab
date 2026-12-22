"""Unit and integration tests for remediation guardrails, SQLite audit store, and CLI."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from incident_triage.cli import main
from incident_triage.models import GuardrailViolationError, RemediationAction
from incident_triage.remediation import (
    RemediationPolicyGuard,
    RemediationRunner,
    TriageAuditStore,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = PROJECT_ROOT / "examples"


class RemediationAndCliTests(unittest.TestCase):
    def test_policy_guard_blocks_shell_injection_and_secret_paths(self) -> None:
        guard = RemediationPolicyGuard(PROJECT_ROOT)

        with self.assertRaises(GuardrailViolationError):
            guard.validate_path("../outside_secret.txt")
        with self.assertRaises(GuardrailViolationError):
            guard.validate_path(".env")
        with self.assertRaises(GuardrailViolationError):
            guard.validate_command(["bash", "-c", "echo hi"])
        with self.assertRaises(GuardrailViolationError):
            guard.validate_command(["python3", "script.py;rm -rf /"])

        safe_action = RemediationAction(
            action_id="high-risk-replay",
            title="Replay batch",
            command=["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "replay"],
            risk_level="high_impact",
            requires_approval=True,
        )
        with self.assertRaises(GuardrailViolationError):
            guard.authorize_action(safe_action, dry_run=False, approved_actions=set())

        authorized = guard.authorize_action(
            safe_action,
            dry_run=False,
            approved_actions={"high-risk-replay"},
        )
        self.assertIn("--mode", authorized)

    def test_runner_live_execution_and_audit_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "audit.db"
            store = TriageAuditStore(db_path)
            guard = RemediationPolicyGuard(PROJECT_ROOT)
            runner = RemediationRunner(guard, audit_store=store)

            read_only_action = RemediationAction(
                action_id="inspect-schema",
                title="Inspect schema",
                command=[
                    "python3",
                    "examples/sample_workspace/check_pipeline_health.py",
                    "--mode",
                    "schema",
                ],
                risk_level="read_only",
                requires_approval=False,
            )
            high_impact_action = RemediationAction(
                action_id="replay-batch",
                title="Replay batch",
                command=[
                    "python3",
                    "examples/sample_workspace/check_pipeline_health.py",
                    "--mode",
                    "replay",
                ],
                risk_level="high_impact",
                requires_approval=True,
            )

            res_ok = runner.run_action("INC-1", read_only_action, dry_run=False)
            self.assertEqual(res_ok.status, "succeeded")
            self.assertIn('"status": "ok"', res_ok.stdout)

            res_blocked = runner.run_action("INC-1", high_impact_action, dry_run=False)
            self.assertEqual(res_blocked.status, "blocked")
            self.assertEqual(res_blocked.returncode, 1)

            history = store.list_history(limit=10)
            self.assertEqual(len(history["executions"]), 2)

    def test_cli_triage_remediate_and_history_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "triage.db"
            report_path = Path(tmp_dir) / "report.json"

            buf_triage = io.StringIO()
            with redirect_stdout(buf_triage):
                exit_code = main(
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
                        "--output",
                        str(report_path),
                    ]
                )
            self.assertEqual(exit_code, 0)
            triage_payload = json.loads(buf_triage.getvalue())
            self.assertEqual(triage_payload["incident_count"], 2)
            self.assertTrue(report_path.exists())

            buf_rem = io.StringIO()
            with redirect_stdout(buf_rem):
                exit_rem = main(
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
                        "--dry-run",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(exit_rem, 0)
            rem_payload = json.loads(buf_rem.getvalue())
            self.assertGreaterEqual(len(rem_payload["executions"]), 2)
            self.assertTrue(all(item["status"] == "simulated" for item in rem_payload["executions"]))

            buf_hist = io.StringIO()
            with redirect_stdout(buf_hist):
                exit_hist = main(["history", "--audit-db", str(db_path), "--limit", "10"])
            self.assertEqual(exit_hist, 0)
            hist_payload = json.loads(buf_hist.getvalue())
            self.assertEqual(len(hist_payload["incidents"]), 2)
            self.assertTrue(all(item["occurrence_count"] == 2 for item in hist_payload["incidents"]))
            self.assertGreaterEqual(len(hist_payload["executions"]), 2)


if __name__ == "__main__":
    unittest.main()
