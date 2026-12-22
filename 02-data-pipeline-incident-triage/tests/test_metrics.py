"""Tests for Prometheus and JSON metrics export from the triage audit ledger."""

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

from incident_triage.cli import main  # noqa: E402
from incident_triage.metrics import collect_triage_metrics, render_prometheus_metrics  # noqa: E402


class TestTriageMetrics(unittest.TestCase):
    def test_empty_ledger_metrics_and_prometheus_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "triage_audit.db"
            snapshot = collect_triage_metrics(db_path)
            self.assertEqual(snapshot["incidents_total"], 0)
            self.assertEqual(snapshot["executions_total"], 0)
            self.assertEqual(snapshot["verification_passed_total"], 0)

            prom = render_prometheus_metrics(snapshot)
            self.assertIn("# TYPE incident_triage_incidents_total gauge", prom)
            self.assertIn("incident_triage_incidents_total 0", prom)
            self.assertIn('incident_triage_verification_total{outcome="passed"} 0', prom)

    def test_metrics_after_remediate_dry_run_and_resolve(self) -> None:
        examples = PROJECT_ROOT / "examples"
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "triage_audit.db"
            out_path = Path(tmp) / "triage.prom"

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(
                    [
                        "remediate",
                        "--logs",
                        str(examples / "pipeline_logs.jsonl"),
                        "--metrics",
                        str(examples / "pipeline_metrics.csv"),
                        "--runbooks",
                        str(examples / "runbooks"),
                        "--workspace",
                        str(examples / "sample_workspace"),
                        "--audit-db",
                        str(db_path),
                        "--dry-run",
                        "--verify",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)

            json_buf = io.StringIO()
            with redirect_stdout(json_buf):
                code_json = main(["metrics", "--audit-db", str(db_path), "--format", "json"])
            self.assertEqual(code_json, 0)
            snapshot = json.loads(json_buf.getvalue())
            self.assertGreaterEqual(snapshot["incidents_total"], 1)
            self.assertGreaterEqual(snapshot["executions_total"], 1)
            self.assertEqual(snapshot["dry_run_executions_total"], snapshot["executions_total"])
            self.assertGreaterEqual(snapshot["verification_passed_total"], 1)

            prom_buf = io.StringIO()
            with redirect_stdout(prom_buf):
                code_prom = main(
                    [
                        "metrics",
                        "--audit-db",
                        str(db_path),
                        "--format",
                        "prometheus",
                        "--output",
                        str(out_path),
                    ]
                )
            self.assertEqual(code_prom, 0)
            prom_text = prom_buf.getvalue()
            self.assertIn("incident_triage_incidents_total ", prom_text)
            self.assertIn("incident_triage_incidents_by_severity{", prom_text)
            self.assertIn("incident_triage_executions_by_risk_total{", prom_text)
            self.assertTrue(out_path.exists())


if __name__ == "__main__":
    unittest.main()
