"""Unit tests for ingestion, anomaly detection, correlation, and runbook matching."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from incident_triage.correlator import correlate_incidents
from incident_triage.ingest import detect_metric_anomalies, load_log_events, load_metric_points
from incident_triage.models import TriageValidationError
from incident_triage.runbooks import RunbookMatcher, load_runbooks


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = PROJECT_ROOT / "examples"


class CorrelatorAndRunbookTests(unittest.TestCase):
    def test_ingest_and_anomaly_detection_on_examples(self) -> None:
        logs = load_log_events(EXAMPLES_DIR / "pipeline_logs.jsonl")
        metrics = load_metric_points(EXAMPLES_DIR / "pipeline_metrics.csv")
        anomalies = detect_metric_anomalies(metrics)

        self.assertEqual(len(logs), 5)
        self.assertEqual(len(metrics), 9)
        self.assertEqual(len(anomalies), 2)
        anomaly_metrics = {item.pipeline: item.metric_name for item in anomalies}
        self.assertEqual(anomaly_metrics["orders-warehouse-etl"], "rows_loaded")
        self.assertEqual(anomaly_metrics["weather-ingest-etl"], "db_query_latency_ms")

    def test_correlate_groups_by_pipeline_and_window(self) -> None:
        logs = load_log_events(EXAMPLES_DIR / "pipeline_logs.jsonl")
        anomalies = detect_metric_anomalies(load_metric_points(EXAMPLES_DIR / "pipeline_metrics.csv"))
        incidents = correlate_incidents(logs, anomalies, window_minutes=15)

        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0].pipeline, "orders-warehouse-etl")
        self.assertEqual(incidents[0].severity, "SEV1")
        self.assertIn("SCHEMA_DRIFT", incidents[0].error_codes)
        self.assertIn("ROW_DROP", incidents[0].error_codes)
        self.assertEqual(len(incidents[0].anomalies), 1)
        self.assertTrue(any("schema" in hyp.lower() for hyp in incidents[0].hypotheses))

        self.assertEqual(incidents[1].pipeline, "weather-ingest-etl")
        self.assertEqual(incidents[1].severity, "SEV2")

    def test_correlate_splits_distant_time_windows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            log_file = Path(tmp_dir) / "split_logs.jsonl"
            log_file.write_text(
                "\n".join(
                    [
                        '{"timestamp": "2026-12-22T01:00:00Z", "pipeline": "orders", "level": "ERROR", "event_code": "E1", "message": "First outage"}',
                        '{"timestamp": "2026-12-22T02:30:00Z", "pipeline": "orders", "level": "ERROR", "event_code": "E2", "message": "Second outage"}',
                    ]
                ),
                encoding="utf-8",
            )
            logs = load_log_events(log_file)
            incidents = correlate_incidents(logs, [], window_minutes=15)
            self.assertEqual(len(incidents), 2)

    def test_runbook_matching_ranks_expected_remediation(self) -> None:
        logs = load_log_events(EXAMPLES_DIR / "pipeline_logs.jsonl")
        anomalies = detect_metric_anomalies(load_metric_points(EXAMPLES_DIR / "pipeline_metrics.csv"))
        incidents = correlate_incidents(logs, anomalies, window_minutes=15)
        sections = load_runbooks(EXAMPLES_DIR / "runbooks")
        matcher = RunbookMatcher(sections)

        schema_matches = matcher.match(incidents[0], top_k=2)
        self.assertGreaterEqual(len(schema_matches), 1)
        self.assertEqual(schema_matches[0].runbook_id, "rb-schema-drift")
        self.assertEqual(len(schema_matches[0].remediation_actions), 2)

        db_matches = matcher.match(incidents[1], top_k=2)
        self.assertGreaterEqual(len(db_matches), 1)
        self.assertEqual(db_matches[0].runbook_id, "rb-db-pool")

    def test_invalid_log_level_raises_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_file = Path(tmp_dir) / "bad.jsonl"
            bad_file.write_text(
                '{"timestamp": "2026-12-22T01:00:00Z", "pipeline": "p1", "level": "TRACE", "message": "bad"}\n',
                encoding="utf-8",
            )
            with self.assertRaises(TriageValidationError):
                load_log_events(bad_file)


if __name__ == "__main__":
    unittest.main()
