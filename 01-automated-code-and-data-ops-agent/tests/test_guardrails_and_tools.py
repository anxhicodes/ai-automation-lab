"""Unit tests for PolicyGuard confinement, command allowlist, and operational tools."""

from pathlib import Path
import shutil
import tempfile
import unittest

from ops_workflow.guardrails import (
    GuardrailViolation,
    PolicyGuard,
    resolve_confined_path,
    validate_command_tokens,
)
from ops_workflow.models import WorkflowStep
from ops_workflow.tools import build_default_registry

SAMPLE_WORKSPACE = Path(__file__).resolve().parent.parent / "examples" / "sample_workspace"


class TestGuardrailsAndTools(unittest.TestCase):
    def test_path_confinement_and_sensitive_file_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "data").mkdir()
            (root / "data" / "ok.csv").write_text("a,b\n1,2\n", encoding="utf-8")

            resolved = resolve_confined_path(root, "data/ok.csv")
            self.assertEqual(resolved, (root / "data" / "ok.csv").resolve())

            with self.assertRaises(GuardrailViolation):
                resolve_confined_path(root, "../outside.txt")
            with self.assertRaises(GuardrailViolation):
                resolve_confined_path(root, ".env")
            with self.assertRaises(GuardrailViolation):
                resolve_confined_path(root, "secrets/prod.key")

    def test_command_allowlist_and_injection_blocking(self) -> None:
        validate_command_tokens(["python3", "-m", "unittest", "discover"])
        validate_command_tokens(["git", "status", "--porcelain"])

        with self.assertRaises(GuardrailViolation):
            validate_command_tokens(["bash", "-c", "ls"])
        with self.assertRaises(GuardrailViolation):
            validate_command_tokens(["python3", "-c", "print(1); rm -rf /"])
        with self.assertRaises(GuardrailViolation):
            validate_command_tokens(["git", "reset", "--hard"])

    def test_policy_guard_blocks_high_risk_without_approval(self) -> None:
        registry = build_default_registry()
        guard_strict = PolicyGuard(SAMPLE_WORKSPACE, approve_high_risk=False, dry_run=False)
        step = WorkflowStep(
            step_id="publish",
            tool_name="write_json_report",
            params={"output_path": "reports/out.json", "payload": {"ok": True}},
            require_approval=True,
        )
        denied = guard_strict.evaluate(step, registry.tool_names)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.risk_level, "high")

        guard_approved = PolicyGuard(SAMPLE_WORKSPACE, approve_high_risk=True, dry_run=False)
        allowed = guard_approved.evaluate(step, registry.tool_names)
        self.assertTrue(allowed.allowed)

    def test_csv_validator_and_code_hygiene_tools(self) -> None:
        registry = build_default_registry()
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir) / "ws"
            shutil.copytree(SAMPLE_WORKSPACE, ws)

            csv_ok = registry.execute(
                "validate_csv_dataset",
                ws,
                {
                    "dataset_path": "orders.csv",
                    "required_columns": ["order_id", "amount_cents"],
                    "unique_columns": ["order_id"],
                    "max_null_pct": 0.0,
                },
            )
            self.assertEqual(csv_ok.status, "succeeded")
            self.assertEqual(csv_ok.outputs["row_count"], 4)

            (ws / "bad.csv").write_text("order_id,amount_cents\n1,100\n1,\n", encoding="utf-8")
            csv_bad = registry.execute(
                "validate_csv_dataset",
                ws,
                {
                    "dataset_path": "bad.csv",
                    "required_columns": ["order_id", "amount_cents"],
                    "unique_columns": ["order_id"],
                    "max_null_pct": 0.0,
                },
            )
            self.assertEqual(csv_bad.status, "failed")
            self.assertGreaterEqual(len(csv_bad.outputs["violations"]), 2)

            (ws / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
            hygiene_bad = registry.execute("check_code_hygiene", ws, {"target_path": "."})
            self.assertEqual(hygiene_bad.status, "failed")
            self.assertEqual(len(hygiene_bad.outputs["syntax_errors"]), 1)

    def test_lint_python_style_detects_issues_and_passes_clean_code(self) -> None:
        registry = build_default_registry()
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir) / "ws"
            shutil.copytree(SAMPLE_WORKSPACE, ws)

            clean = registry.execute(
                "lint_python_style",
                ws,
                {"target_path": ".", "max_line_length": 100, "require_docstrings": True},
            )
            self.assertEqual(clean.status, "succeeded")
            self.assertEqual(clean.outputs["violation_count"], 0)

            (ws / "messy.py").write_text(
                "import os\n\ndef no_doc():\n    x = 1   \n    return x\n",
                encoding="utf-8",
            )
            dirty = registry.execute(
                "lint_python_style",
                ws,
                {"target_path": ".", "require_docstrings": True},
            )
            self.assertEqual(dirty.status, "failed")
            joined = "\n".join(dirty.outputs["violations"])
            self.assertIn("unused import 'os'", joined)
            self.assertIn("trailing whitespace", joined)
            self.assertIn("missing docstring on 'no_doc'", joined)

    def test_diff_csv_snapshots_and_verify_sql_schema(self) -> None:
        registry = build_default_registry()
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir) / "ws"
            shutil.copytree(SAMPLE_WORKSPACE, ws)

            diff_ok = registry.execute(
                "diff_csv_snapshots",
                ws,
                {
                    "baseline_path": "orders_baseline.csv",
                    "candidate_path": "orders.csv",
                    "key_column": "order_id",
                    "fail_on_schema_change": True,
                    "max_row_delta_pct": 50.0,
                },
            )
            self.assertEqual(diff_ok.status, "succeeded")
            self.assertEqual(diff_ok.outputs["added_keys"], ["ord-104"])
            self.assertEqual(diff_ok.outputs["changed_rows"], [])

            (ws / "orders_changed.csv").write_text(
                "order_id,customer_id,amount_cents\nord-101,cust-1,9999\n",
                encoding="utf-8",
            )
            diff_bad = registry.execute(
                "diff_csv_snapshots",
                ws,
                {
                    "baseline_path": "orders_baseline.csv",
                    "candidate_path": "orders_changed.csv",
                    "key_column": "order_id",
                    "fail_on_schema_change": True,
                    "fail_on_value_changes": True,
                },
            )
            self.assertEqual(diff_bad.status, "failed")
            self.assertEqual(diff_bad.outputs["removed_columns"], ["status"])
            self.assertEqual(len(diff_bad.outputs["changed_rows"]), 1)

            sql_ok = registry.execute(
                "verify_sql_schema",
                ws,
                {
                    "sql_path": "schema.sql",
                    "required_tables": ["customers", "orders"],
                    "required_columns": {"orders": ["order_id", "amount_cents"]},
                },
            )
            self.assertEqual(sql_ok.status, "succeeded")
            self.assertIn("orders", sql_ok.outputs["tables"])

            (ws / "unsafe.sql").write_text(
                "CREATE TABLE logs (msg TEXT);\nDROP TABLE logs;\n",
                encoding="utf-8",
            )
            sql_bad = registry.execute(
                "verify_sql_schema",
                ws,
                {"sql_path": "unsafe.sql", "require_primary_key": True},
            )
            self.assertEqual(sql_bad.status, "failed")
            self.assertTrue(sql_bad.outputs["destructive_statements"])

    def test_guard_rejects_invalid_retry_bounds_and_confined_new_paths(self) -> None:
        registry = build_default_registry()
        guard = PolicyGuard(SAMPLE_WORKSPACE, approve_high_risk=True)

        bad_retry = WorkflowStep(
            step_id="too_many_retries",
            tool_name="inspect_repo",
            max_retries=9,
        )
        decision = guard.evaluate(bad_retry, registry.tool_names)
        self.assertFalse(decision.allowed)
        self.assertIn("max_retries", decision.reason)

        escaped_sql = WorkflowStep(
            step_id="escape_sql",
            tool_name="verify_sql_schema",
            params={"sql_path": "../secret.sql"},
        )
        decision_sql = guard.evaluate(escaped_sql, registry.tool_names)
        self.assertFalse(decision_sql.allowed)
        self.assertIn("escapes workspace root", decision_sql.reason)


if __name__ == "__main__":
    unittest.main()
