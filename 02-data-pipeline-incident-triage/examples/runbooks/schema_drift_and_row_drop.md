---
runbook_id: rb-schema-drift
title: Warehouse Schema Drift & Row Drop Recovery
signals: SCHEMA_DRIFT, ROW_DROP, rows_loaded
pipelines: orders-warehouse-etl
---

## Schema Drift & Zero-Row Quarantine Triage

When `SCHEMA_DRIFT` or `ROW_DROP` occurs between Bronze ingestion and Silver transformation, inspect the incoming contract columns and verify quarantined records before replaying the Gold mart refresh.

```remediation-action
{
  "action_id": "inspect-schema-contract",
  "title": "Run read-only Bronze contract verification",
  "command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "schema"],
  "risk_level": "read_only",
  "requires_approval": false,
  "verification_command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "verify"],
  "verification_hint": "Confirm expected columns match warehouse contract."
}
```

```remediation-action
{
  "action_id": "replay-silver-gold-batch",
  "title": "Replay Silver and Gold marts after upstream contract fix",
  "command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "replay"],
  "risk_level": "high_impact",
  "requires_approval": true,
  "verification_hint": "Verify Gold net revenue reconciliation passes."
}
```
