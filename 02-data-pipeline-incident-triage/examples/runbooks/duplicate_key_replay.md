---
runbook_id: rb-duplicate-key
title: Non-Idempotent Replay & Primary Key Conflict
signals: DUPLICATE_KEY, PK_VIOLATION, IntegrityError, duplicate_row_rate
pipelines: billing-ledger-etl, orders-warehouse-etl
---

## Primary-Key Conflict & Watermark Replay Recovery

When `DUPLICATE_KEY` or `PK_VIOLATION` triggers during warehouse loading, verify deduplication window boundaries and run an idempotent `ON CONFLICT` replay instead of blind inserts.

```remediation-action
{
  "action_id": "check-watermark-dedup",
  "title": "Check staging watermark deduplication state",
  "command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "dedup-check"],
  "risk_level": "read_only",
  "requires_approval": false,
  "verification_command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "verify"],
  "verification_hint": "Confirm staging batch contains unique business keys."
}
```
