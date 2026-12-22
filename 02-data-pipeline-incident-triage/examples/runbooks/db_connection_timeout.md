---
runbook_id: rb-db-pool
title: Warehouse Connection Pool Saturation
signals: DB_CONN_TIMEOUT, POOL_EXHAUSTED, db_query_latency_ms
pipelines: weather-ingest-etl
---

## Connection Pool Exhaustion & Latency Spike

When `DB_CONN_TIMEOUT` or `POOL_EXHAUSTED` coincides with elevated `db_query_latency_ms`, check active database connections and reduce batch writer concurrency before retrying.

```remediation-action
{
  "action_id": "check-db-pool-health",
  "title": "Inspect database connection pool diagnostics",
  "command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "db-pool"],
  "risk_level": "read_only",
  "requires_approval": false,
  "max_retries": 1,
  "retry_backoff_seconds": 0.1,
  "verification_command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "verify"],
  "verification_hint": "Confirm active connections stay below pool max."
}
```
