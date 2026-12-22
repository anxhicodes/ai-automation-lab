---
runbook_id: rb-oom-disk
title: Worker OOM & Ephemeral Disk Pressure
signals: OOM_KILLED, DISK_FULL, MEMORY_LIMIT, worker_memory_pct
pipelines: feature-store-etl, clickstream-enricher
---

## Container Memory & Spillover Diagnostics

When `OOM_KILLED`, `MEMORY_LIMIT`, or `DISK_FULL` occurs alongside elevated `worker_memory_pct`, inspect partition skew and lower batch chunk sizes before restarting the worker pool.

```remediation-action
{
  "action_id": "inspect-worker-memory",
  "title": "Inspect worker memory and spill diagnostics",
  "command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "oom"],
  "risk_level": "read_only",
  "requires_approval": false,
  "max_retries": 1,
  "retry_backoff_seconds": 0.1,
  "verification_command": ["python3", "examples/sample_workspace/check_pipeline_health.py", "--mode", "verify"],
  "verification_hint": "Confirm worker memory stays under 80% ceiling."
}
```
