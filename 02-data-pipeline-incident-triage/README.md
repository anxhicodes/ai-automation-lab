# Data Pipeline Incident Triage & Runbook Remediation Engine

A modular Python 3.11+ operational incident triage engine (`v1.0.0`) that correlates structured data-pipeline logs and time-series metrics, matches Markdown operational runbooks via BM25 + signal scoring, executes bounded-retry remediations with post-check verification under strict policy guardrails, and maintains a deduplicated SHA-256 SQLite audit ledger.

## Architecture

```text
  Logs (JSONL/JSON) + Metrics (CSV/JSON)
                 │
                 ▼
         ingest.py (Schema Validation & Anomaly Detection)
                 │
                 ▼
       correlator.py (Time-Window Clustering & Severity Scoring)
                 │
                 ▼
        runbooks.py (Markdown Parser & BM25 + Signal Matcher)
                 │
                 ▼
      remediation.py (Policy Guardrails, Retries, Verification & Audit Store)
                 │
                 ▼
     eval.py / reporter.py / cli.py (Benchmarks, Postmortems & Lifecycle CLI)
```

## Key Features

- **Log & Metric Ingestion (`ingest.py`)**: Normalizes UTC ISO-8601 JSONL/JSON log events and CSV/JSON metric series, validating threshold bounds and detecting `threshold_min`/`threshold_max` breaches, baseline drift percentages, and statistical Z-score spikes.
- **Time-Window Incident Correlation (`correlator.py`)**: Clusters related pipeline errors, warnings, and metric anomalies within configurable windows (`--window-minutes`), assigning `SEV1`–`SEV4` severity, causal timelines, and root-cause hypotheses.
- **Runbook Retrieval & Action Extraction (`runbooks.py`)**: Indexes heading-delimited Markdown runbooks with frontmatter signals/pipelines and extracts structured `remediation-action` JSON blocks (`max_retries`, `retry_backoff_seconds`, `verification_command`) ranked via BM25 + signal/pipeline bonuses.
- **Guardrailed Remediation, Retries & Lifecycle Ledger (`remediation.py`)**: Enforces workspace path confinement, executable allowlists, shell-metacharacter blocking, retry/backoff bounds, post-remediation verification commands, and explicit `--approve <action_id>` gates. Deduplicates incidents in SQLite with occurrence counters and status transitions (`open`, `needs_approval`, `mitigated`, `failed`, `resolved`).
- **Triage & Runbook Benchmark Harness (`eval.py`)**: Evaluates incident count accuracy, severity accuracy, hypothesis hit rate, and runbook `Recall@k` / `MRR` against reproducible JSON scenario suites.
- **Zero External Runtime Dependencies**: Built entirely on the Python standard library (`Python >= 3.11`).

## Quickstart

Run directly from `02-data-pipeline-incident-triage/` with `PYTHONPATH=src`:

```bash
# 1. Correlate sample logs and metrics
PYTHONPATH=src python3 -m incident_triage correlate \
  --logs examples/pipeline_logs.jsonl \
  --metrics examples/pipeline_metrics.csv \
  --format markdown

# 2. Match operational runbooks and record triage results
PYTHONPATH=src python3 -m incident_triage triage \
  --logs examples/pipeline_logs.jsonl \
  --metrics examples/pipeline_metrics.csv \
  --runbooks examples/runbooks \
  --format markdown

# 3. Simulate remediation actions with verification checks in dry-run mode
PYTHONPATH=src python3 -m incident_triage remediate \
  --logs examples/pipeline_logs.jsonl \
  --metrics examples/pipeline_metrics.csv \
  --runbooks examples/runbooks \
  --workspace . \
  --dry-run \
  --verify \
  --format markdown

# 4. Run the triage & runbook retrieval benchmark
PYTHONPATH=src python3 -m incident_triage eval \
  --scenarios examples/eval_scenarios.json \
  --runbooks examples/runbooks \
  --format markdown

# 5. Resolve an incident and inspect filtered audit history
PYTHONPATH=src python3 -m incident_triage resolve \
  --audit-db /tmp/triage_audit.db \
  --incident-id INC-orders-warehouse-e-1234abcd \
  --note "Upstream schema contract restored"

PYTHONPATH=src python3 -m incident_triage history \
  --audit-db /tmp/triage_audit.db \
  --status resolved \
  --format markdown

# 6. Export Prometheus v0.0.4 or JSON metrics from the audit ledger
PYTHONPATH=src python3 -m incident_triage metrics \
  --audit-db /tmp/triage_audit.db \
  --format prometheus
```

## Testing

```bash
python3 -m unittest discover -s tests -t . -v
```
