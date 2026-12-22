# Data Pipeline Incident Triage & Runbook Remediation Engine

A modular Python 3.11+ operational incident triage engine that correlates structured data-pipeline logs and time-series metrics, matches Markdown operational runbooks via BM25 + signal scoring, and enforces strict policy guardrails with a SHA-256 SQLite audit ledger.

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
      remediation.py (Policy Guardrails, Runner & SQLite Audit Store)
                 │
                 ▼
        reporter.py / cli.py (JSON & Markdown Postmortem Reports)
```

## Key Features

- **Log & Metric Ingestion (`ingest.py`)**: Normalizes UTC ISO-8601 JSONL/JSON log events and CSV/JSON metric series, detecting threshold breaches (`threshold_min`/`threshold_max`), baseline drift percentages, and statistical Z-score spikes.
- **Time-Window Incident Correlation (`correlator.py`)**: Clusters related pipeline errors, warnings, and metric anomalies within configurable windows (`--window-minutes`), assigning `SEV1`–`SEV4` severity, causal timelines, and root-cause hypotheses.
- **Runbook Retrieval & Action Extraction (`runbooks.py`)**: Indexes heading-delimited Markdown runbooks with frontmatter signals/pipelines and extracts structured `remediation-action` JSON blocks ranked via BM25 + signal/pipeline bonuses.
- **Guardrailed Remediation & Audit Ledger (`remediation.py`)**: Enforces workspace path confinement, executable allowlists, shell-metacharacter blocking, and explicit `--approve <action_id>` gates for high-impact steps, logging every incident and execution with a SHA-256 `audit_hash` to SQLite.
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

# 3. Simulate remediation actions in dry-run mode
PYTHONPATH=src python3 -m incident_triage remediate \
  --logs examples/pipeline_logs.jsonl \
  --metrics examples/pipeline_metrics.csv \
  --runbooks examples/runbooks \
  --workspace . \
  --dry-run \
  --format markdown
```

## Testing

```bash
python3 -m unittest discover -s tests -t . -v
```
