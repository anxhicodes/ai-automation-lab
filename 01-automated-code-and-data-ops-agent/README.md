# Code & Data Operations Workflow Engine (`01-automated-code-and-data-ops-agent`)

A guardrailed **Code & Data Operations Workflow Engine** (`v1.0.0`) built with Python 3.13 and SQLite. Executes declarative multi-step operational DAGs with topological wave parallelism, bounded exponential-backoff retries, strict workspace path confinement, sensitive-file protection, command allowlisting, explicit approval gates for high-risk actions, JSON Schema specification export, and tamper-evident SHA-256 audit logging.

Built as **Project #1 (Level 4 — Capstone)** in [`ai-automation-lab`](../README.md).

---

## Architecture

```text
Workflow JSON Spec  ──▶  [JSON Schema Draft 2020-12]  ops-workflow schema
   │
   ▼  [DAG Wave Planner]  engine.py
Topological wave grouping · cycle detection · parallelizable branch scheduling
   │
   ▼  [Policy Guardrails]  guardrails.py
Workspace confinement · .env/key protection · argv allowlist · retry bounds · approval gates
   │
   ▼  [Structured Tool Registry (8 Tools)]  tools.py
Code Ops: inspect_repo · check_code_hygiene · lint_python_style · run_python_tests
Data Ops: validate_csv_dataset · diff_csv_snapshots · verify_sql_schema · write_json_report
   │
   ▼  [Retry/Backoff Runner, Audit Ledger & Reports]  engine.py & reporter.py
ThreadPoolExecutor waves · bounded backoff retries · SQLite audit_hash · JSON & Markdown reports
```

---

## Operational Tools

| Tool | Risk Level | Description |
| :--- | :---: | :--- |
| `inspect_repo` | `low` | Scans workspace files, extensions, oversized files, and clean/dirty `git` status |
| `check_code_hygiene` | `low` | Parses Python AST syntax and scans files for accidental secret/key patterns |
| `lint_python_style` | `low` | Checks Python line length, trailing whitespace, tabs, unused imports, and optional docstrings |
| `validate_csv_dataset` | `low` | Checks required columns, minimum rows, null rates, and unique key constraints |
| `diff_csv_snapshots` | `low` | Compares baseline vs. candidate CSVs for schema drift, row count delta, and key-level changes |
| `verify_sql_schema` | `low` | Validates SQL DDL in isolated in-memory SQLite, blocks destructive statements, checks tables/columns/PKs |
| `run_python_tests` | `medium` | Executes `unittest discover` with bounded timeout inside the confined workspace |
| `write_json_report` | `high` | Writes structured JSON reports inside the workspace (requires approval or `--dry-run`) |

---

## Quick Start

```bash
PYTHONPATH=src python3 -m ops_workflow schema
PYTHONPATH=src python3 -m ops_workflow validate --workflow examples/full_code_and_data_ops.json
PYTHONPATH=src python3 -m ops_workflow run --workflow examples/full_code_and_data_ops.json --dry-run --format markdown
PYTHONPATH=src python3 -m ops_workflow run --workflow examples/full_code_and_data_ops.json --approve-high-risk --max-workers 4 --format markdown
PYTHONPATH=src python3 -m ops_workflow history
PYTHONPATH=src python3 -m ops_workflow metrics --format prometheus
PYTHONPATH=src python3 -m ops_workflow metrics --format json
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -t . -v
```
