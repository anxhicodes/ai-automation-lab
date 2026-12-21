# Code & Data Operations Workflow Engine (`01-automated-code-and-data-ops-agent`)

A guardrailed **Code & Data Operations Workflow Engine** (`v0.1.0`) built with Python 3.13 and SQLite. Executes declarative multi-step operational DAGs with strict workspace path confinement, sensitive-file protection, command allowlisting, explicit approval gates for high-risk actions, structured tool contracts, and tamper-evident SHA-256 audit logging.

Built as **Project #1 (Level 4 — Capstone)** in [`ai-automation-lab`](../README.md).

---

## Architecture

```text
Workflow JSON Spec
   │
   ▼  [DAG Validator]  engine.py
Topological ordering · cycle detection · dependency checks
   │
   ▼  [Policy Guardrails]  guardrails.py
Workspace confinement · .env/key protection · argv allowlist · approval gates
   │
   ▼  [Structured Tool Registry]  tools.py
inspect_repo · validate_csv_dataset · check_code_hygiene · run_python_tests · write_json_report
   │
   ▼  [Audit Ledger & Reports]  engine.py & reporter.py
SQLite workflow_runs + workflow_step_logs · SHA-256 audit_hash · JSON & Markdown summaries
```

---

## Quick Start

```bash
PYTHONPATH=src python3 -m ops_workflow validate --workflow examples/repo_and_data_ops.json
PYTHONPATH=src python3 -m ops_workflow run --workflow examples/repo_and_data_ops.json --dry-run --format markdown
PYTHONPATH=src python3 -m ops_workflow run --workflow examples/repo_and_data_ops.json --approve-high-risk --format markdown
PYTHONPATH=src python3 -m ops_workflow history
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -t . -v
```
