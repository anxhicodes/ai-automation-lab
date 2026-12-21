# Operations Workflow & Automation Lab

A collection of guardrailed operational workflow engines, validation gates, structured tool dispatchers, and reproducible test harnesses built progressively as part of my [`developer-portfolio`](https://github.com/anxhicodes/developer-portfolio).

## Projects

| # | Project | Level | Stack | Status |
| :--- | :--- | :--- | :--- | :--- |
| 01 | [`01-automated-code-and-data-ops-agent`](./01-automated-code-and-data-ops-agent) | Level 4 — Capstone | Python 3.13, DAG Workflow Engine, Policy Guardrails, SQLite Audit Ledger, Structured Tool Registry, `unittest` | In Progress (v0.1 + CI) |

## Repository Conventions

- Each project lives in its own self-contained folder with its own `README.md`, `src/`, `examples/`, and `tests/`.
- All policy guardrails, tool schemas, and workflow pipelines are verified with automated unit and integration tests before pushing to `main`.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/).

## License

MIT License — see [`LICENSE`](./LICENSE).
