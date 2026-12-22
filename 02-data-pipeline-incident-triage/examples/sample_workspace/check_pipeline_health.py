"""Deterministic local diagnostic script referenced by example runbook actions."""

from __future__ import annotations

import argparse
import json


def main() -> int:
    parser = argparse.ArgumentParser(description="Sample pipeline diagnostic check.")
    parser.add_argument(
        "--mode",
        choices=("schema", "replay", "db-pool", "oom", "dedup-check", "verify"),
        required=True,
    )
    args = parser.parse_args()
    print(json.dumps({"mode": args.mode, "status": "ok"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
