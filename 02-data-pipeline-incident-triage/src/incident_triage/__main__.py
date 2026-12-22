"""Module entrypoint for `python -m incident_triage`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
