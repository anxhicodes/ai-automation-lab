"""Test suite package initialization ensuring src/ is importable."""

from pathlib import Path
import sys

SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)
