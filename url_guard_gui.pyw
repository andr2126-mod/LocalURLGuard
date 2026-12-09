"""Windowed Python entry point for Local URL Guard."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from app.ui.main_window import run_gui


if __name__ == "__main__":
    raise SystemExit(run_gui())
