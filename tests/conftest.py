"""Shared test configuration: project imports resolve from the project root."""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

for path in (str(PROJECT_ROOT),):
    if path not in sys.path:
        sys.path.insert(0, path)
