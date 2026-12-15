"""Regenerate the synthetic scenarios under /sample_data. Usage: python backend/scripts/generate_sample.py"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.sampledata import SCENARIOS, write_scenario  # noqa: E402

if __name__ == "__main__":
    for name in SCENARIOS:
        path = write_scenario(name, ROOT / "sample_data")
        print(f"wrote {path.relative_to(ROOT)}")
