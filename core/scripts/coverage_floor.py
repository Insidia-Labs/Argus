"""Fail when any module's line coverage is under the floor.

Usage: python scripts/coverage_floor.py coverage.json 80
coverage.json is the output of `pytest --cov --cov-report=json:coverage.json`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def below(report: Path, floor: float) -> list[tuple[str, float]]:
    """Modules under the floor, lowest first."""
    files = json.loads(report.read_text(encoding="utf-8"))["files"]
    rows = [(name, float(data["summary"]["percent_covered"])) for name, data in files.items()]
    return sorted((row for row in rows if row[1] < floor), key=lambda row: row[1])


def main(argv: list[str]) -> int:
    report, floor = Path(argv[0]), float(argv[1])
    low = below(report, floor)
    for name, percent in low:
        print(f"{name}: {percent:.2f}% is under {floor:g}%")
    if not low:
        print(f"every module is at or above {floor:g}%")
    return 1 if low else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
