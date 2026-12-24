"""The per-module floor names each module under it and fails only then."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "coverage_floor.py"
_SPEC = importlib.util.spec_from_file_location("coverage_floor", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
floor = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(floor)


def _report(tmp_path: Path, percents: dict[str, float]) -> Path:
    files = {name: {"summary": {"percent_covered": value}} for name, value in percents.items()}
    path = tmp_path / "coverage.json"
    path.write_text(json.dumps({"files": files}), encoding="utf-8")
    return path


def test_modules_under_the_floor_fail_lowest_first(tmp_path: Path) -> None:
    report = _report(tmp_path, {"argus/a.py": 79.9, "argus/b.py": 95.0, "argus/c.py": 50.0})
    assert floor.below(report, 80) == [("argus/c.py", 50.0), ("argus/a.py", 79.9)]
    assert floor.main([str(report), "80"]) == 1


def test_every_module_at_the_floor_passes(tmp_path: Path) -> None:
    report = _report(tmp_path, {"argus/a.py": 80.0, "argus/b.py": 100.0})
    assert floor.main([str(report), "80"]) == 0
