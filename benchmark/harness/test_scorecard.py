"""SCORECARD.md matches what the code says today."""

from __future__ import annotations

from benchmark.scorecard import main, render


def test_the_committed_scorecard_is_current() -> None:
    fix = "uv run --project benchmark python -m benchmark.scorecard --write"
    assert main(["--check"]) == 0, f"run: {fix}"


def test_the_scorecard_lists_every_engine_and_family() -> None:
    text = render()
    for name in ("`web.sqli`", "`ai.tool_misuse`", "| trivy |", "| katana |"):
        assert name in text
