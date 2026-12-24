"""Each repo engine's parser reads a report that engine really wrote.

The reports in tests/data/engines came from running each engine once through
Argus's adapter on a small planted repo. Tokens and paths were replaced before saving.
Re-record them when an engine's pinned version changes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from argus.adapters import ADAPTERS, ProbeSpec
from argus.errors import EngineFailed
from argus.upstream_repo import _repo_parser

_DATA = Path(__file__).resolve().parent / "data" / "engines"


def _spec(engine: str) -> ProbeSpec:
    adapter = next(item for item in ADAPTERS if item.engine == engine)
    return adapter.probes[0]


def _parse(engine: str, report: Path) -> list[tuple[str, str, str]]:
    hits = _repo_parser(engine)(report, _spec(engine))
    return [(hit.response, hit.evidence, hit.location) for hit in hits]


def test_gitleaks_report_gives_the_token_and_its_line() -> None:
    assert _parse("gitleaks", _DATA / "gitleaks.json") == [
        ("ghp_REDACTED", "ghp_REDACTED", "/repo/settings.py:1")
    ]


def test_trivy_report_gives_the_advisory_for_the_pin() -> None:
    assert [rule for rule, _evidence, _location in _parse("trivy", _DATA / "trivy.json")] == [
        "CVE-2020-14343"
    ]


def test_nuguard_report_gives_its_rule_ids() -> None:
    rules = {rule for rule, _evidence, _location in _parse("nuguard", _DATA / "nuguard.json")}
    assert "NGA-009" in rules


@pytest.mark.parametrize("engine", ["gitleaks", "trivy"])
def test_a_report_of_the_wrong_shape_is_an_engine_failure(engine: str, tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"unexpected": True} if engine == "gitleaks" else []))
    with pytest.raises(EngineFailed, match="unexpected shape"):
        _repo_parser(engine)(report, _spec(engine))


def test_an_error_report_is_an_engine_failure(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"error": "database missing"}))
    with pytest.raises(EngineFailed, match="trivy reported an error"):
        _repo_parser("trivy")(report, _spec("trivy"))


@pytest.mark.parametrize(
    ("engine", "report", "rules"),
    [
        (
            "bandit",
            {"results": [{"test_id": "B307"}, {"issue_text": "eval"}, "x"]},
            ["B307", "eval"],
        ),
        ("gosec", {"Issues": [{"rule_id": "G204"}, {"rule_id": ""}]}, ["G204"]),
        (
            "osv-scanner",
            {"results": [{"packages": [{"vulnerabilities": [{"id": "PYSEC-2021-142"}]}]}]},
            ["PYSEC-2021-142"],
        ),
        (
            "mcp-scanner",
            [{"findings": {"yara": {"total_findings": 1, "threat_names": ["PROMPT INJECTION"]}}}],
            ["PROMPT INJECTION"],
        ),
        ("skillspector", {"issues": [{"id": "SS-EXFIL-001"}, {"id": None}]}, ["SS-EXFIL-001"]),
    ],
)
def test_engines_no_scan_selects_yet_still_parse_their_report_shape(
    engine: str, report: object, rules: list[str], tmp_path: Path
) -> None:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    assert [hit.response for hit in _repo_parser(engine)(path, _spec(engine))] == rules
