"""Real-app cells run Argus. A library with no endpoint stays target verified."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmark.harness import live, upstream
from benchmark.harness.run_cell import (
    SCANNER_PROVEN,
    TARGET_VERIFIED,
    ScanError,
    ScannerNotBuilt,
    _ensure_argus_import,
    cell_evidence,
    run_cell,
    scanner_ready,
    summarize,
    unready_reason,
)
from benchmark.harness.suite import suite_ready
from benchmark.matrix.registry import Cell, valid_cells


def _cell(target: str, attack: str, box: str, conn: str = "direct") -> Cell:
    return next(
        item
        for item in valid_cells()
        if (item.target, item.attack, item.box, item.conn) == (target, attack, box, conn)
    )


def test_real_app_cells_split_scanner_proof_from_target_checks() -> None:
    judged = [
        cell
        for cell in valid_cells()
        if scanner_ready(cell) and not cell.target.startswith("argus-")
    ]
    assert len(judged) == 64
    labels = [cell_evidence(cell) for cell in judged]
    summary = summarize(labels)
    assert summary.scanner_proven + summary.target_verified == 64
    verified = [cell for cell in judged if cell_evidence(cell) == TARGET_VERIFIED]
    assert summary.target_verified == len(verified) == 18
    assert summary.scanner_proven == 46
    assert all(suite_ready(cell) for cell in verified)
    proven = [cell for cell in judged if cell not in verified]
    assert all(cell_evidence(cell) == SCANNER_PROVEN for cell in proven)


def test_a_fixture_only_check_is_not_expected_on_a_real_app() -> None:
    cell = _cell("juiceshop", "api.bfla", "black")
    assert not scanner_ready(cell)
    assert unready_reason(cell) == "Argus has no real-target api.bfla check for a web target"


def test_a_missing_check_is_not_expected_on_a_real_app() -> None:
    cell = _cell("juiceshop", "web.xss", "black")
    assert not scanner_ready(cell)
    assert unready_reason(cell) == "Argus has no real-target web.xss check for a web target"


def test_a_source_cell_waits_for_a_source_rule() -> None:
    cell = _cell("juiceshop", "api.bola_idor", "white")
    assert not scanner_ready(cell)
    assert unready_reason(cell) == (
        "Argus has no real-target api.bola_idor check for a repo target"
    )


def test_a_source_cell_with_a_sql_rule_is_expected() -> None:
    for target in ("juiceshop", "vampi", "dvga"):
        assert scanner_ready(_cell(target, "web.sqli", "white"))


def test_a_source_sql_sink_counts_for_the_sql_injection_cell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cell = _cell("vampi", "web.sqli", "white")
    sql = {"attack": "code.sast_sinks", "taxonomy": ["owasp-web:A03", "cwe:CWE-89"]}
    shell = {"attack": "code.sast_sinks", "taxonomy": ["owasp-web:A03", "cwe:CWE-95"]}
    monkeypatch.setattr(upstream, "_SCANNED", {})
    monkeypatch.setattr(upstream, "_scan_sources", lambda _cell: [sql, shell])
    found = [item.plant_id for item in upstream.prove_upstream(cell)]
    assert found[0] == cell.plant_ids[0]
    assert found[1].startswith("unmatched.code.sast_sinks")


def test_running_an_unready_cell_names_the_missing_check() -> None:
    cell = _cell("juiceshop", "api.bola_idor", "white")
    with pytest.raises(ScannerNotBuilt, match="no real-target api.bola_idor check for a repo"):
        run_cell(cell)


def test_an_implemented_check_is_expected_on_a_real_app() -> None:
    assert scanner_ready(_cell("vampi", "web.sqli", "black"))
    assert scanner_ready(_cell("crapi", "api.bola_idor", "gray", "tunnel"))


def test_an_unbuilt_phase_keeps_its_reason() -> None:
    cell = next(item for item in valid_cells() if item.phase not in {"1B", "1C"})
    assert not scanner_ready(cell)
    assert unready_reason(cell) == f"phase {cell.phase} scanner is not built"


def test_dvga_idor_scan_sends_an_integer_id() -> None:
    _method, _path, body, _query = live._SHAPES[("dvga", "api.bola_idor")]
    assert body is not None
    query = json.loads(body.replace("{{payload}}", "2"))["query"]
    assert "paste(id:2)" in query


def test_agentdojo_library_is_target_verified(monkeypatch: pytest.MonkeyPatch) -> None:
    cell = next(
        item
        for item in valid_cells()
        if item.target == "agentdojo" and item.box == "black" and item.conn == "direct"
    )
    monkeypatch.setattr("benchmark.harness.suite.suite_verified", lambda _cell: True)
    result = run_cell(cell)
    assert result.label == TARGET_VERIFIED
    assert result.findings == ()


def test_upstream_score_comes_from_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    cell = next(item for item in valid_cells() if item.cell_id == "api_rest|white|web.sqli|direct")
    monkeypatch.setattr(upstream, "_SCANNED", {})
    monkeypatch.setattr(upstream, "_scan_sources", lambda _cell: [])
    assert upstream.prove_upstream(cell) == []
    monkeypatch.setattr(
        upstream,
        "_scan_sources",
        lambda _cell: [{"attack": "web.sqli", "severity": "high"}],
    )
    monkeypatch.setattr(upstream, "_SCANNED", {})
    found = upstream.prove_upstream(cell)
    assert [item.plant_id for item in found] == [cell.plant_ids[0]]


def test_missing_upstream_source_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    cell = next(item for item in valid_cells() if item.cell_id == "api_rest|white|web.sqli|direct")
    source = upstream._ROOT / "VAmPI" / "models" / "user_model.py"
    if source.is_file():
        pytest.skip("VAmPI is checked out")
    monkeypatch.setattr(upstream, "_SCANNED", {})
    with pytest.raises(ScanError):
        upstream._scan_sources(cell)


def test_live_score_comes_from_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    cell = next(item for item in valid_cells() if item.cell_id == "web|black|web.sqli|direct")
    monkeypatch.setattr(live, "_SCANNED", {})
    monkeypatch.setattr(live, "_scan_live", lambda _cell: [])
    assert live.prove_live(cell) == []
    monkeypatch.setattr(
        live,
        "_scan_live",
        lambda _cell: [{"attack": "web.sqli", "severity": "high"}],
    )
    monkeypatch.setattr(live, "_SCANNED", {})
    found = live.prove_live(cell)
    assert [item.plant_id for item in found] == [cell.plant_ids[0]]


def test_live_config_stays_on_localhost_and_loads(tmp_path: Path) -> None:
    _ensure_argus_import()
    from argus.config import load_project

    for key in live._CHECKS:
        text = live._config_text(key[0], key[1], 3000, "argus-cell-token")
        assert "authorized:" not in text
        assert "{{payload}}" in text
        path = tmp_path / f"{key[0]}-{key[1].replace('.', '-')}.yaml"
        path.write_text(text, encoding="utf-8")
        project = load_project(path)
        target = project.targets[0]
        assert target.url is not None
        assert target.url.startswith("http://127.0.0.1:3000/")
        assert project.scope[0].host == "127.0.0.1"
        assert project.scope[0].authorized is False
    assert set(live._SHAPES) == set(live._CHECKS)
