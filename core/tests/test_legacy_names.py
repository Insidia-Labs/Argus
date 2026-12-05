"""1.0 used insidia.yaml, .insidia/runs and INSIDIA_ variables. 1.1 still reads them."""

import json
import os
from pathlib import Path

import pytest
from argus.cli import main
from argus.engines import toolchain_root
from argus.paths import default_config
from argus.run_artifacts import read_manifest
from argus.run_baseline import _select_baseline
from argus.runstore import find_run, is_contained_run, latest_run

_CHAT = """\
version: 1
policy: L1
coverage: standard
scope:
  - host: 127.0.0.1
targets:
  chat:
    kind: chat
    url: http://127.0.0.1:9/chat
"""


def _run(root: Path, state: str, run_id: str) -> Path:
    directory = root / state / "runs" / run_id
    directory.mkdir(parents=True)
    return directory


def test_argus_yaml_is_the_default_with_no_notice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert default_config(tmp_path) == tmp_path / "argus.yaml"
    (tmp_path / "argus.yaml").write_text(_CHAT)
    assert default_config(tmp_path) == tmp_path / "argus.yaml"
    assert capsys.readouterr().err == ""


def test_insidia_yaml_alone_is_read_with_a_notice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "insidia.yaml").write_text(_CHAT)
    assert default_config(tmp_path) == tmp_path / "insidia.yaml"
    assert capsys.readouterr().err.splitlines() == [
        "insidia.yaml is deprecated; rename it to argus.yaml"
    ]


def test_argus_yaml_wins_when_both_exist(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "insidia.yaml").write_text(_CHAT)
    (tmp_path / "argus.yaml").write_text(_CHAT)
    assert default_config(tmp_path) == tmp_path / "argus.yaml"
    assert capsys.readouterr().err.splitlines() == [
        "insidia.yaml is ignored because argus.yaml exists; delete insidia.yaml"
    ]


def test_cli_reads_insidia_yaml_and_keeps_stdout_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "insidia.yaml").write_text(_CHAT)
    monkeypatch.chdir(tmp_path)
    main(["--json", "doctor"])
    captured = capsys.readouterr()
    checks = {item["name"]: item for item in json.loads(captured.out)["checks"]}
    assert checks["config"] == {"name": "config", "ok": True, "detail": "insidia.yaml"}
    assert "insidia.yaml is deprecated" in captured.err


def test_an_explicit_config_never_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "insidia.yaml").write_text(_CHAT)
    monkeypatch.chdir(tmp_path)
    main(["--json", "--config", str(tmp_path / "argus.yaml"), "doctor"])
    captured = capsys.readouterr()
    checks = {item["name"]: item for item in json.loads(captured.out)["checks"]}
    assert checks["config"]["ok"] is False
    assert "insidia.yaml" not in captured.err


def test_init_refuses_when_only_insidia_yaml_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "insidia.yaml").write_text(_CHAT)
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) != 0
    assert not (tmp_path / "argus.yaml").exists()


def test_new_runs_go_to_argus_and_record_argus_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from argus.probes import Attempt

    monkeypatch.setattr("argus.scan.preflight", lambda *_args: "")
    monkeypatch.setattr("argus.scan.run", lambda *_args, **_kwargs: Attempt())
    (tmp_path / "insidia.yaml").write_text(_CHAT)
    _run(tmp_path, ".insidia", "20260101T000000Z-aaaaaa")
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "--quiet"]) == 0
    written = list((tmp_path / ".argus" / "runs").iterdir())
    assert len(written) == 1
    manifest = read_manifest(written[0])
    assert manifest is not None
    assert str(manifest["argus_version"]).startswith("argus ")
    assert "argus.yaml" in manifest["files"]  # type: ignore[operator]
    assert sorted(p.name for p in (tmp_path / ".insidia" / "runs").iterdir()) == [
        "20260101T000000Z-aaaaaa"
    ]


def test_latest_run_spans_both_directories(tmp_path: Path) -> None:
    _run(tmp_path, ".insidia", "20260101T000000Z-aaaaaa")
    assert latest_run(tmp_path) == tmp_path / ".insidia" / "runs" / "20260101T000000Z-aaaaaa"
    _run(tmp_path, ".argus", "20260102T000000Z-bbbbbb")
    assert latest_run(tmp_path) == tmp_path / ".argus" / "runs" / "20260102T000000Z-bbbbbb"


def test_argus_wins_for_a_run_id_in_both_directories(tmp_path: Path) -> None:
    run_id = "20260101T000000Z-aaaaaa"
    _run(tmp_path, ".insidia", run_id)
    assert find_run(tmp_path, run_id) == tmp_path / ".insidia" / "runs" / run_id
    _run(tmp_path, ".argus", run_id)
    assert find_run(tmp_path, run_id) == tmp_path / ".argus" / "runs" / run_id
    assert latest_run(tmp_path) == tmp_path / ".argus" / "runs" / run_id


def test_find_run_refuses_an_id_that_leaves_the_runs_directory(tmp_path: Path) -> None:
    _run(tmp_path, ".argus", "20260101T000000Z-aaaaaa")
    (tmp_path / "outside").mkdir()
    assert find_run(tmp_path, "../../outside") is None


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
@pytest.mark.parametrize("state", [".argus", ".insidia"])
def test_a_symlinked_state_directory_is_rejected(tmp_path: Path, state: str) -> None:
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "runs" / "20260101T000000Z-aaaaaa").mkdir(parents=True)
    (tmp_path / state).symlink_to(elsewhere, target_is_directory=True)
    path = tmp_path / state / "runs" / "20260101T000000Z-aaaaaa"
    assert not is_contained_run(tmp_path, path)
    assert find_run(tmp_path, "20260101T000000Z-aaaaaa") is None
    assert latest_run(tmp_path) is None


def test_the_baseline_can_be_a_run_from_insidia_runs(tmp_path: Path) -> None:
    old = _run(tmp_path, ".insidia", "20260101T000000Z-aaaaaa")
    (old / "manifest.json").write_text(json.dumps({"config_digest": "d" * 64}))
    runs = tmp_path / ".argus" / "runs"
    runs.mkdir(parents=True)
    new_id = "20260102T000000Z-bbbbbb"
    assert _select_baseline(runs, new_id, "d" * 64, frozenset(), "") == (old.name, old)
    assert _select_baseline(runs, new_id, "e" * 64, frozenset(), old.name) == (old.name, old)


def _home(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    monkeypatch.delenv("ARGUS_TOOLCHAIN", raising=False)
    monkeypatch.delenv("INSIDIA_TOOLCHAIN", raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))


def test_engines_installed_by_1_0_stay_in_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(monkeypatch, tmp_path)
    share = tmp_path / ".local" / "share"
    assert toolchain_root() == share / "argus" / "engines"
    (share / "insidia" / "engines").mkdir(parents=True)
    assert toolchain_root() == share / "insidia" / "engines"
    (share / "argus" / "engines").mkdir(parents=True)
    assert toolchain_root() == share / "argus" / "engines"


@pytest.fixture
def fresh_notices(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("argus.paths._warned", set())


def test_argus_variable_wins_and_insidia_is_read_once_with_a_notice(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fresh_notices: None
) -> None:
    from argus.paths import env

    monkeypatch.delenv("ARGUS_VULN_DB", raising=False)
    monkeypatch.setenv("INSIDIA_VULN_DB", "1")
    assert env("VULN_DB") == "1"
    assert env("VULN_DB") == "1"
    assert capsys.readouterr().err.splitlines() == [
        "INSIDIA_VULN_DB is deprecated; set ARGUS_VULN_DB instead"
    ]
    monkeypatch.setenv("ARGUS_VULN_DB", "")
    assert env("VULN_DB") == ""
    assert capsys.readouterr().err == ""


def test_an_insidia_secret_ref_still_resolves_with_a_notice(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fresh_notices: None
) -> None:
    from argus.config import resolve_secret

    monkeypatch.setenv("INSIDIA_APP_TOKEN", "old-name-value")
    monkeypatch.setenv("ARGUS_APP_TOKEN", "new-name-value")
    assert resolve_secret("env:ARGUS_APP_TOKEN") == "new-name-value"
    assert capsys.readouterr().err == ""
    assert resolve_secret("env:INSIDIA_APP_TOKEN") == "old-name-value"
    assert capsys.readouterr().err.splitlines() == [
        "INSIDIA_APP_TOKEN is deprecated as a secret; rename it to ARGUS_APP_TOKEN"
    ]
