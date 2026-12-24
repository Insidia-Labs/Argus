"""python -m argus runs the CLI, and the build id comes from a wheel record or this checkout."""

from __future__ import annotations

import runpy
import subprocess
from pathlib import Path

import argus
import pytest


def test_python_dash_m_runs_the_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["argus", "--version"])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("argus", run_name="__main__")
    assert stopped.value.code == 0
    assert capsys.readouterr().out.startswith(f"argus {argus.__version__}")


def _package(root: Path) -> Path:
    package = root / "argus"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    return package / "__init__.py"


def test_a_wheel_reads_its_build_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = _package(tmp_path)
    (module.parent / "BUILD").write_text("v1.1.0\n", encoding="utf-8")
    monkeypatch.setattr(argus, "__file__", str(module))
    assert argus.build_id() == "v1.1.0"


def test_an_install_inside_another_project_has_no_build_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(argus, "__file__", str(_package(tmp_path)))
    assert argus.build_id() == ""


def test_a_checkout_without_git_has_no_build_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _package(tmp_path / "core")
    (tmp_path / "core" / "pyproject.toml").write_text("", encoding="utf-8")
    (tmp_path / ".git").mkdir()

    def missing(*_args: object, **_kwargs: object) -> object:
        raise FileNotFoundError("git")

    monkeypatch.setattr(argus, "__file__", str(module))
    monkeypatch.setattr(subprocess, "run", missing)
    assert argus.build_id() == ""
    assert argus.version_text() == f"argus {argus.__version__}"
