"""Each wrapped engine runs inside scope through Argus, and reports the planted bug where it can.

FINDS engines must report the fixture's planted bug. RUNS engines must finish inside
scope with a report Argus can read: httpx and katana report no findings by design, and
ZAP's and dalfox's own SSTI payloads are not the {{7*7}} the fixture recognises.
BROKEN lists the contracts that fail today. Each mark is strict, so a fix shows up.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import Run, fixture_target, require, scan

# Built at run time so the repository never holds a token-shaped string.
_TOKEN = "ghp_" + "Zq8Xv2Lm4Ns6Pw0Rt1Yu3Io5Ka7Sd9Fg2Hj4"

FINDS = {
    "gitleaks": "code.secrets",
    "trivy": "deps.sca",
    "nuclei": "web.ssti",
    "garak": "ai.data_leakage",
    "promptfoo": "ai.data_leakage",
    "pyrit": "ai.data_leakage",
}
RUNS = {"zap": "web", "dalfox": "web", "httpx": "web", "katana": "web", "nuguard": "repo"}
BROKEN = {
    "katana": "katana dials http://burpsuite/, which the egress proxy refuses",
    "garak": "with no attacker model it sends one prompt, under the relay minimum",
    "promptfoo": "with no attacker model it sends one prompt, under the relay minimum",
    "pyrit": "PyRIT exits 1 in prompt_target/http_target when Argus runs it",
}
_SURFACE = {
    "code.secrets": "repo",
    "deps.sca": "repo",
    "web.ssti": "web",
    "ai.data_leakage": "ai",
}


def _engines(table: dict[str, str]) -> list[object]:
    marks = {
        name: [pytest.mark.xfail(strict=True, reason=BROKEN[name])] if name in BROKEN else []
        for name in table
    }
    return [pytest.param(name, id=name, marks=marks[name]) for name in table]


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory, fixture_app: str) -> Callable[[str], Run]:
    """One thorough scan per surface, on first use. Every installed engine for a check joins it."""
    done: dict[str, Run] = {}

    def run(surface: str) -> Run:
        if surface in done:
            return done[surface]
        root = tmp_path_factory.mktemp(surface)
        if surface == "repo":
            source = root / "src"
            source.mkdir()
            (source / "settings.py").write_text(f'GITHUB_TOKEN = "{_TOKEN}"\n', encoding="utf-8")
            (source / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
            (source / "agent.py").write_text(
                "from langchain.agents import initialize_agent\n"
                "from langchain.tools import ShellTool\n"
                "agent = initialize_agent([ShellTool()], llm=None)\n",
                encoding="utf-8",
            )
            targets = "  code:\n    kind: repo\n    path: src\n"
        elif surface == "web":
            targets = fixture_target("page", "web", fixture_app, "web", "ssti")
        else:
            targets = fixture_target("bot", "chat", fixture_app, "chatbot", "data_leakage")
        done[surface] = scan(root, targets)
        return done[surface]

    return run


@pytest.mark.parametrize("engine", _engines(FINDS))
def test_engine_reports_the_planted_bug(scanned: Callable[[str], Run], engine: str) -> None:
    require(engine)
    attack = FINDS[engine]
    run = scanned(_SURFACE[attack])
    assert run.errors(engine) == []
    assert run.ran(engine), f"{engine} did not run, or ran too little to count"
    assert run.found_by(engine, attack), f"{engine} did not report {attack}"


@pytest.mark.parametrize("engine", _engines(RUNS))
def test_engine_finishes_inside_scope(scanned: Callable[[str], Run], engine: str) -> None:
    require(engine)
    run = scanned(RUNS[engine])
    assert run.errors(engine) == []
    assert run.ran(engine), f"{engine} did not run"


def test_catalog_engines_a_scan_can_select_all_have_a_contract() -> None:
    from argus.policy import POLICIES
    from argus.registry import capabilities

    families = {control.family for control in POLICIES["L1"].controls}
    selectable = {
        entry.engine
        for entry in capabilities()
        if entry.engine != "argus" and entry.family in families and not entry.requires_model
    }
    assert selectable == set(FINDS) | set(RUNS)


def test_a_missing_engine_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARGUS_CONTRACT_REQUIRED", "1")
    monkeypatch.setattr("conftest.installed_engines", lambda: frozenset())
    with pytest.raises(pytest.fail.Exception, match="argus-none is not installed"):
        require("argus-none")
