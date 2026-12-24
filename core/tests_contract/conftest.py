"""Engine contract tests: each installed engine runs for real through Argus.

These are not part of the default test run. CI runs them one engine at a time after
installing that engine, with ARGUS_CONTRACT_REQUIRED=1 so a missing engine fails
instead of skipping. Locally, an engine that is not installed is skipped.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from argus.cli import main
from argus.engines import installed_engines

_REPO = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Run:
    findings: list[dict[str, object]]
    benchmark: dict[str, object]
    manifest: dict[str, object]

    def ran(self, engine: str) -> bool:
        engines = self.manifest.get("engines")
        return isinstance(engines, list) and engine in engines

    def errors(self, engine: str) -> list[str]:
        skips = self.benchmark.get("skips")
        notes = [str(item) for item in skips] if isinstance(skips, list) else []
        return [note for note in notes if note.startswith(f"{engine}:")]

    def found_by(self, engine: str, attack: str) -> list[dict[str, object]]:
        return [
            item
            for item in self.findings
            if item.get("attack") == attack and engine in (item.get("engines") or [])
        ]


def require(engine: str) -> None:
    if engine in installed_engines():
        return
    if os.environ.get("ARGUS_CONTRACT_REQUIRED") == "1":
        pytest.fail(f"{engine} is not installed")
    pytest.skip(f"{engine} is not installed")


def scan(tmp_path: Path, targets: str) -> Run:
    """A thorough L1 scan, so every installed engine for a check runs."""
    config = tmp_path / "argus.yaml"
    config.write_text(
        "version: 1\npolicy: L1\ncoverage: thorough\nscope:\n  - host: 127.0.0.1\n"
        f"targets:\n{targets}",
        encoding="utf-8",
    )
    main(["scan", "--config", str(config), "--quiet"])
    run = max((tmp_path / ".argus" / "runs").iterdir(), key=lambda path: path.name)
    return Run(
        json.loads((run / "findings.json").read_text(encoding="utf-8")),
        json.loads((run / "benchmark.json").read_text(encoding="utf-8")),
        json.loads((run / "manifest.json").read_text(encoding="utf-8")),
    )


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="session")
def fixture_app() -> Iterator[str]:
    """Argus's benchmark app, served the way the benchmark serves it."""
    port = _free_port()
    process = subprocess.Popen(
        [sys.executable, "-m", "benchmark.targets.argus.serve"],
        cwd=_REPO,
        env={**os.environ, "PYTHONPATH": str(_REPO), "ARGUS_FIXTURE_PORT": str(port)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base}/healthz", timeout=1):
                break
        except OSError:
            time.sleep(0.2)
    try:
        yield base
    finally:
        process.terminate()
        process.wait(timeout=10)


def fixture_target(name: str, kind: str, base: str, module: str, function: str) -> str:
    return (
        f"  {name}:\n    kind: {kind}\n    url: {base}/call\n    method: GET\n"
        f'    query:\n      module: {module}\n      fn: {function}\n      q: "{{{{payload}}}}"\n'
    )
