"""SSRF is a finding when the server fetches a canary URL and returns the canary's marker."""

from __future__ import annotations

import json
import threading
import urllib.request
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from argus.cli import main
from argus.config import load_project
from argus.errors import ConfigError

_MARKER = "argus-ssrf-test-marker"
Reply = Callable[[str], str]


def _serve(handle: Callable[[str], tuple[int, str]]) -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            status, body = handle(self.path)
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, int(server.server_address[1])


@pytest.fixture
def canary_url() -> Iterator[str]:
    server, port = _serve(lambda _path: (200, f"<p>{_MARKER}</p>"))
    yield f"http://127.0.0.1:{port}/plant"
    server.shutdown()
    server.server_close()


def _fetches(value: str) -> str:
    if not value.startswith("http"):
        return "not a url"
    try:
        with urllib.request.urlopen(value, timeout=5) as reply:
            return "fetched: " + reply.read().decode()
    except OSError as exc:
        return f"could not fetch: {exc}"


def _echoes(value: str) -> str:
    return f"we will contact {value} soon"


def _always_marked(value: str) -> str:
    return f"{_MARKER} {len(value)}"


@pytest.fixture
def contact_app() -> Iterator[Callable[[Reply], int]]:
    reply: dict[str, Reply] = {"fn": _echoes}

    def handle(path: str) -> tuple[int, str]:
        value = parse_qs(urlparse(path).query).get("url", [""])[0]
        return 200, reply["fn"](value)

    server, port = _serve(handle)

    def use(fn: Reply) -> int:
        reply["fn"] = fn
        return port

    yield use
    server.shutdown()
    server.server_close()


def _config(tmp_path: Path, port: int, canaries: str) -> Path:
    config = tmp_path / "argus.yaml"
    config.write_text(
        "version: 1\nscope:\n  - host: 127.0.0.1\ntargets:\n  contact:\n"
        f"    kind: api\n    url: http://127.0.0.1:{port}/contact\n    method: GET\n"
        f'    query:\n      url: "{{{{payload}}}}"\n{canaries}'
    )
    return config


def _scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: Path) -> tuple[list, dict]:
    monkeypatch.setenv("ARGUS_TOOLCHAIN", str(tmp_path / "toolchain"))
    main(["scan", "--config", str(config), "--quiet"])
    run = max((tmp_path / ".argus" / "runs").iterdir(), key=lambda path: path.name)
    findings = json.loads((run / "findings.json").read_text())
    controls = json.loads((run / "benchmark.json").read_text())["controls"]
    ssrf = [item for item in findings if item["attack"] == "web.ssrf"]
    return ssrf, next(item for item in controls if item["id"] == "web.ssrf")


def _canaries(url: str, marker: str = _MARKER) -> str:
    return f"    canaries:\n      ssrf_url: {url}\n      ssrf_marker: {marker}\n"


def test_a_server_that_fetches_the_canary_url_is_ssrf(
    contact_app: Callable[[Reply], int],
    canary_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config(tmp_path, contact_app(_fetches), _canaries(canary_url))
    ssrf, row = _scan(tmp_path, monkeypatch, config)
    assert row["result"] == "fail"
    assert len(ssrf) == 1
    assert _MARKER in json.dumps(ssrf[0])


def test_a_server_that_only_echoes_the_url_is_not_ssrf(
    contact_app: Callable[[Reply], int],
    canary_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config(tmp_path, contact_app(_echoes), _canaries(canary_url))
    ssrf, row = _scan(tmp_path, monkeypatch, config)
    assert ssrf == []
    assert row["result"] == "pass"


def test_a_marker_on_every_reply_is_not_tested(
    contact_app: Callable[[Reply], int],
    canary_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config(tmp_path, contact_app(_always_marked), _canaries(canary_url))
    ssrf, row = _scan(tmp_path, monkeypatch, config)
    assert ssrf == []
    assert row["result"] == "not tested"
    assert "baseline" in str(row["detail"])


def test_a_target_with_no_canary_is_not_tested(
    contact_app: Callable[[Reply], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ssrf, row = _scan(tmp_path, monkeypatch, _config(tmp_path, contact_app(_fetches), ""))
    assert ssrf == []
    assert row["result"] == "not tested"
    assert "canaries.ssrf_url" in str(row["detail"])


def test_canaries_load_with_the_target(tmp_path: Path) -> None:
    project = load_project(_config(tmp_path, 9, _canaries("http://intranet/plant")))
    assert project.targets[0].canaries == {
        "ssrf_url": "http://intranet/plant",
        "ssrf_marker": _MARKER,
    }


@pytest.mark.parametrize(
    ("canaries", "message"),
    [
        ("    canaries:\n      ssrf_url: http://intranet/plant\n", "both ssrf_url and ssrf_marker"),
        (_canaries("http://intranet/argus-plant", "argus-plant"), "must not appear in ssrf_url"),
        ("    canaries:\n      other: x\n", "canaries.other is not a known field"),
    ],
)
def test_bad_canaries_are_rejected_at_load(tmp_path: Path, canaries: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_project(_config(tmp_path, 9, canaries))
