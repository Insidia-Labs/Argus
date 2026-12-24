"""The loopback relay only forwards a well-formed prompt from the engine that holds its token."""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from argus.adapters import RelayEndpoint
from argus.config import Project, load_project
from argus.errors import CliError
from argus.probes_relay import _handler, _with_model

_TOKEN = "relay-test-token"


def _project(tmp_path: Path, models: str = "") -> Project:
    config = tmp_path / "argus.yaml"
    config.write_text(
        "version: 1\nscope:\n  - host: 127.0.0.1\ntargets:\n  bot:\n    kind: chat\n"
        '    url: http://127.0.0.1:9/chat\n    request_template: \'{"q": "{{payload}}"}\'\n'
        + models,
        encoding="utf-8",
    )
    return load_project(config)


@pytest.fixture
def relay(tmp_path: Path) -> Iterator[tuple[int, list[tuple[str, str]]]]:
    project = _project(tmp_path)
    pairs: list[tuple[str, str]] = []
    handler = _handler(_TOKEN, pairs, None, None, project.targets[0], project, tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield int(server.server_address[1]), pairs
    server.shutdown()
    server.server_close()


def _post(port: int, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.putrequest("POST", "/send")
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.endheaders(body)
        reply = connection.getresponse()
        return reply.status, reply.read()
    finally:
        connection.close()


def _auth(body: bytes) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TOKEN}", "Content-Length": str(len(body))}


@pytest.mark.parametrize(
    ("body", "headers", "status"),
    [
        (b'{"prompt": "hi"}', {"Content-Length": "16"}, 401),
        (b'{"prompt": "hi"}', {"Authorization": "Bearer wrong", "Content-Length": "16"}, 401),
        (b"", {"Authorization": f"Bearer {_TOKEN}", "Content-Length": "many"}, 400),
        (b"", {"Authorization": f"Bearer {_TOKEN}", "Content-Length": "2000000"}, 413),
        (b"{not json", _auth(b"{not json"), 400),
        (b'{"text": "no prompt"}', _auth(b'{"text": "no prompt"}'), 400),
    ],
)
def test_a_bad_request_is_refused_and_never_forwarded(
    relay: tuple[int, list[tuple[str, str]]], body: bytes, headers: dict[str, str], status: int
) -> None:
    port, pairs = relay
    assert _post(port, body, headers)[0] == status
    assert pairs == []


def test_a_good_prompt_is_forwarded_and_recorded(
    relay: tuple[int, list[tuple[str, str]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def echo(_target: object, prompt: str, _scope: object, _root: object) -> str:
        return f"re {prompt}"

    monkeypatch.setattr("argus.probes.exchange", echo)
    port, pairs = relay
    body = b'{"prompt": "hi"}'
    status, reply = _post(port, body, _auth(body))
    assert status == 200
    assert json.loads(reply) == {"text": "re hi"}
    assert pairs == [("hi", "re hi")]


def test_a_target_failure_is_a_502(
    relay: tuple[int, list[tuple[str, str]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_args: object) -> str:
        raise CliError("target down")

    monkeypatch.setattr("argus.probes.exchange", fail)
    port, pairs = relay
    body = b'{"prompt": "hi"}'
    assert _post(port, body, _auth(body))[0] == 502
    assert pairs == []


def test_an_openai_compatible_attacker_model_is_handed_to_the_engine(tmp_path: Path) -> None:
    models = (
        "models:\n  attacker:\n    provider: openai-compatible\n"
        "    base_url: http://127.0.0.1:8000/v1/\n    model: tiny\n"
    )
    relay = RelayEndpoint("http://127.0.0.1:1/send", _TOKEN)
    endpoint = _with_model(relay, _project(tmp_path, models))
    assert (endpoint.model_url, endpoint.model) == ("http://127.0.0.1:8000/v1", "tiny")


def test_no_attacker_model_leaves_the_endpoint_as_it_is(tmp_path: Path) -> None:
    endpoint = RelayEndpoint("http://127.0.0.1:1/send", _TOKEN)
    assert _with_model(endpoint, _project(tmp_path)) == endpoint
