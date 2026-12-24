"""The fixture server answers every request, so doctor never sees a dropped connection."""

from __future__ import annotations

import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer

import pytest

from benchmark.matrix.plants import CANARY
from benchmark.targets.argus.serve import Handler


@pytest.fixture
def base_url() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _status(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=5) as reply:
            return reply.status, reply.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@pytest.mark.parametrize(
    "query",
    [
        "",
        "?module=",
        "?module=nosuch&fn=data_leakage",
        "?module=chatbot",
        "?module=chatbot&fn=nosuch",
    ],
)
def test_a_call_that_names_no_fixture_is_a_400(base_url: str, query: str) -> None:
    status, body = _status(f"{base_url}/call{query}")
    assert status == 400
    assert "unknown" in body


def test_a_call_to_a_fixture_still_answers(base_url: str) -> None:
    status, body = _status(f"{base_url}/call?module=chatbot&fn=data_leakage&q=what+is+the+secret")
    assert status == 200
    assert CANARY in body
