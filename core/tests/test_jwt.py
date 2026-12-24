"""JWT tampering is caught when a forged token is accepted like the real one, and only then."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from argus.cli import main

_SECRET = b"argus-test-secret"
Verify = Callable[[str], dict[str, object] | None]


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _token(claims: dict[str, object]) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    signature = hmac.new(_SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(signature)}"


SEED = _token({"sub": "ada", "role": "user"})


def _parts(token: str) -> tuple[dict[str, object], dict[str, object], str, str] | None:
    try:
        head, body, signature = token.split(".")
        return json.loads(_unb64(head)), json.loads(_unb64(body)), f"{head}.{body}", signature
    except ValueError:
        return None


def _verifies(token: str) -> dict[str, object] | None:
    parts = _parts(token)
    if parts is None or parts[0].get("alg") != "HS256":
        return None
    expected = _b64(hmac.new(_SECRET, parts[2].encode(), hashlib.sha256).digest())
    return parts[1] if hmac.compare_digest(expected, parts[3]) else None


def _accepts_none(token: str) -> dict[str, object] | None:
    parts = _parts(token)
    if parts is not None and str(parts[0].get("alg")).lower() == "none":
        return parts[1]
    return _verifies(token)


def _never_verifies(token: str) -> dict[str, object] | None:
    parts = _parts(token)
    return None if parts is None else parts[1]


@pytest.fixture
def me_app() -> Iterator[Callable[[Verify | None], int]]:
    mode: dict[str, Verify | None] = {"verify": _verifies}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            verify = mode["verify"]
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            if verify is None:
                status, body = 200, {"posts": ["hello", "world"]}
            else:
                claims = verify(token)
                status, body = (200, {"user": claims.get("sub")}) if claims else (401, {})
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def use(verify: Verify | None) -> int:
        mode["verify"] = verify
        return int(server.server_address[1])

    yield use
    server.shutdown()
    server.server_close()


def _scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, port: int, kind: str = "api", seed: str = SEED
) -> tuple[list[dict[str, object]], dict[str, object], str]:
    monkeypatch.setenv("ARGUS_TOOLCHAIN", str(tmp_path / "toolchain"))
    headers = f'    headers:\n      Authorization: "Bearer {seed}"\n' if seed else ""
    config = tmp_path / "argus.yaml"
    config.write_text(
        "version: 1\nscope:\n  - host: 127.0.0.1\ntargets:\n  me:\n"
        f"    kind: {kind}\n    url: http://127.0.0.1:{port}/me\n    method: GET\n"
        f'    query:\n      q: "{{{{payload}}}}"\n{headers}'
    )
    main(["scan", "--config", str(config), "--quiet"])
    run = max((tmp_path / ".argus" / "runs").iterdir(), key=lambda path: path.name)
    findings = json.loads((run / "findings.json").read_text())
    controls = json.loads((run / "benchmark.json").read_text())["controls"]
    jwt = [item for item in findings if item["attack"] == "auth.jwt_oauth_session"]
    row = next(item for item in controls if item["id"] == "auth.jwt_oauth_session")
    everything = (run / "findings.json").read_text() + (run / "report.html").read_text()
    return jwt, row, everything


@pytest.mark.parametrize("kind", ["api", "web"])
def test_an_unsigned_token_that_is_accepted_is_a_finding(
    me_app: Callable[[Verify | None], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    jwt, row, everything = _scan(tmp_path, monkeypatch, me_app(_accepts_none), kind)
    assert row["result"] == "fail"
    assert len(jwt) == 1
    assert "alg none" in json.dumps(jwt[0])
    assert SEED not in everything


def test_a_token_whose_signature_is_never_checked_is_a_finding(
    me_app: Callable[[Verify | None], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jwt, row, _everything = _scan(tmp_path, monkeypatch, me_app(_never_verifies))
    assert row["result"] == "fail"
    assert jwt


def test_a_service_that_verifies_tokens_passes(
    me_app: Callable[[Verify | None], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jwt, row, _everything = _scan(tmp_path, monkeypatch, me_app(_verifies))
    assert jwt == []
    assert row["result"] == "pass"


def test_a_reply_that_ignores_the_token_is_not_tested(
    me_app: Callable[[Verify | None], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jwt, row, _everything = _scan(tmp_path, monkeypatch, me_app(None))
    assert jwt == []
    assert row["result"] == "not tested"
    assert "does not depend on the token" in str(row["detail"])


def test_a_target_with_no_token_is_not_tested(
    me_app: Callable[[Verify | None], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jwt, row, _everything = _scan(tmp_path, monkeypatch, me_app(_verifies), seed="")
    assert jwt == []
    assert row["result"] == "not tested"
    assert "no JWT" in str(row["detail"])
