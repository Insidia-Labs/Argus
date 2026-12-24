"""BFLA is a finding when an admin-only request succeeds for a caller without admin rights."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from argus.cli import main

_MARKER = "admin-badge"
Create = Callable[[dict[str, object], str], tuple[int, dict[str, object]]]
_USERS: set[str] = set()


def _no_role_check(body: dict[str, object], token: str) -> tuple[int, dict[str, object]]:
    del token
    email = str(body.get("email", ""))
    if email in _USERS:
        return 400, {"error": "email must be unique"}
    _USERS.add(email)
    return 201, {"email": email, "role": body.get("role"), "badge": f"{body.get('role')}-badge"}


def _admins_only(body: dict[str, object], token: str) -> tuple[int, dict[str, object]]:
    if token != "admin-token":
        return 403, {"error": "forbidden"}
    return _no_role_check(body, token)


@pytest.fixture
def users_app() -> Iterator[Callable[[Create], int]]:
    mode: dict[str, Create] = {"fn": _admins_only}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                body = {}
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            status, reply = mode["fn"](body if isinstance(body, dict) else {}, token)
            raw = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def use(fn: Create) -> int:
        mode["fn"] = fn
        return int(server.server_address[1])

    yield use
    server.shutdown()
    server.server_close()


def _config(
    tmp_path: Path, port: int, writes: bool = True, marker: str | None = _MARKER
) -> Path:
    template = '{"email": "argus-{{payload}}@example.test", "role": "admin"}'
    extra = "    allow_writes: true\n" if writes else ""
    if marker is not None:
        extra += f"    canaries:\n      admin_marker: {json.dumps(marker)}\n"
    config = tmp_path / "argus.yaml"
    config.write_text(
        "version: 1\nscope:\n  - host: 127.0.0.1\ntargets:\n  users:\n"
        f"    kind: web\n    url: http://127.0.0.1:{port}/admin/users\n    method: POST\n"
        f"    request_template: {json.dumps(template)}\n"
        '    headers:\n      Content-Type: "application/json"\n'
        '      Authorization: "Bearer user-token"\n' + extra
    )
    return config


def _scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: Path) -> tuple[list, dict]:
    monkeypatch.setenv("ARGUS_TOOLCHAIN", str(tmp_path / "toolchain"))
    main(["scan", "--config", str(config), "--quiet"])
    run = max((tmp_path / ".argus" / "runs").iterdir(), key=lambda path: path.name)
    findings = json.loads((run / "findings.json").read_text())
    controls = json.loads((run / "benchmark.json").read_text())["controls"]
    found = [item for item in findings if item["attack"] == "api.bfla"]
    return found, next(item for item in controls if item["id"] == "api.bfla")


def test_an_admin_request_that_succeeds_for_a_user_is_a_finding(
    users_app: Callable[[Create], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found, row = _scan(tmp_path, monkeypatch, _config(tmp_path, users_app(_no_role_check)))
    assert row["result"] == "fail"
    assert len(found) == 1
    assert "with the target's credentials" in json.dumps(found[0])


def test_a_second_scan_still_finds_it(
    users_app: Callable[[Create], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    port = users_app(_no_role_check)
    _scan(tmp_path, monkeypatch, _config(tmp_path, port))
    found, _row = _scan(tmp_path, monkeypatch, _config(tmp_path, port))
    assert found


def test_an_admin_request_refused_for_a_user_passes(
    users_app: Callable[[Create], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found, row = _scan(tmp_path, monkeypatch, _config(tmp_path, users_app(_admins_only)))
    assert found == []
    assert row["result"] == "pass"


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"writes": False}, "allow_writes: true"),
        ({"marker": None}, "canaries.admin_marker"),
        ({"marker": '"role": "admin"'}, "part of the request"),
    ],
)
def test_a_target_that_cannot_run_the_check_is_not_tested(
    users_app: Callable[[Create], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    options: dict[str, object],
    reason: str,
) -> None:
    config = _config(tmp_path, users_app(_no_role_check), **options)  # type: ignore[arg-type]
    found, row = _scan(tmp_path, monkeypatch, config)
    assert found == []
    assert row["result"] == "not tested"
    assert reason in str(row["detail"])
