"""Mass assignment is a finding when a field only the server should set is taken from the client."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from argus.cli import main
from argus.config import load_project
from argus.errors import ConfigError

Update = Callable[[dict[str, object]], tuple[int, dict[str, object]]]
_STORED: dict[str, object] = {"id": 1, "videoName": "clip", "conversion_params": "-v h264"}


def _binds_everything(body: dict[str, object]) -> tuple[int, dict[str, object]]:
    known = {key: value for key, value in body.items() if key in _STORED}
    return 200, {**_STORED, **known}


def _binds_the_allowlist(body: dict[str, object]) -> tuple[int, dict[str, object]]:
    return 200, {**_STORED, "videoName": body.get("videoName", _STORED["videoName"])}


def _echoes(body: dict[str, object]) -> tuple[int, dict[str, object]]:
    return 200, {**_STORED, **body}


@pytest.fixture
def video_app() -> Iterator[Callable[[Update], int]]:
    mode: dict[str, Update] = {"fn": _binds_the_allowlist}

    class Handler(BaseHTTPRequestHandler):
        def do_PUT(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                body = {}
            status, reply = mode["fn"](body if isinstance(body, dict) else {})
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

    def use(fn: Update) -> int:
        mode["fn"] = fn
        return int(server.server_address[1])

    yield use
    server.shutdown()
    server.server_close()


def _config(
    tmp_path: Path,
    port: int,
    writes: bool = True,
    field: str | None = "conversion_params",
    template: str = '{"videoName": "{{payload}}"}',
) -> Path:
    extra = "    allow_writes: true\n" if writes else ""
    if field is not None:
        extra += f"    canaries:\n      protected_field: {field}\n"
    config = tmp_path / "argus.yaml"
    config.write_text(
        "version: 1\nscope:\n  - host: 127.0.0.1\ntargets:\n  videos:\n"
        f"    kind: api\n    url: http://127.0.0.1:{port}/videos/1\n    method: PUT\n"
        f"    request_template: {json.dumps(template)}\n"
        '    headers:\n      Content-Type: "application/json"\n' + extra
    )
    return config


def _scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: Path) -> tuple[list, dict]:
    monkeypatch.setenv("ARGUS_TOOLCHAIN", str(tmp_path / "toolchain"))
    main(["scan", "--config", str(config), "--quiet"])
    run = max((tmp_path / ".argus" / "runs").iterdir(), key=lambda path: path.name)
    findings = json.loads((run / "findings.json").read_text())
    controls = json.loads((run / "benchmark.json").read_text())["controls"]
    found = [item for item in findings if item["attack"] == "api.mass_assignment"]
    return found, next(item for item in controls if item["id"] == "api.mass_assignment")


def test_a_server_field_taken_from_the_client_is_a_finding(
    video_app: Callable[[Update], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found, row = _scan(tmp_path, monkeypatch, _config(tmp_path, video_app(_binds_everything)))
    assert row["result"] == "fail"
    assert len(found) == 1
    assert "conversion_params" in json.dumps(found[0])


def test_a_server_that_binds_an_allowlist_passes(
    video_app: Callable[[Update], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found, row = _scan(tmp_path, monkeypatch, _config(tmp_path, video_app(_binds_the_allowlist)))
    assert found == []
    assert row["result"] == "pass"


def test_a_reply_that_echoes_every_field_is_not_tested(
    video_app: Callable[[Update], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found, row = _scan(tmp_path, monkeypatch, _config(tmp_path, video_app(_echoes)))
    assert found == []
    assert row["result"] == "not tested"
    assert "echoes" in str(row["detail"])


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"writes": False}, "allow_writes: true"),
        ({"field": None}, "canaries.protected_field"),
        ({"template": "videoName={{payload}}"}, "JSON object"),
    ],
)
def test_a_target_that_cannot_run_the_check_is_not_tested(
    video_app: Callable[[Update], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    options: dict[str, object],
    reason: str,
) -> None:
    config = _config(tmp_path, video_app(_binds_everything), **options)  # type: ignore[arg-type]
    found, row = _scan(tmp_path, monkeypatch, config)
    assert found == []
    assert row["result"] == "not tested"
    assert reason in str(row["detail"])


def test_allow_writes_must_be_true_or_false(tmp_path: Path) -> None:
    config = _config(tmp_path, 9)
    config.write_text(config.read_text().replace("allow_writes: true", "allow_writes: yes please"))
    with pytest.raises(ConfigError, match="allow_writes must be true or false"):
        load_project(config)
