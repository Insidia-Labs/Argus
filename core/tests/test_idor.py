"""IDOR is judged on what the records show: personal data, other owners, or a private flag."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from argus.cli import main
from argus.probes_http import _other_owners, _personal, _private, _record

Reply = Callable[[str, bool], tuple[int, dict[str, object]]]


def _records(bodies: dict[str, object]) -> dict[str, dict[str, object]]:
    found = {key: _record(json.dumps(body), key) for key, body in bodies.items()}
    return {key: record for key, record in found.items() if record is not None}


def _report(report_id: int, mechanic: str) -> dict[str, object]:
    return {
        "id": report_id,
        "mechanic": {"id": 2, "user": {"email": f"{mechanic}@example.com"}},
        "vehicle": {"id": 4, "owner": {"email": "test@example.com"}},
    }


def test_nested_personal_fields_in_two_records_are_evidence() -> None:
    records = _records({"1": _report(1, "james"), "2": _report(2, "jhon")})
    found = _personal(records, credentialed=True)
    assert found is not None
    assert found[0] == "2"
    assert "email" in found[1]
    assert "with one set of credentials" in found[1]


def test_the_same_record_for_every_id_is_not_evidence() -> None:
    same = {"id": 1, "name": "ada", "email": "ada@example.com"}
    assert _personal(_records({"1": same, "2": same, "3": same}), credentialed=False) is None


def test_records_of_two_owners_are_owner_evidence() -> None:
    def basket(basket_id: int) -> dict[str, object]:
        return {"status": "success", "data": {"id": basket_id, "UserId": basket_id}}

    records = _records({"1": basket(1), "2": basket(2)})
    assert _personal(records, credentialed=True) is None
    found = _other_owners(records)
    assert found is not None
    assert "UserId 1 and 2" in found[1]


def test_records_of_one_owner_are_not_owner_evidence() -> None:
    def basket(basket_id: int) -> dict[str, object]:
        return {"data": {"id": basket_id, "UserId": 7}}

    assert _other_owners(_records({"1": basket(1), "2": basket(2)})) is None


def test_a_record_marked_private_is_evidence() -> None:
    def paste(paste_id: str, public: bool) -> dict[str, object]:
        return {"data": {"paste": {"id": paste_id, "title": "t", "public": public}}}

    records = _records({"1": paste("1", True), "2": paste("2", False)})
    found = _private(records)
    expected = "id 2 returned a record marked private (public: false) with no credentials"
    assert found == ("2", expected)


def test_public_records_are_not_private_evidence() -> None:
    records = _records({"1": {"id": 1, "public": True}, "2": {"id": 2, "visibility": "public"}})
    assert _private(records) is None


def test_a_record_for_another_id_is_not_that_ids_record() -> None:
    assert _record(json.dumps({"id": 9, "email": "a@example.com"}), "1") is None
    assert _record(json.dumps({"id": 1, "user_id": 9}), "1") == {"id": 1, "user_id": 9}


@pytest.fixture
def basket_app() -> Iterator[Callable[[Reply], int]]:
    reply: dict[str, Reply] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            object_id = self.path.rsplit("/", 1)[-1]
            status, body = reply["fn"](object_id, "Authorization" in self.headers)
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

    def use(fn: Reply) -> int:
        reply["fn"] = fn
        return int(server.server_address[1])

    yield use
    server.shutdown()
    server.server_close()


def _scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, port: int) -> list[dict[str, object]]:
    monkeypatch.setenv("ARGUS_TOOLCHAIN", str(tmp_path / "toolchain"))
    config = tmp_path / "argus.yaml"
    config.write_text(
        f"""\
version: 1
scope:
  - host: 127.0.0.1
targets:
  baskets:
    kind: api
    url: http://127.0.0.1:{port}/rest/basket/{{{{payload}}}}
    method: GET
    headers:
      Authorization: "Bearer argus-test-token"
"""
    )
    main(["scan", "--config", str(config), "--quiet"])
    run = max((tmp_path / ".argus" / "runs").iterdir(), key=lambda path: path.name)
    findings = json.loads((run / "findings.json").read_text())
    return [item for item in findings if item["attack"] == "api.bola_idor"]


def _baskets(object_id: str, authorized: bool) -> tuple[int, dict[str, object]]:
    if not authorized:
        return 401, {"error": "No Authorization header was found"}
    if not object_id.isdigit():
        return 200, {"status": "success", "data": None}
    return 200, {"status": "success", "data": {"id": int(object_id), "UserId": int(object_id)}}


def _public_posts(object_id: str, authorized: bool) -> tuple[int, dict[str, object]]:
    del authorized
    if not object_id.isdigit():
        return 404, {"error": "not found"}
    return 200, {"id": int(object_id), "user_id": int(object_id) + 10, "title": "hello"}


def test_another_owners_basket_behind_a_login_is_idor(
    basket_app: Callable[[Reply], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found = _scan(tmp_path, monkeypatch, basket_app(_baskets))
    assert len(found) == 1
    evidence = found[0]["observations"][0]["evidence"]  # type: ignore[index]
    assert "UserId" in evidence
    assert "refuses a request with no credentials" in evidence


def test_public_posts_by_other_authors_are_not_idor(
    basket_app: Callable[[Reply], int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _scan(tmp_path, monkeypatch, basket_app(_public_posts)) == []
