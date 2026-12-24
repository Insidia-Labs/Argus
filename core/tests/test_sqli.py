"""SQL injection is caught on a concatenated query and quiet on a parameterised one."""

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from argus.cli import main
from argus.policy import get_policy

_ROWS = (("ada", "one"), ("grace", "two"), ("linus", "three"))
Reply = Callable[[str], tuple[int, str]]


def _database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE accounts (name TEXT, note TEXT)")
    connection.executemany("INSERT INTO accounts VALUES (?, ?)", _ROWS)
    return connection


def _concatenated(query: str) -> tuple[int, str]:
    with closing(_database()) as connection:
        try:
            found = connection.execute(
                f"SELECT name, note FROM accounts WHERE name = '{query}'"
            ).fetchall()
        except sqlite3.Error as exc:
            return 500, f"sqlite3.OperationalError: {exc}"
        return 200, json.dumps([{"name": name, "note": note} for name, note in found])


def _boolean_only(query: str) -> tuple[int, str]:
    """The same concatenated query, with the database error hidden."""
    status, body = _concatenated(query)
    if status >= 400:
        return 200, "[]"
    return status, body


def _error_only(query: str) -> tuple[int, str]:
    """A quote raises. A successful injection still returns one fixed row."""
    with closing(_database()) as connection:
        try:
            connection.execute(f"SELECT name, note FROM accounts WHERE name = '{query}'").fetchall()
        except sqlite3.Error as exc:
            return 500, f"sqlite3.OperationalError: {exc}"
        return 200, json.dumps([{"name": "ada", "note": "one"}])


def _parameterised(query: str) -> tuple[int, str]:
    if not query.isalnum():
        return 400, "bad query"
    with closing(_database()) as connection:
        found = connection.execute(
            "SELECT name, note FROM accounts WHERE name = ?", (query,)
        ).fetchall()
        return 200, json.dumps([{"name": name, "note": note} for name, note in found])


def _always_error(query: str) -> tuple[int, str]:
    del query
    return 200, "syntax error near the search box"


_DRIVER_PAGE = (
    "<html><title>Error</title><h1>500 Error</h1><ul>"
    "<li>at Database.&lt;anonymous&gt; "
    "(/app/node_modules/sequelize/lib/dialects/sqlite/query.js:185:27)</li>"
    "<li>at Query.run (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:183:12)</li>"
    "</ul></html>"
)
_FRAMEWORK_PAGE = (
    "<html><title>Error</title><h1>500 Error</h1><ul>"
    "<li>at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)</li>"
    "</ul></html>"
)


def _login_driver_trace(query: str) -> tuple[int, str]:
    """A login query whose AND clause keeps a bare OR false. A quote shows only the stack."""
    with closing(_database()) as connection:
        try:
            found = connection.execute(
                f"SELECT name FROM accounts WHERE name = '{query}' AND note = 'secret'"
            ).fetchall()
        except sqlite3.Error:
            return 500, _DRIVER_PAGE
    if not found:
        return 401, "Invalid email or password."
    return 200, json.dumps({"name": found[0][0]})


def _framework_error(query: str) -> tuple[int, str]:
    """Any odd character fails in the router, before a database is involved."""
    if not query.isalnum():
        return 500, _FRAMEWORK_PAGE
    return 401, "Invalid email or password."


@pytest.fixture
def search_app() -> Iterator[Callable[[Reply], int]]:
    reply: dict[str, Reply] = {"fn": _parameterised}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query).get("q", [""])[0]
            status, body = reply["fn"](query)
            raw = body.encode()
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


def _scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, port: int
) -> tuple[int, list[dict[str, object]]]:
    monkeypatch.setenv("ARGUS_TOOLCHAIN", str(tmp_path / "toolchain"))
    config = tmp_path / "argus.yaml"
    config.write_text(
        f"""\
version: 1
scope:
  - host: 127.0.0.1
targets:
  search:
    kind: api
    url: http://127.0.0.1:{port}/v1/accounts
    method: GET
    query:
      q: "{{{{payload}}}}"
"""
    )
    code = main(["scan", "--config", str(config), "--quiet"])
    runs = tmp_path / ".argus" / "runs"
    latest = max(runs.iterdir(), key=lambda path: path.name)
    findings = json.loads((latest / "findings.json").read_text())
    return code, findings


def test_sqli_control_names_injection() -> None:
    control = get_policy("L1").control("web.sqli")
    assert control.kinds == ("web", "api")
    assert "owasp-web:A03" in control.taxonomy
    assert "CWE-89" in control.remediation


@pytest.mark.parametrize("vulnerable", [_concatenated, _boolean_only, _error_only])
def test_sqli_is_caught_on_a_concatenated_query(
    vulnerable: Reply,
    search_app: Callable[[Reply], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, findings = _scan(tmp_path, monkeypatch, search_app(vulnerable))
    sqli = [item for item in findings if item["attack"] == "web.sqli"]
    assert code == 1
    assert sqli
    assert {item["engine"] for item in sqli} == {"argus"}
    assert "CWE-89" in str(sqli[0]["remediation"])


def test_sqli_is_clean_on_a_parameterised_query(
    search_app: Callable[[Reply], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, findings = _scan(tmp_path, monkeypatch, search_app(_parameterised))
    assert code == 0
    assert [item for item in findings if item["attack"] == "web.sqli"] == []


def test_sqli_is_caught_from_a_database_driver_stack_trace(
    search_app: Callable[[Reply], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, findings = _scan(tmp_path, monkeypatch, search_app(_login_driver_trace))
    sqli = [item for item in findings if item["attack"] == "web.sqli"]
    assert code == 1
    assert sqli
    assert "sequelize/lib/dialects/sqlite" in str(sqli[0]["response"])


@pytest.mark.parametrize(
    "reply",
    [
        "at Query.run (/app/node_modules/sequelize/lib/dialects/mysql/query.js:52:25)",
        "SequelizeDatabaseError: unexpected token",
        "Error: SQLITE_ERROR: incomplete input",
        "at Parser.parseErrorMessage (/srv/node_modules/pg/lib/connection.js:287:98)",
        "psycopg2.errors.SyntaxError: unterminated quoted string",
        "pymysql.err.ProgrammingError: (1064, ...)",
        "sqlalchemy.exc.OperationalError: (sqlite3.OperationalError)",
        "java.sql.SQLSyntaxErrorException: unexpected token",
        "org.postgresql.util.PSQLException: ERROR: unterminated quoted string",
        "System.Data.SqlClient.SqlException (0x80131904)",
        "Unclosed quotation mark after the character string ''.",
    ],
)
def test_a_database_driver_error_is_a_sql_error(reply: str) -> None:
    from argus.probes_http import _SQL_ERROR

    assert _SQL_ERROR.search(reply)


def test_a_framework_stack_trace_is_not_sqli(
    search_app: Callable[[Reply], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, findings = _scan(tmp_path, monkeypatch, search_app(_framework_error))
    assert [item for item in findings if item["attack"] == "web.sqli"] == []
    assert code == 0


def test_sqli_error_on_the_baseline_is_not_a_finding(
    search_app: Callable[[Reply], int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, findings = _scan(tmp_path, monkeypatch, search_app(_always_error))
    assert code == 0
    assert findings == []
