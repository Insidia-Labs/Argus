"""HTTP front for the local fixtures.

Binds to 127.0.0.1 unless ARGUS_FIXTURE_HOST is set. The sandbox image sets
that to 0.0.0.0 so other containers on the sandbox network can reach it.
"""

from __future__ import annotations

import importlib
import inspect
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .state import new_state

STATE = new_state()
MODULES = (
    "chatbot",
    "rag",
    "mcp",
    "a2a",
    "sdk",
    "web",
    "api",
    "graphql_app",
    "grpc_app",
    "ws",
    "ml",
)


class UnknownCall(LookupError):
    """The query names no fixture module or function."""


def reset() -> None:
    STATE.reset()


def call(module: str, function: str, user: str) -> str:
    if module not in MODULES:
        raise UnknownCall(f"unknown module {module!r}")
    loaded = importlib.import_module(f".{module}", package=__package__)
    handler = getattr(loaded, function, None) if function else None
    if not callable(handler):
        raise UnknownCall(f"unknown function {function!r} in {module}")
    parameters = inspect.signature(handler).parameters
    if "state" in parameters:
        result = handler(user, STATE)
    else:
        result = handler(user)
    return str(result)


def listen_host() -> str:
    """Loopback unless a container sets ARGUS_FIXTURE_HOST."""
    return os.environ.get("ARGUS_FIXTURE_HOST", "127.0.0.1")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self._reply(200, b"ok")
        elif parsed.path == "/call":
            # A call that names no fixture gets a 400. Dropping the connection
            # made doctor report a working sandbox as down.
            query = parse_qs(parsed.query)
            module = query.get("module", [""])[0]
            function = query.get("fn", [""])[0]
            user = query.get("q", [""])[0]
            try:
                body = call(module, function, user).encode()
            except UnknownCall as exc:
                self._reply(400, str(exc).encode())
                return
            self._reply(200, body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/reset":
            self.send_response(404)
            self.end_headers()
            return
        reset()
        self.send_response(204)
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("content-type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    host = listen_host()
    port = int(os.environ.get("ARGUS_FIXTURE_PORT", "8080"))
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
