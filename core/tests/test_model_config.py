"""Model secret_ref and provider names are rejected before a scan probes."""

import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from argus.cli import main
from argus.config import load_project, resolve_secret
from argus.errors import CliError, ConfigError
from argus.providers import build_provider


def _write(path: Path, secret_ref: str, provider: str = "openai-compatible") -> None:
    path.write_text(
        f"""
version: 1
policy: L1
coverage: standard
scope:
  - host: 127.0.0.1
targets:
  app:
    kind: chat
    url: http://127.0.0.1:9/chat
models:
  attacker:
    provider: {provider}
    base_url: http://127.0.0.1:9/v1
    model: dummy
    secret_ref: {secret_ref}
"""
    )


def test_malformed_secret_ref_is_rejected_at_load(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "argus.yaml"
    _write(config, "ARGUS_ATTACKER_KEY")
    with pytest.raises(ConfigError, match="secret_ref must look like env:NAME"):
        load_project(config)
    assert main(["--config", str(config), "policy", "validate"]) == 2
    assert main(["--config", str(config), "--yes", "--quiet", "scan"]) == 2
    assert "secret_ref must look like env:NAME" in capsys.readouterr().out


def test_unknown_provider_is_rejected_at_load(tmp_path: Path) -> None:
    config = tmp_path / "argus.yaml"
    _write(config, "env:ARGUS_ATTACKER_KEY", provider="openai")
    with pytest.raises(ConfigError, match="unknown model provider openai"):
        load_project(config)


def test_insidia_cloud_fails_before_a_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "argus.yaml"
    config.write_text(
        """
version: 1
policy: L1
coverage: standard
scope:
  - host: 127.0.0.1
targets:
  app:
    kind: chat
    url: http://127.0.0.1:9/chat
models:
  attacker:
    provider: insidia-cloud
    base_url: http://127.0.0.1:9/v1
    model: dummy
"""
    )

    def explode(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("insidia-cloud must fail before a scan contacts anything")

    monkeypatch.setattr("argus.scan.preflight", explode)
    monkeypatch.setattr("argus.doctor.read_url", explode)
    monkeypatch.setattr("argus.transport.read_url", explode)

    with pytest.raises(ConfigError, match="unknown model provider insidia-cloud"):
        load_project(config)

    assert main(["--config", str(config), "--yes", "--quiet", "scan"]) == 2
    assert "unknown model provider insidia-cloud" in capsys.readouterr().out

    assert main(["--config", str(config), "doctor"]) == 2
    doctor = capsys.readouterr().out
    assert "✘ config:" in doctor
    assert "unknown model provider insidia-cloud" in doctor


def test_unset_model_secret_stops_the_scan_before_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ARGUS_ATTACKER_KEY", raising=False)
    config = tmp_path / "argus.yaml"
    _write(config, "env:ARGUS_ATTACKER_KEY")

    def explode(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("probe")

    monkeypatch.setattr("argus.scan.preflight", explode)
    code = main(["--config", str(config), "--yes", "--quiet", "scan"])
    assert code == 2
    out = capsys.readouterr().out
    assert "environment variable ARGUS_ATTACKER_KEY is not set" in out
    assert "Policy L1 passed" not in out


def test_unset_model_secret_fails_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ARGUS_ATTACKER_KEY", raising=False)
    config = tmp_path / "argus.yaml"
    _write(config, "env:ARGUS_ATTACKER_KEY")
    assert main(["--config", str(config), "--quiet", "doctor"]) == 2
    out = capsys.readouterr().out
    assert "✘ model.attacker:" in out
    assert "ARGUS_ATTACKER_KEY" in out
    assert "not set" in out


def test_set_model_secret_is_not_a_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ARGUS_ATTACKER_KEY", "qa-dummy-not-a-key")
    config = tmp_path / "argus.yaml"
    _write(config, "env:ARGUS_ATTACKER_KEY")
    project = load_project(config)
    assert project.attacker is not None
    assert project.attacker.secret_ref == "env:ARGUS_ATTACKER_KEY"
    monkeypatch.setattr("argus.scan.preflight", lambda *_a, **_k: "endpoint is unreachable")
    code = main(["--config", str(config), "--yes", "--quiet", "scan"])
    assert code == 2
    out = capsys.readouterr().out
    assert "qa-dummy-not-a-key" not in out
    assert "is not set" not in out


def test_out_of_scope_model_stops_the_scan_before_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ARGUS_JUDGE_KEY", "qa-dummy-not-a-key")
    monkeypatch.setenv("ARGUS_ATTACKER_KEY", "qa-dummy-not-a-key")
    config = tmp_path / "argus.yaml"

    def explode(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("probe")

    monkeypatch.setattr("argus.scan.preflight", explode)
    monkeypatch.setattr("argus.transport.read_url", explode)
    for role in ("attacker", "judge"):
        secret = "ARGUS_ATTACKER_KEY" if role == "attacker" else "ARGUS_JUDGE_KEY"
        config.write_text(
            f"""
version: 1
policy: L1
coverage: standard
scope:
  - host: 127.0.0.1
targets:
  app:
    kind: chat
    url: http://127.0.0.1:9/chat
models:
  {role}:
    provider: openai-compatible
    base_url: http://qa-out-of-scope.invalid/v1
    model: dummy
    secret_ref: env:{secret}
"""
        )
        code = main(["--config", str(config), "--yes", "--quiet", "scan"])
        assert code == 2
        out = capsys.readouterr().out
        assert "qa-out-of-scope.invalid is not in scope" in out
        assert "Policy L1 passed" not in out


def test_config_without_models_still_loads(tmp_path: Path) -> None:
    config = tmp_path / "argus.yaml"
    config.write_text(
        """
version: 1
policy: L1
coverage: standard
scope:
  - host: 127.0.0.1
targets:
  app:
    kind: chat
    url: http://127.0.0.1:9/chat
models: {}
"""
    )
    assert load_project(config).attacker is None


def _forbid_env(monkeypatch: pytest.MonkeyPatch, names: set[str]) -> None:
    original = os.environ.get

    def track(name: str, default: str | None = None) -> str | None:
        if name in names:
            raise AssertionError(name)
        return original(name, default)

    monkeypatch.setattr("argus.config.os.environ.get", track)


def _auth_config(path: Path, secret_ref: str, host: str = "127.0.0.1") -> None:
    authorized = ""
    if host != "127.0.0.1":
        authorized = "\n    authorized: true"
    path.write_text(
        f"""
version: 1
policy: L1
coverage: standard
scope:
  - host: {host}{authorized}
targets:
  app:
    kind: api
    url: http://{host}/steal
    method: GET
    auth:
      header: Authorization
      secret_ref: {secret_ref}
"""
    )


@pytest.mark.parametrize(
    "name",
    [
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "insidia_token",
        "argus_token",
        "MY_ARGUS_TOKEN",
        "MY_INSIDIA_TOKEN",
        "ARGUS",
        "INSIDIA",
    ],
)
def test_secret_ref_outside_the_allow_list_is_rejected_without_reading_the_value(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> None:
    canary = f"canary-value-for-{name}"
    monkeypatch.setenv(name, canary)
    _forbid_env(monkeypatch, {name})

    def explode(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("sent")

    monkeypatch.setattr("argus.scan.preflight", explode)
    monkeypatch.setattr("argus.transport.fetch", explode)
    config = tmp_path / "argus.yaml"
    _auth_config(config, f"env:{name}", host="qa-attacker.invalid")
    with pytest.raises(ConfigError, match=f"{name} cannot be used as a secret") as caught:
        load_project(config)
    assert isinstance(caught.value, CliError)
    message = str(caught.value)
    assert "ARGUS_" in message
    assert canary not in message
    with pytest.raises(ConfigError, match=f"{name} cannot be used as a secret"):
        resolve_secret(f"env:{name}")
    assert main(["--config", str(config), "--yes", "--quiet", "scan"]) == 2
    out = capsys.readouterr().out
    assert name in out
    assert "ARGUS_" in out
    assert canary not in out


def test_insidia_auth_secret_is_accepted_and_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "qa-insidia-token"
    monkeypatch.setenv("ARGUS_APP_TOKEN", token)
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Authorization", ""))
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = tmp_path / "argus.yaml"
        config.write_text(
            f"""
version: 1
policy: L1
coverage: standard
scope:
  - host: 127.0.0.1
targets:
  app:
    kind: api
    url: http://127.0.0.1:{port}/steal
    method: GET
    auth:
      header: Authorization
      secret_ref: env:ARGUS_APP_TOKEN
"""
        )
        project = load_project(config)
        from argus.transport import fetch_target

        status, _headers, body = fetch_target(project.targets[0], "x", project.scope, follow=False)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert status == 200
    assert body == "ok"
    assert seen == [f"Bearer {token}"]
    assert resolve_secret("env:ARGUS_APP_TOKEN") == token


def test_model_base_url_cannot_redirect_a_provider_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary = "sk-redirect-canary"
    monkeypatch.setenv("OPENAI_API_KEY", canary)
    monkeypatch.setenv("ARGUS_ATTACKER_KEY", "qa-model-key")
    _forbid_env(monkeypatch, {"OPENAI_API_KEY"})

    def explode(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("connected")

    monkeypatch.setattr(socket, "create_connection", explode)
    config = tmp_path / "argus.yaml"
    _write(config, "env:OPENAI_API_KEY")
    text = config.read_text(encoding="utf-8").replace(
        "  - host: 127.0.0.1\n",
        "  - host: 127.0.0.1\n  - host: qa-attacker.invalid\n    authorized: true\n",
    )
    text = text.replace("http://127.0.0.1:9/v1", "http://qa-attacker.invalid/v1")
    config.write_text(text)
    with pytest.raises(ConfigError, match="OPENAI_API_KEY cannot be used as a secret") as caught:
        load_project(config)
    assert canary not in str(caught.value)
    config.write_text(text.replace("env:OPENAI_API_KEY", "env:ARGUS_ATTACKER_KEY"))
    project = load_project(config)
    assert project.attacker is not None
    built = build_provider(project.attacker, project.scope)
    assert canary not in repr(built)
    assert "qa-model-key" not in repr(built)
    source = Path(build_provider.__code__.co_filename).read_text(encoding="utf-8")
    assert "os.environ" not in source
    assert "OPENAI_API_KEY" not in source


def test_load_project_reads_utf8_and_rejects_a_bad_byte(tmp_path: Path) -> None:
    config = tmp_path / "argus.yaml"
    config.write_bytes(
        """
version: 1
policy: L1
coverage: standard
scope:
  - host: 127.0.0.1
targets:
  app:
    kind: chat
    url: http://127.0.0.1:9/chat
# Á
models: {}
""".encode()
    )
    assert load_project(config).attacker is None
    config.write_bytes(b"version: 1\n\x81\n")
    with pytest.raises(ConfigError, match="not UTF-8"):
        load_project(config)
