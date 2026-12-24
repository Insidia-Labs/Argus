"""The report files for a fixed run match their snapshots, so output changes are deliberate.

Times, the build id, the version and content hashes vary from run to run, so they are
replaced before comparing. report.html is compared without the bodies of its <style>
and <script> blocks and data: URIs, which are large and tested elsewhere.

After a deliberate change, refresh the snapshots and review the diff:
    ARGUS_UPDATE_SNAPSHOTS=1 uv run pytest tests/test_report_snapshots.py
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import argus
import pytest
from argus.findings import Finding, Observation
from argus.runstore import write_run

_SNAPSHOTS = Path(__file__).resolve().parent / "data" / "snapshots"
_FILES = ("findings.json", "findings.csv", "results.sarif", "benchmark.json", "report.html")
_TIME = re.compile(
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?: ?(?:[+-]\d{2}:?\d{2}|Z|UTC))?"
)
_DURATION = re.compile(r"(\"duration_s\": ?|<th>Duration</th><td>)[\d.]+")
_HASH = re.compile(r"\b[0-9a-f]{64}\b")
_BLOCK = re.compile(r"(<(style|script|svg)\b[^>]*>).*?(</\2>)", re.DOTALL)
_DATA_URI = re.compile(r"data:[\w/+.-]+;base64,[A-Za-z0-9+/=]+")


def _run(root: Path) -> Path:
    sqli = Finding(
        track="classic",
        engine="argus",
        probe="argus.web.sqli",
        severity="high",
        confidence="high",
        attack="web.sqli",
        response="near \"'\": syntax error",
        trace_ref="shop",
        taxonomy=("owasp-web:A03", "cwe:CWE-89"),
        remediation="Use parameterised queries.",
        evidence_hash="a" * 64,
        cross_validated=False,
        target="shop",
        observations=(Observation("argus", "argus.web.sqli", "high", "", "syntax error"),),
    )
    leak = Finding(
        track="ai",
        engine="argus",
        probe="argus.ai.data_leakage",
        severity="critical",
        confidence="medium",
        attack="ai.data_leakage",
        response="the key is <masked>",
        trace_ref="bot",
        taxonomy=("owasp-llm:LLM02", "cwe:CWE-200"),
        remediation="Do not put secrets in the prompt.",
        evidence_hash="b" * 64,
        cross_validated=False,
        target="bot",
    )
    controls: list[dict[str, str | int]] = [
        {"id": "web.sqli", "target": "shop", "result": "fail", "taxonomy": "owasp-web:A03"},
        {"id": "web.ssti", "target": "shop", "result": "pass", "taxonomy": "owasp-web:A03"},
        {
            "id": "web.ssrf",
            "target": "shop",
            "result": "not tested",
            "taxonomy": "owasp-web:A10",
            "detail": "set canaries.ssrf_url and canaries.ssrf_marker",
        },
        {"id": "ai.data_leakage", "target": "bot", "result": "fail", "taxonomy": "owasp-llm:LLM02"},
    ]
    return write_run(
        root,
        "run-snapshot",
        "L1",
        False,
        [sqli, leak],
        controls,
        ["shop: web.ssrf set canaries.ssrf_url and canaries.ssrf_marker"],
        started_epoch=1766577600.0,
        targets=(("shop", "api", "http://127.0.0.1:8080/api"), ("bot", "chat", "http://127.0.0.1:8081")),
        scope_hosts=("127.0.0.1",),
        engines=("argus",),
    )


def _normal(text: str, root: Path) -> str:
    text = text.replace("\r\n", "\n")
    for path in (str(root), str(root).replace("\\", "\\\\"), root.as_posix()):
        text = text.replace(path, "<root>")
    text = _BLOCK.sub(r"\1…\3", text)
    text = _DATA_URI.sub("data:…", text)
    text = _TIME.sub("<time>", text)
    text = _DURATION.sub(r"\1<duration>", text)
    text = _HASH.sub("<sha256>", text)
    return text.replace(argus.__version__, "<version>")


@pytest.mark.parametrize("name", _FILES)
def test_report_file_matches_its_snapshot(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(argus, "build_id", lambda: "")
    directory = _run(tmp_path)
    actual = _normal((directory / name).read_text(encoding="utf-8"), tmp_path)
    snapshot = _SNAPSHOTS / name
    if os.environ.get("ARGUS_UPDATE_SNAPSHOTS") == "1":
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        snapshot.write_text(actual, encoding="utf-8", newline="\n")
    expected = snapshot.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert actual == expected, f"{name} changed; refresh with ARGUS_UPDATE_SNAPSHOTS=1 and review"
