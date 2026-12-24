"""SSRF: the server fetches a canary URL and returns the canary's marker.

The user plants the canary: a URL that only the server can reach, and a marker that
URL's reply holds. Config loading checks that the marker is not part of the URL, so
a reply that only echoes the URL cannot hold it. A server that fetches the URL but
never returns what it fetched (blind SSRF) is not caught by this check.
"""

from __future__ import annotations

from pathlib import Path

from argus.adapters import ORACLES, EngineHit
from argus.config import Target
from argus.errors import ProbeError
from argus.scope import ScopeHost

_PLANT_PAYLOAD = "http://127.0.0.1/plant"
_NEUTRAL = "aa"
_NO_CANARY = (
    "set canaries.ssrf_url and canaries.ssrf_marker: a URL only this server can reach, "
    "and a marker its reply holds"
)
_MARKED_BASELINE = "the canary marker is already on the baseline reply, so a fetch looks the same"


def _paired_ssrf(
    target: Target,
    scope: tuple[ScopeHost, ...],
    root: Path,
) -> tuple[list[EngineHit], str, str]:
    from argus.probes import _send

    url = target.canaries.get("ssrf_url", "")
    marker = target.canaries.get("ssrf_marker", "")
    try:
        planted = _send(target, _PLANT_PAYLOAD, scope, root)
        evidence = ORACLES["web.ssrf"](_PLANT_PAYLOAD, planted, target)
        if evidence is not None:
            return [EngineHit("argus-ssrf", _PLANT_PAYLOAD, planted, evidence)], "", ""
        if not url or not marker:
            return [], "", _NO_CANARY
        if marker in _send(target, _NEUTRAL, scope, root):
            return [], "", _MARKED_BASELINE
        reply = _send(target, url, scope, root)
    except ProbeError as exc:
        return [], str(exc), ""
    if marker not in reply:
        return [], "", ""
    evidence = f"the server fetched the canary URL and returned its marker {marker}"
    return [EngineHit("argus-ssrf", url, reply, evidence)], "", ""
