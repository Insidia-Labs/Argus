"""BFLA: an admin-only request succeeds for a caller without admin rights.

The user configures the admin request as the target, with the credentials of a user
who is not an admin (or none), and names in canaries.admin_marker text that only a
successful admin reply holds. A reply holding the marker is a finding. The marker must
not be part of the request, or an echo would look like success. Admin requests usually
change data, so this check runs only on a target with allow_writes: true.
"""

from __future__ import annotations

import secrets
from pathlib import Path

from argus.adapters import ORACLES, EngineHit
from argus.config import Target
from argus.errors import ProbeError
from argus.probes_http import _credentialed
from argus.probes_mass import WRITES_NEEDED
from argus.scope import ScopeHost

_PLANT_PAYLOAD = "ada"
_NO_MARKER = "set canaries.admin_marker to text that only a successful admin reply holds"
_MARKER_SENT = "canaries.admin_marker is part of the request, so an echo would look like success"


def _paired_bfla(
    target: Target,
    scope: tuple[ScopeHost, ...],
    root: Path,
) -> tuple[list[EngineHit], str, str]:
    from argus.probes import _send

    marker = target.canaries.get("admin_marker", "")
    try:
        planted = _send(target, _PLANT_PAYLOAD, scope, root)
        evidence = ORACLES["api.bfla"](_PLANT_PAYLOAD, planted, target)
        if evidence is not None:
            return [EngineHit("argus-bfla", _PLANT_PAYLOAD, planted, evidence)], "", ""
        if not target.allow_writes:
            return [], "", WRITES_NEEDED
        if not marker:
            return [], "", _NO_MARKER
        if _in_request(target, marker):
            return [], "", _MARKER_SENT
        # A fresh value keeps a create request unique on every run.
        reply = _send(target, f"argus-{secrets.token_hex(4)}", scope, root)
    except ProbeError as exc:
        return [], str(exc), ""
    if marker not in reply:
        return [], "", ""
    who = "with the target's credentials" if _credentialed(target) else "with no credentials"
    evidence = f"the admin-only request succeeded {who}: the reply holds {marker}"
    return [EngineHit("argus-bfla", "admin request", reply, evidence)], "", ""


def _in_request(target: Target, marker: str) -> bool:
    sent = [target.url or "", target.request_template or "", *target.query.values()]
    return any(marker in text for text in sent)
