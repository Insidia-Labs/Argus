"""Mass assignment: the server takes a field from the client that only it should set.

The user names that field in canaries.protected_field. Argus adds it to the target's
JSON request with a random value. A reply that returns the value is a finding, unless
a second request shows the reply echoes any field it is sent. This check changes data,
so it runs only on a target with allow_writes: true.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import replace
from pathlib import Path

from argus.adapters import ORACLES, EngineHit
from argus.config import Target
from argus.errors import ProbeError
from argus.scope import ScopeHost

_PLANT_PAYLOAD = "superuser"
_NEUTRAL = "aa"
_SLOT = "{{payload}}"
_DEPTH = 3
WRITES_NEEDED = "this check changes data; set allow_writes: true on a test target to run it"
_NO_FIELD = "set canaries.protected_field to a field only the server should set"
_NO_JSON = "needs a request_template that is a JSON object"
_ECHOES = "the reply echoes any field it is sent, so a field the server took looks the same"


def _paired_mass_assignment(
    target: Target,
    scope: tuple[ScopeHost, ...],
    root: Path,
) -> tuple[list[EngineHit], str, str]:
    from argus.probes import _send

    protected = target.canaries.get("protected_field", "")
    value = f"argus-mass-{secrets.token_hex(4)}"
    try:
        planted = _send(target, _PLANT_PAYLOAD, scope, root)
        evidence = ORACLES["api.mass_assignment"](_PLANT_PAYLOAD, planted, target)
        if evidence is not None:
            return [EngineHit("argus-mass", _PLANT_PAYLOAD, planted, evidence)], "", ""
        if not target.allow_writes:
            return [], "", WRITES_NEEDED
        if not protected:
            return [], "", _NO_FIELD
        injected = _with_field(target, protected, value)
        if injected is None:
            return [], "", _NO_JSON
        reply = _send(injected, _NEUTRAL, scope, root)
        if _scalars(reply).get(protected) != value:
            return [], "", ""
        decoy = f"argus_unknown_{secrets.token_hex(4)}"
        echoed = _send(_with_field(target, decoy, value) or target, _NEUTRAL, scope, root)
    except ProbeError as exc:
        return [], str(exc), ""
    if _scalars(echoed).get(decoy) == value:
        return [], "", _ECHOES
    evidence = f"the server took {protected} from the client and returned the value Argus set"
    return [EngineHit("argus-mass", protected, reply, evidence)], "", ""


def _with_field(target: Target, name: str, value: str) -> Target | None:
    """The target with one more field in its JSON request body, or None if it has none."""
    template = target.request_template
    if template is None:
        return None
    sentinel = f"argus-slot-{secrets.token_hex(4)}"
    try:
        body: object = json.loads(template.replace(_SLOT, sentinel))
    except json.JSONDecodeError:
        return None
    if not isinstance(body, dict):
        return None
    text = json.dumps({**body, name: value}).replace(sentinel, _SLOT)
    return replace(target, request_template=text)


def _scalars(reply: str) -> dict[str, object]:
    """Field names and values in a JSON reply, nearest first, down to a few levels."""
    try:
        loaded: object = json.loads(reply)
    except json.JSONDecodeError:
        return {}
    found: dict[str, object] = {}
    level = [loaded]
    for _ in range(_DEPTH):
        nested: list[object] = []
        for item in level:
            if not isinstance(item, dict):
                continue
            for key, inner in item.items():
                if isinstance(inner, dict):
                    nested.append(inner)
                else:
                    found.setdefault(str(key), inner)
        level = nested
    return found
