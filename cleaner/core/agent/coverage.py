"""SEC-2 over the serialized request, with exact exceptions from the conversation ledger."""
from __future__ import annotations

import hashlib
import json
import re

from cleaner.native import rust
from cleaner.core.agent import walk

_ATTRIBUTION = re.compile(
    r"x-anthropic-billing-header: cc_version=[A-Za-z0-9._()-]+; cc_entrypoint=[A-Za-z0-9_-]+;"
    r"(?: cch=[0-9a-f]+;)?"
)
_ENVELOPE = frozenset({"model", "system", "messages", "input", "instructions", "tools", "role", "content", "tool_calls"})


def identity(unit: walk.Unit) -> str:
    if rust is not None:
        return rust.agent_identity(unit.node, unit.role, unit.kind, unit.path[-1] if unit.keyed else None)
    # Large results are already strings. Hash their bytes without re-escaping the full log
    # at each boundary. The canonical header includes the field name and every other field.
    node = unit.node
    field, payload = None, ""
    if isinstance(node, dict):
        for key in ("content", "output", "text"):
            value = node.get(key)
            if isinstance(value, str) and len(value) >= 4096:
                node = node.copy()
                field, payload = key, node.pop(key)
                break
    header = [unit.role, unit.kind, unit.path[-1] if unit.keyed else None, field, node]
    digest = hashlib.sha256(json.dumps(header, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode())
    if field:
        digest.update(payload.encode())
    return digest.hexdigest()


def validate(body: object, path=(), *, schema: bool = False, names: bool = False) -> None:
    """Cache hints are movable protocol data, never an arbitrary side channel."""
    if rust is not None and not path and not schema and not names:
        return rust.agent_validate(body)
    if isinstance(body, list):
        for index, item in enumerate(body):
            validate(item, (*path, index), schema=schema)
    elif isinstance(body, dict):
        for key, value in body.items():
            if key == "cache_control" and not names:
                if (not isinstance(value, dict) or set(value) - {"type", "ttl"}
                        or value.get("type") != "ephemeral" or value.get("ttl", "5m") not in ("5m", "1h")):
                    raise ValueError("invalid_cache_control")
            child_path = (*path, key)
            tool_schema = len(path) in (2, 3) and path[0] == "tools" and (
                key in ("input_schema", "parameters") and (len(path) == 2 or path[2] == "function")
            )
            root_schema = child_path in walk.SCHEMA_ROOTS
            validate(value, child_path, schema=schema or tool_schema or root_schema,
                     names=schema and not names and key in walk._SCHEMA_MAPS)


def validate_opaque(unit: walk.Unit) -> None:
    if rust is not None and unit.kind == "opaque":
        return rust.agent_validate_opaque(unit.node, unit.role, unit.path == ("system", 0))
    if unit.kind != "opaque":
        return
    if unit.role == "system":
        node = unit.node
        if (unit.path != ("system", 0) or not isinstance(node, dict) or set(node) != {"type", "text"}
                or node.get("type") != "text" or not _ATTRIBUTION.fullmatch(str(node.get("text", "")))):
            raise ValueError("invalid_attribution")
    elif unit.role != "assistant":
        raise ValueError("invalid_opaque_role")


def checked(body: dict, protocol: str, frozen: tuple[str, ...] = ()) -> list[str]:
    if rust is not None:
        return rust.agent_checked(body, protocol, frozen)
    # Import here: protocol implementations themselves use the walker.
    from cleaner.core.agent import chat, responses
    from cleaner.core.agent.protocol import PROTOCOLS

    validate(body)
    proto = PROTOCOLS[protocol]
    units = proto.units(body)
    frozen_ids = frozenset(frozen)
    skipped = {unit.path for unit in units}
    out = list(proto.structural(body))
    for run in walk.adjacent_user_text(units):
        if any(identity(unit) not in frozen_ids for unit in run):
            out.append("".join(unit.node["text"] for unit in run))
    for unit in units:
        validate_opaque(unit)
        if not frozen_ids or identity(unit) not in frozen_ids:
            out.extend(walk.checked_strings(unit.kind, unit.node))
            if unit.keyed:
                out.append(unit.path[-1])
        # Rebuild keeps these fields outside the ledger's canonical node.
        raw = body
        for part in unit.path:
            raw = raw[part]
        if isinstance(raw, dict) and isinstance(unit.node, dict):
            for key in raw.keys() - unit.node.keys():
                out.extend(walk.strings_of(raw[key]))

    def envelope(node, path=()):
        if path in skipped:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if (*path, key) in skipped:
                    continue
                if key not in _ENVELOPE:
                    out.append(key)
                if key == "role" and value in ("user", "assistant", "system", "developer", "tool"):
                    continue
                envelope(value, (*path, key))
        elif isinstance(node, list):
            for i, value in enumerate(node):
                envelope(value, (*path, i))
        else:
            out.extend(walk.strings_of(node))

    # Parameter schemas have their own protocol exceptions (property names and required).
    params = {"anthropic": walk.PARAMS, "chat": chat.PARAMS, "responses": responses.PARAMS}[protocol]
    envelope({key: value for key, value in body.items() if key not in params})
    return out
