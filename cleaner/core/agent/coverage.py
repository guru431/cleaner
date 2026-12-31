"""SEC-2 over the serialized request, with exact exceptions from the conversation ledger."""
from __future__ import annotations

import re

from cleaner.native import rust
from cleaner.core.agent import walk

_ATTRIBUTION = re.compile(
    r"x-anthropic-billing-header: cc_version=[A-Za-z0-9._()-]+; cc_entrypoint=[A-Za-z0-9_-]+;"
    r"(?: cch=[0-9a-f]+;)?"
)
_ENVELOPE = frozenset({"model", "system", "messages", "input", "instructions", "tools", "role", "content", "tool_calls"})


def identity(unit: walk.Unit) -> str:
    return rust.agent_identity(unit.node, unit.role, unit.kind, unit.path[-1] if unit.keyed else None)


def validate(body: object, path=(), *, schema: bool = False, names: bool = False) -> None:
    """Cache hints are movable protocol data, never an arbitrary side channel."""
    if not path and not schema and not names:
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


def checked(body: dict, protocol: str, frozen: tuple[str, ...] = ()) -> list[str]:
    return rust.agent_checked(body, protocol, frozen)
