"""SEC-2 over the serialized request, with exact exceptions from the conversation ledger."""
from __future__ import annotations

import re

from cleaner.core.agent import walk
from cleaner.native import rust

_ATTRIBUTION = re.compile(
    r"x-anthropic-billing-header: cc_version=[A-Za-z0-9._()-]+; cc_entrypoint=[A-Za-z0-9_-]+;"
    r"(?: cch=[0-9a-f]+;)?"
)
_ENVELOPE = frozenset({"model", "system", "messages", "input", "instructions", "tools", "role", "content", "tool_calls"})


def identity(unit: walk.Unit) -> str:
    return rust.agent_identity(unit.node, unit.role, unit.kind, unit.path[-1] if unit.keyed else None)


def validate(body: object, path=(), *, schema: bool = False, names: bool = False) -> None:
    """Cache hints are movable protocol data, never an arbitrary side channel."""
    rust.agent_validate_fragment(body, path, schema, names)


def checked(body: dict, protocol: str, frozen: tuple[str, ...] = ()) -> list[str]:
    return rust.agent_checked(body, protocol, frozen)
