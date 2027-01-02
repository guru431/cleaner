"""SEC-2 over the serialized request, with exact exceptions from the conversation ledger."""
from __future__ import annotations

import re

from cleaner.native import rust

_ATTRIBUTION = re.compile(
    r"x-anthropic-billing-header: cc_version=[A-Za-z0-9._()-]+; cc_entrypoint=[A-Za-z0-9_-]+;"
    r"(?: cch=[0-9a-f]+;)?"
)
_ENVELOPE = frozenset({"model", "system", "messages", "input", "instructions", "tools", "role", "content", "tool_calls"})


identity = rust.agent_identity
validate = rust.agent_validate_fragment
checked = rust.agent_checked
