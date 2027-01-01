"""Протокол OpenAI Chat Completions в шлюзе (спецификация 2026-10-28, разделы 9.2, 10.1–10.2): обход тела запроса
(OpenCode с @ai-sdk/openai-compatible, проекты с SDK OpenAI) и восстановление частей потока.

Аргументы вызова в истории — строка JSON, которую AI SDK пишет заново (проверка 18.1c 5В): блок ищется в журнале по
разобранному объекту, а к провайдеру уходит записанный вид. Текст отдаётся по мере прихода; аргументы вызовов копятся по
index и уходят одной частью перед частью с finish_reason, восстановленные точно (10.3)."""
from __future__ import annotations

from collections.abc import Callable

from cleaner.native import rust
from cleaner.core.agent import ledger
from cleaner.core.agent.walk import Unit

MEDIA = frozenset({"image_url", "input_audio", "file"})
_MESSAGE_KEYS = frozenset({"role", "content", "tool_calls", "reasoning_content"})
_USAGE = {
    "prompt_tokens": "input", "completion_tokens": "output", "prompt_tokens_details.cached_tokens": "cache_read",
    "prompt_cache_hit_tokens": "cache_read",            # DeepSeek
}


_call_node = rust.agent_call_node
_name = rust.agent_function_name


def _tool_def(node: dict, clean: Callable[[str], str]) -> dict:
    """Описание инструмента: имя, вид и strict — служебные; схема parameters — без служебных ключей схемы."""
    return rust.agent_sanitize("chat", "tool_def", node, clean, None)


# У ключа client имена из hold не получают восстановленные значения.
ChatStream = rust.ChatStream
PROTOCOL = rust.AgentProtocol("chat", Unit, ChatStream, ledger.REASONS["media"])
chat_units = PROTOCOL.units
structural = PROTOCOL.structural
sanitize_unit = PROTOCOL.sanitize_unit
contains_media = PROTOCOL.contains_media
placeholder = PROTOCOL.placeholder
model_kind = PROTOCOL.model_kind
add_instruction = PROTOCOL.add_instruction
sse = PROTOCOL.sse
error_event = PROTOCOL.error_event
usage = PROTOCOL.usage
