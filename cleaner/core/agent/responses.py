"""Протокол OpenAI Responses в шлюзе (спецификация 2026-10-28, разделы 9.3, 10.1–10.2): обход тела запроса Codex и
восстановление событий потока.

Codex повторяет историю дословно и после возобновления (проверка 18.1b 5В), но элементы модели записывает заново по-
своему: вызовы ищутся в журнале по узлу без id и status, а эти поля при сборке берутся из элемента, который прислал
агент. Инструменты бывают и элементом input вида additional_tools
(«code mode» моделей gpt-6.x). Текст отдаётся по мере прихода; итоговые объекты (…done, output_item.done,
response.completed) получают тот же восстановленный текст, что склейка дельт: Codex кладёт в историю output_item.done.
Аргументы вызовов и патч копятся и уходят восстановленными точно (10.3); патчу — одна дельта перед done."""
from __future__ import annotations

from collections.abc import Callable

from cleaner.native import rust
from cleaner.core.agent import ledger
from cleaner.core.agent.walk import Unit

MEDIA = frozenset({"input_image", "input_file", "input_audio"})
OPAQUE = frozenset({"reasoning", "compaction", "context_compaction", "web_search_call", "image_generation_call"})
KEEP = ("id", "status")         # из элемента агента при сборке: в отпечатке их нет
_MESSAGE_KEYS = frozenset({"type", "id", "role", "content", "status"})
_TOOLS_ITEM_KEYS = frozenset({"type", "id", "role", "tools"})
_USAGE = {"input_tokens": "input", "output_tokens": "output", "input_tokens_details.cached_tokens": "cache_read"}


def _tool_def(node: dict, clean: Callable[[str], str]) -> dict:
    """Описание инструмента: вид, имя, strict и грамматика format — служебные; схема parameters — без служебных ключей
    схемы; пространство имён — вложенные описания тем же порядком."""
    return rust.agent_sanitize("responses", "tool_def", node, clean, None)


ResponsesStream = rust.ResponsesStream
PROTOCOL = rust.AgentProtocol("responses", Unit, ResponsesStream, ledger.REASONS["media"])
responses_units = PROTOCOL.units
first_user = PROTOCOL.first_user
structural = PROTOCOL.structural
sanitize_unit = PROTOCOL.sanitize_unit
contains_media = PROTOCOL.contains_media
placeholder = PROTOCOL.placeholder
model_kind = PROTOCOL.model_kind
ledger_node = PROTOCOL.ledger_node
rebuild = PROTOCOL.rebuild
add_instruction = PROTOCOL.add_instruction
error_event = PROTOCOL.error_event
usage = PROTOCOL.usage
