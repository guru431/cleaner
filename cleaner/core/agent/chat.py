"""Протокол OpenAI Chat Completions в шлюзе (спецификация 2026-10-28, разделы 9.2, 10.1–10.2): обход тела запроса
(OpenCode с @ai-sdk/openai-compatible, проекты с SDK OpenAI) и восстановление частей потока.

Аргументы вызова в истории — строка JSON, которую AI SDK пишет заново (проверка 18.1c 5В): блок ищется в журнале по
разобранному объекту, а к провайдеру уходит записанный вид. Текст отдаётся по мере прихода; аргументы вызовов копятся по
index и уходят одной частью перед частью с finish_reason, восстановленные точно (10.3)."""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field

from cleaner.native import rust
from cleaner.core.agent import ledger
from cleaner.core.agent.stream import DeltaRestorer, RestorationBudget, map_strings
from cleaner.core.agent.walk import (
    OTHER_KEYS, SCHEMA_KEYS, Unit, parsed_arguments, strings,
)
from cleaner.core.restore import LinkContext
from cleaner.core.types import ChatState, Settings

MEDIA = frozenset({"image_url", "input_audio", "file"})
_MESSAGE_KEYS = frozenset({"role", "content", "tool_calls", "reasoning_content"})
_USAGE = {
    "prompt_tokens": "input", "completion_tokens": "output", "prompt_tokens_details.cached_tokens": "cache_read",
    "prompt_cache_hit_tokens": "cache_read",            # DeepSeek
}


def _call_node(call: object) -> object:
    if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
        return call
    return dict(call, function=dict(call["function"], arguments=parsed_arguments(call["function"].get("arguments"))))


def chat_units(body: dict) -> list[Unit]:
    return [Unit(*row) for row in rust.agent_units("chat", body)]


def _name(node: object) -> str | None:
    function = node.get("function") if isinstance(node, dict) else None
    name = function.get("name") if isinstance(function, dict) else None
    return name if isinstance(name, str) else None


def structural(body: dict) -> list[str]:
    """Служебные строки: модель, имена инструментов (в описаниях и в вызовах истории), параметры запроса."""
    return rust.agent_structural("chat", body)


_TOOL_SERVICE = ("type", "name", "strict")


def _tool_def(node: dict, clean: Callable[[str], str]) -> dict:
    """Описание инструмента: имя, вид и strict — служебные; схема parameters — без служебных ключей схемы."""
    out = {}
    for key, value in node.items():
        if key in _TOOL_SERVICE:
            out[key] = value
        elif key == "function" and isinstance(value, dict):
            out[key] = _tool_def(value, clean)
        else:
            out[key] = strings(value, clean, SCHEMA_KEYS if key == "parameters" else OTHER_KEYS)
    return out


def sanitize_unit(unit: Unit, clean: Callable[[str], str]) -> object:
    """Новый узел с очищенным текстом в виде запроса: аргументы вызова — снова строкой JSON."""
    return rust.agent_sanitize("chat", unit.kind, unit.node, clean, ledger.placeholder(ledger.REASONS["media"]))


def contains_media(unit: Unit) -> bool:
    return rust.agent_contains_media("chat", unit.kind, unit.node)


def placeholder(unit: Unit, reason: str) -> object:
    """Пометка удержанного блока того же вида (7.4): у результата инструмента — его содержимым."""
    return rust.agent_placeholder("chat", unit.kind, unit.node, ledger.placeholder(reason),
                                  unit.role == "params", len(unit.path) == 2 and unit.path[0] == "input")


def model_kind(node: dict) -> str:
    return "tool_use" if "function" in node else "text"


def add_instruction(body: dict, text: str) -> dict:
    """Служебная инструкция — сообщением system перед первым сообщением пользователя (8.8); нет его — в конце."""
    return rust.agent_instruction("chat", body, text)


def sse(event: dict) -> bytes:
    return rust.agent_sse(event, False)


def error_event(message: str) -> dict:
    return {"error": {"message": message, "type": "server_error", "code": "server_error"}}


def usage(event: dict) -> dict[str, int]:
    return rust.agent_event_usage("chat", event)


@dataclass
class _Choice:
    restorer: DeltaRestorer
    parts: list[str] = field(default_factory=list)      # текст модели
    shown: list[str] = field(default_factory=list)      # отданный агенту текст
    native: object = field(default_factory=rust.AgentCalls)


class ChatStream:
    """Части потока для агента. pairs — для каждого текста и вызова пара «как агент пришлёт в истории — как прислала
    модель» (журнал out, 7.2): аргументы у первого — разобранным объектом, у второго — строкой модели.

    Ключ client (спецификация Studio 6.2 п. 5–6): hold — имена инструментов X-Cleaner-Hold-Tools, их аргументы отдаются
    как прислала модель, с заменами (веб-поиск не получает настоящих данных); links — текст показывает браузер, и замены
    внутри ссылок на чужие узлы не восстанавливаются (FR-7.8)."""

    def __init__(self, state: ChatState, settings: Settings):
        self.state = state
        self.settings = settings
        self.hold: frozenset[str] = frozenset()
        self.tool_names: frozenset[str] = frozenset()
        self.links = False
        self.choices: dict[int, _Choice] = {}
        self.expected_choices = 1
        self._finished_choices: set[int] = set()
        self.pairs: list[tuple[dict, dict]] = []
        self.budget = RestorationBudget()
        self._head: dict = {}
        self._text: Callable[[str], str] | None = None
        self._link_context = LinkContext()
        self._exact: Callable[[str], str] | None = None

    def _restore_text(self, text: str) -> str:
        if self._text is None:
            self._text = self.budget.original(self.state, self.settings, links=self.links, link_context=self._link_context)
        return self._text(text)

    def _restore_arguments(self, value: object) -> object:
        if self._exact is None:
            self._exact = self.budget.original(self.state, self.settings, exact=True)
        return map_strings(value, self._exact)

    def finished(self, event: dict) -> bool:
        return len(self._finished_choices) == self.expected_choices and self.all_choices()

    def all_choices(self) -> bool:
        return len(self.choices) == self.expected_choices and all(i < self.expected_choices for i in self.choices)

    def _slot(self, index: int) -> _Choice:
        if index not in self.choices:
            self.choices[index] = _Choice(DeltaRestorer(
                self.state, self.settings, self._restore_text, links=self.links, link_context=self._link_context,
            ))
        return self.choices[index]

    def _part(self, index: int, delta: dict) -> dict:
        return {**self._head, "choices": [{"index": index, "delta": delta, "finish_reason": None}]}

    @staticmethod
    def _index(slot: _Choice, part: dict) -> int:
        """Номер вызова. Совместимые провайдеры шлют части без index: часть с новым id — следующий вызов, без id —
        продолжение последнего."""
        if "index" in part:
            return part["index"]
        call_id = part.get("id")
        if call_id is None:
            return slot.last
        known = next((index for index, call in slot.calls.items() if call.head.get("id") == call_id), None)
        return known if known is not None else max(slot.calls, default=-1) + 1

    def _close(self, slot: _Choice, *, complete: bool = False) -> list[dict]:
        """Конец ответа: аргументы каждого вызова целиком, восстановленные точно (инструмент из hold — как прислала
        модель); пары — в pairs."""
        out = self._close_calls(slot, complete)
        if slot.parts:
            self.pairs.append(({"type": "text", "text": "".join(slot.shown)}, {"type": "text", "text": "".join(slot.parts)}))
            slot.parts, slot.shown = [], []
        return out

    def _close_calls(self, slot: _Choice, complete: bool) -> list[dict]:
        out = []
        for index in sorted(slot.calls):
            call = slot.calls[index]
            raw = "".join(call.parts) or "{}"
            try:
                arguments = json.loads(raw)
            except ValueError:
                out.append({"index": index, "function": {"arguments": raw}})       # незаконченный JSON — как пришёл
                continue
            name = (call.head.get("function") or {}).get("name")
            if self.hold and (
                not name or name in self.hold or self.hold.intersection(call.names)
                or (not complete and any(tool.startswith(part) for part in call.names | {name}
                                         if part not in self.tool_names for tool in self.hold))
            ):
                restored = arguments
                out.append({"index": index, "function": {"arguments": raw}})
            else:
                restored = self._restore_arguments(arguments)
                out.append({"index": index, "function": {"arguments": json.dumps(restored, ensure_ascii=False)}})
            head = {"id": call.head.get("id"), "type": call.head.get("type", "function")}
            self.pairs.append((
                {**head, "function": {"name": name, "arguments": restored}}, {**head, "function": {"name": name, "arguments": raw}},
            ))
        slot.calls.clear()
        return out

    def feed(self, event: dict) -> list[dict]:
        return rust.agent_chat_feed(self, event)

    def finish(self) -> list[dict]:
        return rust.agent_chat_finish(self, True)

    def cut(self) -> list[dict]:
        """Поток оборвался: несколько знаков текста и незаконченные аргументы — как пришли; пар у них нет."""
        return rust.agent_chat_finish(self, False)

    def complete(self, body: dict) -> dict:
        """Ответ без потока: тот же текст, что дала бы склейка частей, и те же аргументы."""
        return rust.agent_chat_complete(self, body)
