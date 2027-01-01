"""Протокол OpenAI Chat Completions в шлюзе (спецификация 2026-10-28, разделы 9.2, 10.1–10.2): обход тела запроса
(OpenCode с @ai-sdk/openai-compatible, проекты с SDK OpenAI) и восстановление частей потока.

Аргументы вызова в истории — строка JSON, которую AI SDK пишет заново (проверка 18.1c 5В): блок ищется в журнале по
разобранному объекту, а к провайдеру уходит записанный вид. Текст отдаётся по мере прихода; аргументы вызовов копятся по
index и уходят одной частью перед частью с finish_reason, восстановленные точно (10.3)."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from cleaner.native import rust
from cleaner.core.agent import ledger
from cleaner.core.agent.stream import DeltaRestorer
from cleaner.core.agent.walk import Unit, parsed_arguments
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


def _tool_def(node: dict, clean: Callable[[str], str]) -> dict:
    """Описание инструмента: имя, вид и strict — служебные; схема parameters — без служебных ключей схемы."""
    return rust.agent_sanitize("chat", "tool_def", node, clean, None)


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
    return rust.agent_model_kind("chat", node)


def add_instruction(body: dict, text: str) -> dict:
    """Служебная инструкция — сообщением system перед первым сообщением пользователя (8.8); нет его — в конце."""
    return rust.agent_instruction("chat", body, text)


def sse(event: dict) -> bytes:
    return rust.agent_sse(event, False)


def error_event(message: str) -> dict:
    return rust.agent_error_event("chat", message)


def usage(event: dict) -> dict[str, int]:
    return rust.agent_event_usage("chat", event)


@dataclass
class _Choice:
    restorer: DeltaRestorer
    parts: list[str] = field(default_factory=list)      # текст модели
    shown: list[str] = field(default_factory=list)      # отданный агенту текст
    native: object = field(default_factory=rust.AgentCalls)


class ChatStream(rust.AgentStream):
    """Части потока для агента. pairs — для каждого текста и вызова пара «как агент пришлёт в истории — как прислала
    модель» (журнал out, 7.2): аргументы у первого — разобранным объектом, у второго — строкой модели.

    Ключ client (спецификация Studio 6.2 п. 5–6): hold — имена инструментов X-Cleaner-Hold-Tools, их аргументы отдаются
    как прислала модель, с заменами (веб-поиск не получает настоящих данных); links — текст показывает браузер, и замены
    внутри ссылок на чужие узлы не восстанавливаются (FR-7.8)."""

    def __init__(self, state: ChatState, settings: Settings):
        self.hold: frozenset[str] = frozenset()
        self.tool_names: frozenset[str] = frozenset()
        self.choices: dict[int, _Choice] = {}
        self.expected_choices = 1
        self._finished_choices: set[int] = set()
        self._head: dict = {}

    def finished(self, event: dict) -> bool:
        return rust.agent_finished("chat", event, self)

    def all_choices(self) -> bool:
        return rust.agent_all_choices(self)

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
