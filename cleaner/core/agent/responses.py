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
from dataclasses import dataclass, field

from cleaner.native import rust
from cleaner.core.agent import ledger
from cleaner.core.agent.stream import DeltaRestorer, RestorationBudget, map_strings
from cleaner.core.agent.walk import (
    OTHER_KEYS, SCHEMA_KEYS, Unit, parsed_arguments, strings,
)
from cleaner.core.types import ChatState, Settings
MEDIA = frozenset({"input_image", "input_file", "input_audio"})
OPAQUE = frozenset({"reasoning", "compaction", "context_compaction", "web_search_call", "image_generation_call"})
KEEP = ("id", "status")         # из элемента агента при сборке: в отпечатке их нет
_ITEM_KEYS = frozenset({"type", "id", "call_id", "status"})
_MESSAGE_KEYS = frozenset({"type", "id", "role", "content", "status"})
_TOOLS_ITEM_KEYS = frozenset({"type", "id", "role", "tools"})
_TOOL_SERVICE = frozenset({"type", "name", "strict", "format"})     # format — грамматика свободного инструмента
_USAGE = {"input_tokens": "input", "output_tokens": "output", "input_tokens_details.cached_tokens": "cache_read"}


def _item_node(item: dict) -> dict:
    return {key: value for key, value in item.items() if key not in ("id", "status")}


def _call_node(item: dict) -> dict:
    node = _item_node(item)
    if "arguments" in node:
        node["arguments"] = parsed_arguments(node["arguments"])
    return node


def responses_units(body: dict) -> list[Unit]:
    return [Unit(*row) for row in rust.agent_units("responses", body)]


def first_user(body: dict) -> object:
    """Первое сообщение пользователя — для отпечатка разговора (6.3). У Codex это окружение (<environment_context>):
    у сессий в одном каталоге в один день оно одинаково, поэтому в отпечаток входит и id элемента — свой у сессии и тот
    же после возобновления (проверка 18.1b 5В)."""
    return rust.agent_first(body, True)


def structural(body: dict) -> list[str]:
    """Служебные строки: имена инструментов (в tools, в additional_tools, вложенные, в вызовах истории), параметры."""
    return rust.agent_structural("responses", body)


def _tool_def(node: dict, clean: Callable[[str], str]) -> dict:
    """Описание инструмента: вид, имя, strict и грамматика format — служебные; схема parameters — без служебных ключей
    схемы; пространство имён — вложенные описания тем же порядком."""
    out = {}
    for key, value in node.items():
        if key in _TOOL_SERVICE:
            out[key] = value
        elif key == "tools" and isinstance(value, list):
            out[key] = [_tool_def(tool, clean) if isinstance(tool, dict) else strings(tool, clean, _ITEM_KEYS) for tool in value]
        else:
            out[key] = strings(value, clean, SCHEMA_KEYS if key == "parameters" else OTHER_KEYS)
    return out


def sanitize_unit(unit: Unit, clean: Callable[[str], str]) -> object:
    """Новый узел с очищенным текстом в виде запроса: аргументы вызова — снова строкой JSON."""
    return rust.agent_sanitize("responses", unit.kind, unit.node, clean, ledger.placeholder(ledger.REASONS["media"]))


def contains_media(unit: Unit) -> bool:
    return rust.agent_contains_media("responses", unit.kind, unit.node)


def placeholder(unit: Unit, reason: str) -> object:
    """Пометка удержанного блока того же вида (7.4): у результата инструмента — его выводом."""
    return rust.agent_placeholder("responses", unit.kind, unit.node, ledger.placeholder(reason),
                                  unit.role == "params", len(unit.path) == 2 and unit.path[0] == "input")


def model_kind(node: dict) -> str:
    if node.get("type") in OPAQUE:
        return "opaque"
    return "text" if node.get("type") == "output_text" else "tool_use"


def ledger_node(role: str, kind: str, node: object) -> object:
    """Текст ассистента для отпечатка журнала: строка content и часть output_text — один узел. Клиент присылает ответ
    модели то строкой, то частью; пустые annotations и logprobs части ничего не добавляют."""
    return rust.agent_ledger_node(role, kind, node)


def rebuild(body: dict, replaced: dict) -> dict:
    return rust.agent_rebuild(body, replaced, KEEP, True)


def add_instruction(body: dict, text: str) -> dict:
    """Служебная инструкция — сообщением developer перед первым сообщением пользователя (8.8)."""
    return rust.agent_instruction("responses", body, text)


def error_event(message: str) -> dict:
    return {"type": "error", "code": "server_error", "message": message, "param": None}


def usage(event: dict) -> dict[str, int]:
    """usage из response.completed (и incomplete) или ответа без потока."""
    return rust.agent_event_usage("responses", event)


@dataclass
class _Part:
    restorer: DeltaRestorer
    output_index: object = None
    parts: list[str] = field(default_factory=list)      # текст модели
    shown: list[str] = field(default_factory=list)      # отданный агенту текст
    done: bool = False


class ResponsesStream:
    """События потока для агента. pairs — для каждой части текста и каждого вызова пара «как агент пришлёт в истории —
    как прислала модель» (журнал out, 7.2); узлы — как в responses_units."""

    def __init__(self, state: ChatState, settings: Settings):
        self.state = state
        self.settings = settings
        self.texts: dict[tuple, _Part] = {}             # ((id, output_index без id), content_index) → часть текста
        self.items: dict[tuple, dict] = {}              # id или output_index → восстановленный элемент
        self.inputs: dict[tuple, list[str]] = {}        # id или output_index → части arguments или input
        self.restored_inputs: dict[tuple, tuple[str, str]] = {}
        self.item_keys: dict[tuple, tuple] = {}
        self.item_ids: dict[tuple, str] = {}
        self.pairs: list[tuple[dict, dict]] = []
        self.budget = RestorationBudget()
        self._text: Callable[[str], str] | None = None
        self._exact: Callable[[str], str] | None = None

    def _restore_text(self, text: str) -> str:
        if self._text is None:
            self._text = self.budget.original(self.state, self.settings)
        return self._text(text)

    def _restore_exact(self, value: object) -> object:
        if self._exact is None:
            self._exact = self.budget.original(self.state, self.settings, exact=True)
        return map_strings(value, self._exact)

    def _tool_input(self, key: tuple, name: str, raw: str) -> str:
        """Итоговые события повторяют аргументы одного вызова: восстановление и расход бюджета считаются один раз."""
        slot = (*key, name)
        return rust.agent_tool_input(self.restored_inputs, slot, name, raw, self._restore_exact)

    @staticmethod
    def finished(event: dict) -> bool:
        return event.get("type") in ("response.completed", "response.incomplete", "response.failed")

    def _slot(self, event: dict) -> tuple[tuple, _Part]:
        key = (self._item_key(event.get("item_id"), event.get("output_index")), event.get("content_index", 0))
        if key not in self.texts:
            self.texts[key] = _Part(DeltaRestorer(self.state, self.settings, self._restore_text), event.get("output_index"))
        return key, self.texts[key]

    def _delta(self, key: tuple, part: _Part, text: str) -> list[dict]:
        if not text:
            return []
        part.shown.append(text)
        return [{"type": "response.output_text.delta", "item_id": self.item_ids.get(key[0]), "output_index": part.output_index,
                 "content_index": key[1], "delta": text}]

    def _close(self, item_id: object = None, output_index: object = None) -> list[dict]:
        """Остатки текста открытых частей элемента (всех — без id и индекса) перед его итоговым объектом."""
        out = []
        for key, part in self.texts.items():
            if not part.done and ((item_id is None and output_index is None) or key[0] == self._item_key(item_id, output_index)):
                part.done = True
                out += self._delta(key, part, part.restorer.finish())
        return out

    def _pair(self, item: dict, restored: dict) -> None:
        self.pairs.append((_call_node(restored), _item_node(item)))

    def _item_key(self, item_id: object, output_index: object) -> tuple:
        return rust.agent_item_key(self.item_keys, self.item_ids, item_id, output_index)

    def _item(self, item: dict, output_index: object = None) -> dict:
        """Элемент ответа с восстановленным текстом, аргументами, патчем, командой; пары — в pairs, один раз."""
        return rust.agent_response_item(self, item, output_index)

    def feed(self, event: dict) -> list[dict]:
        return rust.agent_responses_feed(self, event)

    def cut(self) -> list[dict]:
        """Поток оборвался: несколько знаков текста — как есть; незаконченные аргументы Codex и так не исполнит."""
        return rust.agent_responses_cut(self)

    def complete(self, body: dict) -> dict:
        """Ответ без потока: те же тексты и аргументы, что дал бы поток."""
        return rust.agent_responses_complete(self, body)
