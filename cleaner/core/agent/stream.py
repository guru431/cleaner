"""Восстановление потока ответа Anthropic для агента (спецификация 2026-10-28, раздел 10). Текст отдаётся по мере
прихода, без правила ссылок (терминал агента ссылок не загружает), секреты в нём — метками (FR-7.7). Аргументы вызова
инструмента копятся до конца блока и уходят одной дельтой, восстановленные точно (10.3): секреты — тоже. Рассуждения,
подписи, ping и незнакомые события — как пришли и сразу. Сам DeltaRestorer держит только неотданный хвост;
обработчики сохраняют исходные и восстановленные блоки для зашифрованного журнала. Их общий объём ограничен
egress: 32 МиБ ответа и 2 МиБ одной строки SSE, включая аргументы инструментов."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from cleaner.native import rust
from cleaner.core.restore import (
    LinkContext, RestoreLimit, SecretGuard, link_spans, open_ends,
    opener_tail, originals, pending_opener,
)
from cleaner.core.types import ChatState, EntityType, Settings

_TYPES = "|".join(t.value.replace("_", r"\\?_") for t in sorted(EntityType, key=lambda t: -len(t.value)))
# Конец текста, который может оказаться началом искажённой записи метки (restore._TOLERANT): у неё пробелы бывают после
# открывающего знака, вокруг «_» и перед закрывающим («< EMAIL _ 1 >»). Граница по пробелу её бы разрезала — граница
# отступает перед ней. Записи без пробелов граница по пробелу не режет.
_LABEL_TAIL = re.compile(
    rf"(?:(?:\\?<|&lt;|\\?\[\\?\[)\s*(?:(?ai:{_TYPES})\s*(?:\\?_\s*(?:\d+\s*)?)?)?"
    rf"|(?<![\w<\[])(?ai:{_TYPES})\s*(?:\\?_\s*(?:\d+\s*)?)?)\Z"
)
RESTORED_BYTES = 32 * 1024 * 1024
ARGUMENT_BYTES = 2 * 1024 * 1024
LINK_BYTES = 32 * 1024          # удержание незакрытой ссылки в тексте для браузера (ключ client), дальше — без восстановления


class RestorationBudget:
    """Aggregate restored text and tool argument bytes, shared by all blocks and choices of one response."""

    def __init__(self):
        self.remaining = RESTORED_BYTES
        self.arguments = ARGUMENT_BYTES
        self.guard: SecretGuard | None = None       # настройка ключа: секреты в адресах чужих узлов не восстанавливаются
        self._text: Callable[[str], str] | None = None

    def original(
        self, state: ChatState, settings: Settings, *, exact: bool = False, links: bool = False,
        link_context: LinkContext | None = None,
    ) -> Callable[[str], str]:
        """links — текст для браузера (ключ client): замены внутри ссылок на чужие узлы остаются (FR-7.8)."""
        restore = originals(state, settings, exact=exact, max_bytes=ARGUMENT_BYTES if exact else RESTORED_BYTES,
                            guard=self.guard if exact else None, links=links and not exact, link_context=link_context)
        if not exact:
            self._text = restore

        def checked(value: str) -> str:
            return rust.agent_restore_step(self, restore, value, exact, RestoreLimit)

        return checked

    def counters(self) -> dict[str, int] | None:
        """Счётчики восстановления текста модели за весь ответ (все блоки и варианты) — для события restore и отчёта
        «Сохранность меток»; None — текста в ответе не было. Аргументы инструментов не в счёт: они восстанавливаются
        только по точным записям замен (10.3), искажённую или неизвестную метку там не видно, и их точные метки
        занижали бы долю искажённых."""
        return self._text.counters() if self._text is not None else None    # type: ignore[attr-defined]


_WS = " \n\t\r"                 # границы, после которых режет safe_cut
_WS_CHAR = re.compile(r"[ \n\t\r]")
LINK_OPENERS = 64               # ссылок в удержанном тексте ключа client; больше — как прислала модель
PARSE_FACTOR = 128              # повторный разбор удержанного: не больше PARSE_FACTOR знаков на знак удержанного


class DeltaRestorer:
    """Текст модели по частям: feed отдаёт прирост восстановленного текста до границы, где замена не может оборваться,
    finish — остаток. В пределах буфера склейка отданного равна восстановлению всего текста одним куском.

    links — текст для браузера (ключ client, FR-7.8): оригинал не должен попасть внутрь адреса чужого узла ни при каком
    разрезе потока. Поэтому граница стоит только после пробельного знака и не внутри ссылки, которая может продолжиться
    (атрибут, цель и определение Markdown, url(), @import — где ссылка кончается, решается так же, как по целому тексту,
    restore.link_spans), и не перед незаконченным началом ссылки; голый адрес пробелов не содержит и не режется вовсе.
    Провайдера выбирает пользователь, поэтому удержание ограничено: без пробела в дельте удержанное не разбирается
    заново, разбор с пробелом — не больше PARSE_FACTOR знаков на знак удержанного, удержанного — не больше LINK_BYTES,
    ссылок в нём — не больше LINK_OPENERS. При переполнении последнее слово или начало ссылки остаётся в буфере,
    если помещается целиком и отделяется от предыдущих ссылок. Остальное отдаётся без восстановления до конца
    открытых ссылок (кавычка, конец строки, у CSS — конец текста) и затем до пробельного знака."""

    def __init__(
        self, state: ChatState, settings: Settings, original: Callable[[str], str] | None = None, *, links: bool = False,
        link_context: LinkContext | None = None,
    ):
        self._link_context = link_context or LinkContext()
        if links:
            self._link_context.base = True  # До конца потока нельзя исключить появление <base>.
        self.original = original or originals(state, settings, links=links, link_context=self._link_context)
        self.links = links
        self._native = rust.AgentDelta(links, LINK_BYTES, LINK_OPENERS, PARSE_FACTOR)

    @property
    def text(self) -> str:
        return self._native.text

    def feed(self, chunk: str) -> str:
        raw, piece = self._native.feed(chunk, link_spans, open_ends, pending_opener, opener_tail)
        return raw + self.original(piece) if piece else raw

    def finish(self) -> str:
        piece = self._native.finish()
        return self.original(piece) if piece else ""


def anthropic_usage(event: dict) -> dict[str, int]:
    """usage из message_start, message_delta (нарастающий итог) или ответа без потока."""
    return rust.agent_event_usage("anthropic", event)


def named_sse(event: dict) -> bytes:
    """Событие с именем — «event: <type>» и «data: …» (Anthropic, Responses)."""
    return rust.agent_sse(event, True)


def anthropic_error(message: str) -> dict:
    return {"type": "error", "error": {"type": "api_error", "message": message}}


def map_strings(value: object, fn: Callable[[str], str]) -> object:
    """Строки на любой глубине через fn; ключи объектов не трогаются."""
    return rust.agent_map(value, fn)


@dataclass
class _Block:
    kind: str                                           # text | tool_use
    start: dict                                         # content_block из content_block_start
    parts: list[str] = field(default_factory=list)      # текст модели или части JSON аргументов
    shown: list[str] = field(default_factory=list)      # отданный агенту текст
    restorer: DeltaRestorer | None = None


class AnthropicStream:
    """События потока для агента. pairs — для каждого законченного блока text и tool_use пара «блок, как агент пришлёт
    его в истории — блок, как его прислала модель» (журнал out, 7.2)."""

    def __init__(self, state: ChatState, settings: Settings):
        self.state = state
        self.settings = settings
        self.blocks: dict[int, _Block] = {}
        self.pairs: list[tuple[dict, dict]] = []
        self.budget = RestorationBudget()
        self._text: Callable[[str], str] | None = None
        self._exact: Callable[[str], str] | None = None

    def _restore_text(self, text: str) -> str:
        if self._text is None:
            self._text = self.budget.original(self.state, self.settings)
        return self._text(text)

    def _restore_input(self, value: object) -> object:
        if self._exact is None:
            self._exact = self.budget.original(self.state, self.settings, exact=True)
        return map_strings(value, self._exact)

    @staticmethod
    def finished(event: dict) -> bool:
        return event.get("type") == "message_stop"

    def _open(self, kind: str, start: dict) -> _Block:
        restorer = DeltaRestorer(self.state, self.settings, self._restore_text) if kind == "text" else None
        return _Block(kind, start, restorer=restorer)

    def feed(self, event: dict) -> list[dict]:
        return rust.agent_anthropic_feed(event, self.blocks, self._open, self._restore_input, self.pairs)

    def _text_delta(self, block: _Block, index: int, text: str) -> list[dict]:
        if not text:
            return []
        block.shown.append(text)
        return [{"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": text}}]

    def _close(self, block: _Block, index: int) -> list[dict]:
        """Конец блока: остаток текста или аргументы целиком; пара — в pairs."""
        if block.kind == "opaque":
            if block.parts:
                try:
                    block.start["input"] = json.loads("".join(block.parts))
                except ValueError:
                    return []                       # незаконченный JSON уже отдан агенту, пары нет
            self.pairs.append((dict(block.start), dict(block.start)))
            return []
        if block.kind == "text":
            out = self._text_delta(block, index, block.restorer.finish())
            self.pairs.append(({"type": "text", "text": "".join(block.shown)}, {"type": "text", "text": "".join(block.parts)}))
            return out
        raw = "".join(block.parts)
        if not raw:
            arguments = block.start.get("input") or {}
            restored = self._restore_input(arguments)
            out = [self._json_delta(index, json.dumps(restored, ensure_ascii=False))] if arguments else []
        else:
            try:
                arguments = json.loads(raw)
            except ValueError:
                return [self._json_delta(index, raw)]       # незаконченный JSON — как пришёл, без пары
            restored = self._restore_input(arguments)
            out = [self._json_delta(index, json.dumps(restored, ensure_ascii=False))]
        head = {"type": "tool_use", "id": block.start.get("id"), "name": block.start.get("name")}
        self.pairs.append((dict(head, input=restored), dict(head, input=arguments)))
        return out

    @staticmethod
    def _json_delta(index: int, partial: str) -> dict:
        return {"type": "content_block_delta", "index": index, "delta": {"type": "input_json_delta", "partial_json": partial}}

    def cut(self) -> list[dict]:
        """Поток оборвался: несколько знаков текста и незаконченные аргументы — как пришли; пар у этих блоков нет."""
        return rust.agent_anthropic_cut(self.blocks, self.pairs)

    def complete(self, message: dict) -> dict:
        """Ответ без потока: тот же текст, что дала бы склейка дельт, и те же аргументы."""
        return rust.agent_anthropic_complete(message, self._restore_text, self._restore_input, self.pairs)
