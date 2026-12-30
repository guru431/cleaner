"""Восстановление потока ответа Anthropic для агента (спецификация 2026-10-28, раздел 10). Текст отдаётся по мере
прихода, без правила ссылок (терминал агента ссылок не загружает), секреты в нём — метками (FR-7.7). Аргументы вызова
инструмента копятся до конца блока и уходят одной дельтой, восстановленные точно (10.3): секреты — тоже. Рассуждения,
подписи, ping и незнакомые события — как пришли и сразу. Сам DeltaRestorer держит только неотданный хвост;
обработчики сохраняют исходные и восстановленные блоки для зашифрованного журнала. Их общий объём ограничен
egress: 32 МиБ ответа и 2 МиБ одной строки SSE, включая аргументы инструментов."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from cleaner.native import rust
from cleaner.core.restore import (
    ATTR_EQUAL, ATTR_VALUE, LINE, REF_NEXT_LINE, LinkContext, RestoreLimit, SecretGuard, link_spans, open_ends,
    opener_tail, originals, pending_opener, safe_cut,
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
# Удержание кандидата в искажённую метку (_LABEL_TAIL): пробелов в нём — не больше LABEL_SPACE_BYTES, весь — не длиннее
# LABEL_CHARS (номер — цифры без конца). Иначе провайдер («<» и мегабайт пробелов) заставил бы разбирать удержанное заново
# на каждой дельте — квадратичное время; сверх предела хвост отдаётся как есть, метка в нём не восстанавливается.
LABEL_SPACE_BYTES = 256
LABEL_CHARS = 512


def _holds_label(text: str, start: int, end: int) -> bool:
    if end - start > LABEL_CHARS:
        return False
    return sum(len(ch.encode("utf-8")) for ch in text[start:end] if ch.isspace()) <= LABEL_SPACE_BYTES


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
            if rust is not None:
                return rust.agent_restore_step(self, restore, value, exact, RestoreLimit)
            result = restore(value)
            size = len(result.encode("utf-8"))
            if size > self.remaining or exact and size > self.arguments:
                raise RestoreLimit("response_expansion_limit")
            self.remaining -= size
            if exact:
                self.arguments -= size
            return result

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


def _run_start(text: str, pos: int) -> int:
    """Начало слова (череды без пробельных знаков _WS), в котором стоит pos: голый адрес пробелов не содержит."""
    return max(text.rfind(ch, 0, pos) for ch in _WS) + 1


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
        self._native = rust.AgentDelta(links, LINK_BYTES, LINK_OPENERS, PARSE_FACTOR) if rust is not None else None
        self._text = ""
        self._parts: list[str] = []         # пришедшее после text без пробельного знака (ключ client)
        self._held = 0                      # байт text и _parts
        self._spent = 0                     # знаков, разобранных с последней отдачи
        self._raw: list[str] | None = None  # «сырой» показ: что ещё должно прийти (знаки-варианты; "" — никогда)

    @property
    def text(self) -> str:
        return self._native.text if self._native is not None else self._text

    def feed(self, chunk: str) -> str:
        if self._native is not None:
            raw, piece = self._native.feed(chunk, link_spans, open_ends, pending_opener, opener_tail)
            return raw + self.original(piece) if piece else raw
        if self.links:
            return self._feed_links(chunk)
        self._text += chunk
        cut = safe_cut(self.text)
        # Начало искажённой метки удерживается и тогда, когда модель разделяет тип и номер пробелами и разрывами
        # дельт, — но не больше LABEL_SPACE_BYTES пробелов и LABEL_CHARS знаков (_holds_label): сверх того хвост
        # отдаётся как есть, метка остаётся меткой (безопасная сторона), а удержанное не растёт без конца.
        tail = _LABEL_TAIL.search(self.text, max(0, cut - LABEL_CHARS - 1), cut)
        if tail is not None and _holds_label(self.text, tail.start(), cut):
            cut = tail.start()
        return self._emit(cut)

    def _emit(self, cut: int) -> str:
        if not cut:
            return ""
        piece, self._text = self.text[:cut], self.text[cut:]
        return self.original(piece)

    def _feed_links(self, chunk: str) -> str:
        shown = ""
        if self._raw is not None:
            raw, chunk = self._raw_part(chunk)
            shown += raw
            if not chunk:
                return shown
        self._parts.append(chunk)
        self._held += len(chunk.encode("utf-8"))
        if not _WS_CHAR.search(chunk):                  # граница стоит только после пробельного знака
            return shown + (self._overflow() if self._held > LINK_BYTES else "")
        self._text += "".join(self._parts)
        self._parts = []
        self._spent += len(self.text)
        if self._held > LINK_BYTES or self._spent > PARSE_FACTOR * len(self.text) + 4096:
            return shown + self._overflow()
        text = self.text
        cut = max(text.rfind(ch) for ch in _WS) + 1
        tail = _LABEL_TAIL.search(text, max(0, cut - LABEL_CHARS - 1), cut)
        if tail is not None and _holds_label(text, tail.start(), cut):
            cut = _run_start(text, tail.start())
        spans = link_spans(text, cut, LINK_OPENERS)     # один проход; начал больше предела — до поиска концов
        if spans is None:
            return shown + self._overflow()
        # Неподвижная точка: ни одна ссылка, открытая до границы, не кончается за ней, и перед границей нет
        # незаконченного начала ссылки — в том числе после того, как граница отступила к началу слова-значения
        # («src= » перед значением атрибута без кавычек).
        for _ in range(LINK_OPENERS + 1):
            before = cut
            self._spent += len(text)
            opener = opener_tail(text, cut)
            if opener is not None:
                cut = _run_start(text, opener)
            for start, end, _ in spans:
                if start < cut and (end is None or end > cut):
                    cut = _run_start(text, start)
            if cut == before:
                break
        else:
            return shown + self._overflow()
        if self._spent > PARSE_FACTOR * len(text) + 4096:
            return shown + self._overflow()
        if not cut:
            return shown
        piece, self._text = text[:cut], text[cut:]
        self._held -= len(piece.encode("utf-8"))
        self._spent = 0
        return shown + self.original(piece)

    def _overflow(self) -> str:
        """Отдать превышение без восстановления и определить, где можно возобновить разбор."""
        held = self.text + "".join(self._parts)
        self._text, self._parts, self._held, self._spent = "", [], 0, 0
        self._link_context.base = True                  # в пропущенной разметке мог быть <base>
        spans = link_spans(held, len(held), LINK_OPENERS)
        self._raw = open_ends(held, spans)
        pending = pending_opener(held)
        if not self._raw and spans is not None:
            # Последнее слово может продолжиться до начала ссылки («sr» + «c=…»). Не отрываем
            # его от «src= » перед значением. После пробела без открытых ссылок можно читать сразу.
            start = _run_start(held, pending[0] if pending else len(held))
            if start and (opener := opener_tail(held, start)) is not None:
                start = _run_start(held, opener)
            # Даже закрытый в этой дельте атрибут может содержать пробел перед меткой.
            if start and len(held) - start <= LINK_BYTES and all(end is not None and end <= start for _, end, _ in spans):
                tail = held[start:]
                size = len(tail.encode("utf-8"))
                if size <= LINK_BYTES:
                    self._raw = None
                    self._text, self._held = tail, size
                    return held[:start]
        if pending:
            # В сколь угодно длинных пробелах перед значением достаточно помнить этап разбора.
            # Если рядом осталась другая незакрытая ссылка, безопасная граница неизвестна.
            self._raw = [""] if self._raw else [pending[1]]
        return held

    def _raw_part(self, chunk: str) -> tuple[str, str]:
        """Часть дельты, которая ещё идёт «сырой», и остаток для обычного разбора."""
        at = 0
        while self._raw:
            if self._raw[0] in (ATTR_EQUAL, ATTR_VALUE):
                while at < len(chunk) and chunk[at].isspace():
                    at += 1
                if at == len(chunk):
                    return chunk, ""
                if self._raw.pop(0) == ATTR_EQUAL:
                    if chunk[at] != "=":
                        self._raw = None
                        return chunk[:at], chunk[at:]
                    self._raw.append(ATTR_VALUE)
                    at += 1
                elif chunk[at] in "\"'":
                    self._raw.append(chunk[at])
                    at += 1
                continue
            if self._raw[0] == REF_NEXT_LINE:
                newline = chunk.find("\n", at)
                if newline < 0:
                    return chunk, ""
                self._raw[0] = LINE
                at = newline + 1
                continue
            found = [i for i in (chunk.find(ch, at) for ch in self._raw[0]) if i >= 0]
            if not found:
                return chunk, ""
            at = min(found)
            self._raw.pop(0)
            at += 0 if chunk[at] in _WS else 1
        space = _WS_CHAR.search(chunk, at)
        if space is None:
            return chunk, ""
        self._raw = None
        return chunk[:space.end()], chunk[space.end():]

    def finish(self) -> str:
        if self._native is not None:
            piece = self._native.finish()
            return self.original(piece) if piece else ""
        piece, self._text, self._parts, self._held, self._spent = self.text + "".join(self._parts), "", [], 0, 0
        self._raw = None
        return self.original(piece) if piece else ""


def usage_numbers(usage: object, names: Mapping[str, str]) -> dict[str, int]:
    """Числа usage провайдера под короткими именами журнала; имя вида «a.b» — вложенное поле. Строки и прочее — прочь:
    в журнал событий идут только числа."""
    if rust is not None:
        return rust.agent_usage(usage, names)
    out = {}
    for name, short in names.items():
        value = usage
        for step in name.split("."):
            value = value.get(step) if isinstance(value, dict) else None
        if isinstance(value, int) and not isinstance(value, bool):
            out[short] = value
    return out


_ANTHROPIC_USAGE = {
    "input_tokens": "input", "output_tokens": "output", "cache_read_input_tokens": "cache_read",
    "cache_creation_input_tokens": "cache_write",
}


def anthropic_usage(event: dict) -> dict[str, int]:
    """usage из message_start, message_delta (нарастающий итог) или ответа без потока."""
    if rust is not None:
        return rust.agent_event_usage("anthropic", event)
    message = event.get("message")
    found = event.get("usage") or (message.get("usage") if isinstance(message, dict) else None)
    return usage_numbers(found, _ANTHROPIC_USAGE)


def event_name(event: dict) -> str:
    name = event.get("type", "message")
    if not isinstance(name, str) or "\n" in name or "\r" in name:
        raise ValueError("invalid event name")
    return name


def named_sse(event: dict) -> bytes:
    """Событие с именем — «event: <type>» и «data: …» (Anthropic, Responses)."""
    if rust is not None:
        return rust.agent_sse(event, True)
    data = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    return f"event: {event_name(event)}\ndata: {data}\n\n".encode("utf-8")


def anthropic_error(message: str) -> dict:
    return {"type": "error", "error": {"type": "api_error", "message": message}}


def map_strings(value: object, fn: Callable[[str], str]) -> object:
    """Строки на любой глубине через fn; ключи объектов не трогаются."""
    if rust is not None:
        return rust.agent_map(value, fn)
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [map_strings(item, fn) for item in value]
    if isinstance(value, dict):
        return {key: map_strings(item, fn) for key, item in value.items()}
    return value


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
        if rust is not None:
            return rust.agent_anthropic_feed(event, self.blocks, self._open, self._restore_input, self.pairs)
        type_ = event_name(event)
        index = event.get("index")
        if type_ == "message_stop" and self.blocks:
            raise ValueError("unfinished block")
        if type_ == "content_block_start":
            # Совместимый провайдер присылает текст и аргументы вызова и в самом начале блока: агенту начало уходит
            # пустым, а присланное — как дельты, восстановленными (аргументы — в конце блока, _close).
            block = event.get("content_block") or {}
            if block.get("type") == "text":
                opened = self._open("text", block)
                self.blocks[index] = opened
                initial = block.get("text", "")
                if not isinstance(initial, str):
                    raise ValueError("text block")
                start = dict(event, content_block=dict(block, text="")) if initial else event
                opened.parts.append(initial)
                return [start, *self._text_delta(opened, index, opened.restorer.feed(initial))]
            if block.get("type") == "tool_use":
                self.blocks[index] = _Block("tool_use", block)
                return [dict(event, content_block=dict(block, input={}))] if block.get("input") else [event]
            from cleaner.core.agent.walk import OPAQUE
            if block.get("type") in OPAQUE:
                self.blocks[index] = _Block("opaque", dict(block))
            return [event]
        block = self.blocks.get(index) if type_ in ("content_block_delta", "content_block_stop") else None
        if block is None:
            return self.cut() + [event] if type_ == "error" else [event]
        if type_ == "content_block_delta":
            delta = event.get("delta") or {}
            if block.kind == "opaque":
                for key in ("thinking", "signature"):
                    if isinstance(delta.get(key), str):
                        block.start[key] = block.start.get(key, "") + delta[key]
                if (block.start.get("type") == "server_tool_use" and delta.get("type") == "input_json_delta"
                        and isinstance(delta.get("partial_json"), str)):
                    block.parts.append(delta["partial_json"])
                return [event]
            if block.kind == "text" and delta.get("type") == "text_delta":
                text = delta.get("text")
                if not isinstance(text, str):
                    raise ValueError("text delta")
                block.parts.append(text)
                return self._text_delta(block, index, block.restorer.feed(text))
            if block.kind == "tool_use" and delta.get("type") == "input_json_delta":
                if not isinstance(delta.get("partial_json"), str):
                    raise ValueError("partial_json")
                block.parts.append(delta["partial_json"])
                return []
            return [event]
        del self.blocks[index]
        return self._close(block, index) + [event]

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
        if rust is not None:
            return rust.agent_anthropic_cut(self.blocks, self.pairs)
        out = []
        for index, block in self.blocks.items():
            if block.kind == "text":
                out += self._text_delta(block, index, block.restorer.finish())
            elif block.kind == "tool_use" and block.parts:
                out.append(self._json_delta(index, "".join(block.parts)))
        self.blocks.clear()
        return out

    def complete(self, message: dict) -> dict:
        """Ответ без потока: тот же текст, что дала бы склейка дельт, и те же аргументы."""
        if rust is not None:
            return rust.agent_anthropic_complete(message, self._restore_text, self._restore_input, self.pairs)
        content = []
        rows = message.get("content")
        if not isinstance(rows, list) or not rows:
            raise ValueError("content")
        for block in rows:
            if not isinstance(block, dict) or not isinstance(block.get("type"), str):
                raise ValueError("content block")
            kind = block["type"]
            if kind == "text":
                if not isinstance(block.get("text"), str):
                    raise ValueError("text block")
                restored = dict(block, text=self._restore_text(block.get("text", "")))
                self.pairs.append(({"type": "text", "text": restored["text"]}, {"type": "text", "text": block.get("text", "")}))
            elif kind == "tool_use":
                restored = dict(block, input=self._restore_input(block.get("input", {})))
                head = {"type": "tool_use", "id": block.get("id"), "name": block.get("name")}
                self.pairs.append((dict(head, input=restored["input"]), dict(head, input=block.get("input", {}))))
            else:
                restored = block
                from cleaner.core.agent.walk import OPAQUE
                if kind in OPAQUE:
                    self.pairs.append((dict(block), dict(block)))
            content.append(restored)
        return dict(message, content=content)
