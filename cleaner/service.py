"""Действия пользователя над чатами: ядро очистки плюс хранилище."""
from __future__ import annotations

import copy
import hashlib
import inspect
import json
import logging
import pickle
import re
import threading
import uuid
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from functools import wraps
from typing import Any

from cleaner.core import leakcheck, risk, surrogates
from cleaner.core.detect import orgs
from cleaner.core.detect.base import DetectorError
from cleaner.core.detect.llm import CompletionError
from cleaner.core.detect.ner import NerLayer
from cleaner.core.entities import hostmap, labels, ops, resolve
from cleaner.core.leakcheck import Leak
from cleaner.core.match import normalize
from cleaner.core.pipeline import (
    Layers, LocalContext, NotSendable, Notice, Outgoing, OutgoingContext, SanitizeResult, Turn, build_outgoing,
    pasted_notices, probe_context, sanitize,
)
from cleaner.core.restore import RestoreResult, Segment, restore, restore_answers, retained_segments
from cleaner.core.types import STRICTNESS, ChatState, EntityType, Policy, Settings, Span
from cleaner.egress import ProviderError, cloud
from cleaner.engines import local_settings
from cleaner.local_llm import is_loopback
from cleaner.native import rust
from cleaner.queueing import Budget, Reservation
from cleaner.storage import crypto
from cleaner.storage.codec import state_to_json
from cleaner.storage.repo import CheckpointBusy, Item, Provider, Repository, StaleState

log = logging.getLogger("cleaner.service")

_ATTEMPTS = 3
LAYERS = ("ner", "llm")          # слой 4 и слой 5; совпадают с источником их фрагментов
_INTERNAL = "Внутренняя ошибка очистки: текст не обработан и никуда не передан"
_BUSY = "Чат меняли одновременно, текст не обработан — запустите его ещё раз"
_IN_PROGRESS = "текст ещё обрабатывается"
_CHANGED = "Чат изменился после предпросмотра: правка не применена — проверьте её последствия ещё раз"
EDIT_PREVIEW_VERSION = re.compile(r"[0-9]{1,18}\.[a-f0-9]{64}")
_NOTHING_TO_UNDO = "Отменять нечего: последнюю правку уже отменили или правок не было"
# Чат шлюза (спецификация 2026-10-28, раздел 11): обе правки свели бы разные написания к одному, и агент записал бы в
# файл не то, что там было.
_WRITTEN = "в чате агента разные написания — разные замены: объединять и менять значение нельзя"
_UNDO_STALE = (
    "Отменить последнюю правку нельзя: после неё в чате записано новое — текст, ответ, отправка, очистка заново. "
    "Снимок до правки этого не содержит, и отмена потеряла бы новые замены. Измените правило заново"
)
# Правки, после которых сохраняется снимок для отмены (вид — в журнал и на кнопку, без значений).
UNDOABLE = {
    "split": "разделение человека по вхождениям",
    "mask": "скрыть значение во всём чате", "unmask": "снять замену во всём чате", "retype": "сменить тип",
    "merge": "присоединить сущность", "restore_value": "значение при восстановлении",
}
_EXAMPLES = 5                       # примеров «было → станет» в предпросмотре
_EXAMPLE_CONTEXT, _EXAMPLE_WIDTH = 40, 120
_RISK_IDLE = ("", "done", "failed", "interrupted", "expired", "cancelled")     # состояния проверки риска, из которых её можно запустить
# Вставленный текст, инструкция пользователя для модели (FR-8.5) и текст, присланный программой по /api/v1 (FR-13.3).
INPUT_SOURCES = ("paste", "instruction", "program", "config")
LOCAL_ANSWER_TOKENS = 4096
_SEND_INTERNAL = "Внутренняя ошибка отправки"
_STOPPED = "Остановлено"
_SERVICE_STOPPED = "Служба остановлена во время ответа: сохранена полученная часть"
# Итоги проверки утечек для вида чата в памяти процесса: не больше стольких итогов и находок в них всех вместе
# (находка — около 200 байт, 50 000 — около 10 МБ; один итог с тысячами находок иначе раздувал бы память).
_VIEW_RESULTS, _VIEW_FOUND = 1024, 50_000

# Политики, которые строже другой (STRICTNESS), — для отказа в правке, которую держит политика найденного значения.
_STRICT_POLICIES = {Policy.HIDE: "скрывать без восстановления", Policy.BLOCK: "блокировать"}

Work = Callable[[ChatState, list[Item], Settings], tuple[list[Item], list[Item]]]
Submit = Callable[..., None]


def run_now(fn: Callable[..., None], *args: Any) -> None:
    """Задание выполняется сразу, в том же потоке: для команд и тестов. Приложение передаёт Jobs.submit."""
    fn(*args)


def admitted(kind: str):
    """Одинаковый допуск для UI и API, включая синхронные восстановление и правки."""
    def decorate(fn):
        signature = inspect.signature(fn)

        @wraps(fn)
        def call(self, *args, **kwargs):
            if self.budget is None:
                return fn(self, *args, **kwargs)
            supplied = kwargs.pop("reservation", None)
            values = signature.bind(self, *args, **kwargs).arguments
            # Две строки по 4 байта на знак (оригинал и рабочая копия) даже для короткой
            # вставки. Буфер файла и его копия при разборе учитываются сверх этого.
            size = len(values.get("data", b"")) * 2 + self.max_text_chars * 8
            reservation = supplied or self.budget.reserve(values["user_id"], size)
            previous = getattr(self._admission, "current", None)
            self._admission.current = (reservation, values["user_id"], values["chat_id"], kind)
            try:
                return fn(self, *args, **kwargs)
            finally:
                self._admission.current = previous
                reservation.release_unused()
        return call
    return decorate


class TextTooLong(ValueError):
    """Текст длиннее допустимого (FR-2.1)."""


STUDIO_MANUAL = "studio_manual"


class EditRefused(ValueError):
    """Правка отклонена; текст сообщения можно показать пользователю — в нём нет его данных."""


class ConfirmRevision(EditRefused):
    def __init__(self, previous, proposed):
        super().__init__("Выберите редакцию восстановленного ответа")
        self.previous, self.proposed = previous, proposed


class ManualTransferPending(ValueError):
    """The current handoff must be finished before accepting new input or sending."""


@dataclass
class InputView:
    item: Item
    leaks: list[Leak]
    blocked: list[dict]                 # фрагменты (spans) и вставленные замены (notices) с политикой «блокировать»
    stale: bool = False

    @property
    def deliverable(self) -> bool:
        return self.item.status == "done" and not self.leaks and not self.blocked and not self.stale

    @property
    def readiness(self) -> str:
        """Готовность текста к передаче (аудит интерфейса 21.10.2026): processing | failed | blocked | review | reviewed.
        «Проверено» — отметка пользователя, а не гарантия: подсказка, копирование и отправку она не запрещает."""
        if self.item.status in ("queued", "running"):
            return "processing"
        if self.item.status != "done":
            return "failed"
        if not self.deliverable:
            return "blocked"
        return "reviewed" if self.item.reviewed_at else "review"


@dataclass
class AnswerView:
    item: Item
    result: RestoreResult


@dataclass
class ChatView:
    state: ChatState
    settings: Settings
    items: list[InputView | AnswerView]


def _held(held: tuple[EntityType, ...]) -> dict:
    """Типы, политика которых держит фрагмент или вставленную замену (pipeline._held, _pasted): только типы, без значений,
    — экран чата судит о блокировке по ним и нынешним политикам. Пусто — поля нет, как у элементов, записанных раньше."""
    return {"held": [type_.value for type_ in held]} if held else {}


def _spans(result: SanitizeResult) -> list[dict]:
    if rust is not None:
        return rust.record_spans(result.spans, False)
    # Признак подтверждённого формата — только там, где он есть: spans хранятся открыто и на каждый фрагмент.
    return [
        {"start": s.start, "end": s.end, "entity_id": s.entity_id, "surrogate": s.surrogate, "sources": list(s.sources)}
        | ({"validated": True} if s.validated else {}) | _held(s.held)
        for s in result.spans
    ]


def _notices(notices: Iterable[Notice]) -> list[dict]:
    if rust is not None:
        return rust.record_spans(notices, True)
    return [{"code": n.code, "start": n.start, "end": n.end} | _held(n.held) for n in notices]


def _blocks(policies: Mapping[EntityType, Policy], types: Iterable[str]) -> bool:
    return any(policies.get(EntityType(type_)) is Policy.BLOCK for type_ in types)


def _stricter(settings: Settings, found: EntityType, wanted: EntityType) -> bool:
    return STRICTNESS.get(settings.policies.get(found), 0) > STRICTNESS.get(settings.policies.get(wanted), 0)


_DOTTED_NAME = re.compile(r"[\w-]+(?:\.[\w-]+)+")


def _name_parts(
    value: str, added: dict[str, EntityType], ruled: frozenset[str],
) -> list[tuple[str, EntityType, EntityType]]:
    """Новые правила на целой части имени с точками, свой тип части и тип правила. Части — те же, что подменяет
    resolve._name: слева от домена (HOST) и сам регистрируемый домен (DOMAIN); правило на другом хвосте или на
    нескольких частях имя поглощает (merge._name_kept). Имя длиннее имени DNS целиком не записывается (resolve).
    ruled — правила HOST и DOMAIN чата (resolve.name_rules): на суффиксе арендатора они делят имя как обычное."""
    name = hostmap.dotted(value)
    if len(name) > hostmap.MAX_NAME or not _DOTTED_NAME.fullmatch(name):
        return []
    left, registrable = resolve.name_parts(name, False, ruled)
    candidates = [*((part, EntityType.HOST) for part in left), *(((registrable, EntityType.DOMAIN),) if registrable else ())]
    return [(part, own, added[normalize(part)]) for part, own in candidates if normalize(part) in added]


def _labelled(state: ChatState, surrogate: str, type_: EntityType) -> bool:
    """В замене имени стоит метка этого типа: часть получила тип правила."""
    return any(
        (owner := state.surrogates.get(label)) is not None and state.entities[owner.entity_id].type is type_
        for label in labels.SHAPE.findall(surrogate)
    )


def _model_spans(result: SanitizeResult) -> list[dict]:
    """Находки слоёв 4–5 — позиции и тип, без значений: хранятся открыто, как spans."""
    if rust is not None:
        return rust.record_models(result.model_spans)
    return [
        {"start": s.start, "end": s.end, "type": s.type.value, "source": s.source, "score": round(s.score, 4)}
        for s in result.model_spans
    ]


def _edit_version(version):
    if isinstance(version, str):
        if not EDIT_PREVIEW_VERSION.fullmatch(version):
            raise EditRefused(_CHANGED)
        number, digest = version.split(".")
        return int(number), digest
    return version, ""


def _patterns(settings):
    return {"pattern_digest": hashlib.sha256(repr(settings.patterns).encode()).hexdigest()} if settings.patterns else {}


def _move_splits(splits, old, new):
    # A single edit outside a split preserves both unchanged ends, including repeated names.
    if rust is not None:
        moved = rust.move_splits(list(splits.items()), old, new)
        if moved is None:
            raise EditRefused("Не удалось однозначно перенести разделение вхождений. "
                              "Исходник сохранён. Проверьте разделение перед изменением текста.")
        return dict(moved)
    prefix = _common_start(old, new)
    suffix = _common_start(old[::-1], new[::-1])
    moved = {}
    for key, owner in splits.items():
        start, end = map(int, key.split(":"))
        offsets = set()
        if end <= prefix:
            offsets.add(0)
        if start >= len(old) - suffix:
            offsets.add(len(new) - len(old))
        if not offsets and old.count(old[start:end]) == new.count(old[start:end]) == 1:
            offsets.add(new.index(old[start:end]) - start)
        if len(offsets) != 1:
            raise EditRefused("Не удалось однозначно перенести разделение вхождений. "
                              "Исходник сохранён. Проверьте разделение перед изменением текста.")
        offset = offsets.pop()
        moved[f"{start + offset}:{end + offset}"] = owner
    return moved


def _settings_digest(settings, layers):
    return hashlib.sha256(json.dumps([asdict(settings), layers], sort_keys=True, default=sorted).encode()).hexdigest()


def last_included(items):
    if rust is not None:
        return rust.last_included(items)
    return next((i for i in reversed(items) if not i.excluded and i.source not in ("instruction", "local")
                 and not i.meta.get("aborted") and i.status != "failed"
                 and (i.kind != "answer" or i.status in ("queued", "running") or i.original)), None)


def _in_request(items: list[Item], exclude: frozenset[int] = frozenset(), replacements=None) -> list[int]:
    """«Замен в запросе» (FR-7.5) ответа на месте каждого элемента и ответа после всех: замены во входных текстах
    после предыдущего ответа, у первого — с начала чата. Отказ без текста и ответ, оборванный ошибкой провайдера
    (FR-8.9), границей не считаются: вопрос уходит снова, и в запросе следующего ответа — те же тексты. exclude —
    номера элементов, исключённых пользователем из запроса (раздел 10.1): исключённый текст в счёт не идёт, исключённый
    ответ — не граница (его в запросе нет, и вопросы до и после него уходят одним ходом)."""
    if rust is not None:
        return rust.request_counts(items, exclude, replacements)
    counts, count = [], 0
    for item in items:
        counts.append(count)
        if item.seq in exclude:
            continue
        if item.kind == "input" and item.status == "done":
            count += len(item.spans) if replacements is None else replacements.get(item.seq, 0)
        elif item.kind == "answer" and item.source != "local" and item.original and not item.meta.get("aborted"):
            count = 0
    return [*counts, count]


def manual_turn(items: Iterable[Item]) -> str:
    """Последний ответ отделяет переносы, сделанные до него, от следующего ручного запроса."""
    if rust is not None:
        return rust.manual_turn(list(items))
    return next((item.id for item in reversed(list(items))
                 if item.kind == "answer" and item.source != "local" and not item.meta.get("aborted")), "")


LOCAL_PENDING = "Предыдущий ответ локальной модели ещё идёт: дождитесь его"


def local_pending(items: Iterable[Item]) -> bool:
    """Ответ локальной модели в очереди или в работе: новый вопрос ей не задаётся (кнопка в чате и ask_local)."""
    if rust is not None:
        return rust.local_pending(items)
    return any(i.kind == "answer" and i.source == "local" and i.status in ("queued", "running") for i in items)


def _cached_layers(item: Item, on: dict[str, bool]) -> tuple[Layers, list[str]]:
    """Для повторной очистки после правки: находки слоёв, которые работали и всё ещё включены, — без моделей."""
    if rust is not None:
        cached, ran = rust.cached_layers(item, on, Span, EntityType)
        return Layers(cached=cached), ran
    ran = [name for name in item.meta.get("layers", []) if on.get(name)]
    spans = tuple(
        Span(s["start"], s["end"], EntityType(s["type"]), s["source"], float(s.get("score", 1.0)))
        for s in item.model_spans if s["source"] in ran
    )
    return Layers(cached=spans), ran


class SendRefused(EditRefused):
    """Отправка невозможна; причина без данных пользователя."""

    def __init__(self, message: str, *, code: str = "conflict"):
        super().__init__(message)
        self.code = code


@dataclass
class Preview:
    """Экран подтверждения (FR-8.4) и перенос вручную: ровно то, что уйдёт, и что в запрос не вошло."""

    outgoing: Outgoing | None           # None — выбранный пользователем состав не собрать: причина в refused
    provider: Provider | None           # None — перенос вручную, без подключения
    skipped: list[tuple[int, str]]      # номер элемента в чате и причина
    # Элементы, которые пользователь может включить в запрос или исключить: номер, роль хода (user | assistant |
    # system), знаков в сохранённом тексте. excluded — исключённые им из них (раздел 10.1, сокращение контекста).
    candidates: list[tuple[int, str, int]] = field(default_factory=list)
    excluded: list[int] = field(default_factory=list)
    refused: str = ""
    # Перенос вручную: сборка выдала бы значениям новые замены (словарь или правила изменились после очистки) —
    # копировать нечего, пока тексты чата не очищены заново (ChatService.manual).
    stale: bool = False
    in_request: int = 0
    manual_receipt: str = ""
    elements: dict[int, str] = field(default_factory=dict)


@dataclass
class TextChange:
    """Что правка сделает с одним входным текстом. Счётчики — по фрагментам (spans), без значений: в журнал годятся."""

    item_id: str
    seq: int
    hidden: int                         # вхождений станет скрыто
    opened: int                         # вхождений станет открыто
    relabeled: int                      # вхождений получит другую замену (объединение, смена типа)
    exposed: int                        # значений, открытых в прежнем варианте, а теперь скрываемых (FR-6.8)
    sent: bool
    uncertain: bool = False
    source: str = "paste"               # вид текста — подпись, как в ленте: «Текст», «Файл», «Инструкция для модели»
    before: str = ""                    # пример: очищенный текст вокруг первого различия — только для страницы
    after: str = ""


@dataclass
class EditPreview:
    """Последствия правки, посчитанные без записи (FR-6.2–6.4): страница подтверждения и её отпечаток — версия чата."""

    action: str
    version: int | str
    texts: list[TextChange]
    leaks: int
    answers: int = 0
    snapshots: int = 0
    examples: list = field(default_factory=list)


def _common_start(a: str, b: str) -> int:
    """Длина общего начала двух строк — делением пополам: сравнение срезов идёт в C, текст бывает в 500 000 знаков."""
    low, high = 0, min(len(a), len(b))
    while low < high:
        middle = (low + high + 1) // 2
        if a[:middle] == b[:middle]:
            low = middle
        else:
            high = middle - 1
    return low


def _example(before: str, after: str) -> tuple[str, str]:
    """«Было → станет»: окно вокруг первого различия, общее начало и конец отрезаны, середина — не длиннее
    _EXAMPLE_WIDTH. Пример один на текст: правка меняет одно значение, остальные места выглядят так же."""
    if rust is not None:
        return rust.edit_example(before, after, _EXAMPLE_CONTEXT, _EXAMPLE_WIDTH)
    start = _common_start(before, after)
    tail = _common_start(before[start:][::-1], after[start:][::-1])
    lead = ("…" if start > _EXAMPLE_CONTEXT else "") + before[max(0, start - _EXAMPLE_CONTEXT):start]

    def window(text: str) -> str:
        middle = text[start:len(text) - tail]
        if len(middle) > _EXAMPLE_WIDTH:
            middle = middle[:_EXAMPLE_WIDTH - 1] + "…"
        rest = text[len(text) - tail:]
        return lead + middle + rest[:_EXAMPLE_CONTEXT] + ("…" if len(rest) > _EXAMPLE_CONTEXT else "")

    return window(before), window(after)


def _changes(pairs: list[tuple[Item, Item]], items: list[Item]) -> list[TextChange]:
    """Only delivery with a known composition is evidence of a cloud transfer."""
    if rust is not None:
        return rust.text_changes(pairs, items, TextChange, _EXAMPLES, _EXAMPLE_CONTEXT, _EXAMPLE_WIDTH)
    sent = {seq for item in items if item.source == "api" and item.original for seq in item.meta.get("included", ())}
    uncertain = max((item.seq for item in items if item.kind == "answer" and item.source != "local"
                     and not item.meta.get("included")), default=0)

    def exposed(source, target):
        intervals = []
        for left, right in sorted(target):
            if intervals and intervals[-1][1] >= left:
                intervals[-1] = (intervals[-1][0], max(intervals[-1][1], right))
            else:
                intervals.append((left, right))
        count = index = 0
        for left, right in sorted(source):
            while index < len(intervals) and intervals[index][1] <= left:
                index += 1
            if index == len(intervals) or intervals[index][0] > left or intervals[index][1] < right:
                count += 1
        return count

    changes = []
    for old, fresh in pairs:
        if fresh.sanitized == old.sanitized:
            continue                    # изменилась только отметка слоёв
        was = {(s["start"], s["end"]): s["surrogate"] for s in old.spans}
        now = {(s["start"], s["end"]): s["surrogate"] for s in fresh.spans}
        hidden, opened = exposed(now, was), exposed(was, now)
        relabeled = sum(1 for key in now.keys() & was.keys() if now[key] != was[key])
        newly_exposed = len(set(fresh.exposed) - set(old.exposed))
        change = TextChange(
            old.id, old.seq, hidden, opened, relabeled, newly_exposed, sent=old.seq in sent, source=old.source,
            uncertain=old.seq not in sent and old.seq < uncertain,
        )
        if len(changes) < _EXAMPLES:
            change.before, change.after = _example(old.sanitized or "", fresh.sanitized or "")
        changes.append(change)
    return changes


class LiveAnswer:
    """Ответ облака, пока он идёт: фрагменты копятся в памяти, страница получает их событиями сервера."""

    def __init__(self) -> None:
        self._parts: list[str] = []
        self._size = 0
        self._lock = threading.Lock()
        self.cancel = threading.Event()
        self.reason = ""                                 # почему ответ прерван: остановка, удаление чата, служба
        self._closer: Callable[[], None] | None = None
        self.finished = False

    def append(self, piece: str) -> None:
        with self._lock:
            self._parts.append(piece)
            self._size += len(piece)

    def text(self) -> str:
        with self._lock:
            return "".join(self._parts)

    def size(self) -> int:
        with self._lock:
            return self._size

    def on_open(self, closer: Callable[[], None]) -> None:
        """egress передаёт, чем закрыть соединение: остановка прерывает и ожидание молчащего провайдера."""
        with self._lock:
            self._closer = closer
        if self.cancel.is_set():
            self._close()

    def stop(self, reason: str) -> None:
        with self._lock:
            self.reason = self.reason or reason
        self.cancel.set()
        self._close()

    def _close(self) -> None:
        with self._lock:
            closer = self._closer
        if closer is not None:
            try:
                closer()
            except Exception:           # соединение уже закрыто или закрывается: читающий поток выйдет сам
                pass


class LiveAnswers:
    def __init__(self) -> None:
        self._answers: dict[str, LiveAnswer] = {}
        self._lock = threading.Lock()

    def start(self, item_id: str) -> LiveAnswer:
        with self._lock:
            return self._answers.setdefault(item_id, LiveAnswer())

    def get(self, item_id: str) -> LiveAnswer | None:
        with self._lock:
            return self._answers.get(item_id)

    def finish(self, item_id: str) -> None:
        with self._lock:
            answer = self._answers.pop(item_id, None)
        if answer is not None:
            answer.finished = True

    def cancel_all(self) -> None:
        """Остановка службы: идущие ответы прерываются и сохраняются неполными."""
        with self._lock:
            answers = list(self._answers.values())
        for answer in answers:
            answer.stop(_SERVICE_STOPPED)


def link(provider: Provider) -> cloud.Connection:
    return cloud.Connection(
        provider.protocol, provider.base_url, provider.auth_style, provider.api_key, provider.max_tokens,
        provider.extra_body,
    )


class ChatService:
    def __init__(
        self, repo: Repository, max_text_chars: int = 500_000, engines: Any = None, submit: Submit = run_now,
        send_submit: Submit = run_now, cloud_send: Callable[..., Iterable[str]] = cloud.send,
        file_submit: Submit = run_now, budget: Budget | None = None, studio_issuer: str | None = None,
    ):
        self.repo = repo
        self.max_text_chars = max_text_chars
        self.engines = engines          # cleaner.engines.Engines или заглушка тестов; None — без слоёв 4–5
        self.submit = submit
        self.send_submit = send_submit  # свой пул: облако не ждёт за очисткой и моделями в общем (раздел 14)
        self.file_submit = file_submit  # свой пул: вставленный текст не ждёт за распознаванием сканов (раздел 14)
        self.budget = budget
        self.studio_issuer = studio_issuer
        self._admission = threading.local()
        self.cloud_send = cloud_send
        self.live = LiveAnswers()
        self._view_leaks: OrderedDict[bytes, tuple[Leak, ...]] = OrderedDict()
        self._view_found = 0                    # находок во всех запомненных итогах
        self._view_leaks_lock = threading.Lock()
        self._view_stale: OrderedDict[bytes, bool] = OrderedDict()

    def _submit(self, submit: Submit, fn, *args) -> None:
        admission = getattr(self._admission, "current", None)
        pool = getattr(submit, "__self__", None)
        if admission is None or not hasattr(pool, "submit_reserved"):
            submit(fn, *args)
            return
        reservation, user_id, chat_id, kind = admission
        item_id = args[1]

        def cancelled(reason):
            try:
                if kind == "risk":
                    status = "expired" if reason.startswith("Время ожидания") else (
                        "cancelled" if reason.startswith("Отменено") else "interrupted")
                    self.repo.set_item_risk_status(chat_id, item_id, args[3], status, ("queued",))
                elif self.repo.item(chat_id, item_id) is not None:
                    self.repo.set_item_status(chat_id, item_id, "failed", reason, cancelled=kind == "text")
                with self.repo.lock:
                    if self.repo.chat(chat_id) is not None:
                        self.repo.audit("job_cancelled", user_id, chat_id, item_id=item_id)
            except KeyError:
                pass  # Чат удалён.
            finally:
                # ответ облака снят с очереди: страница и SSE не ждут его бесконечно. После записи состояния —
                # иначе опрос увидит finished и отдаст окончательное done ещё со status=running (как в run_send)
                self.live.finish(item_id)

        try:
            pool.submit_reserved(fn, args, reservation, user=user_id, chat=chat_id, item=item_id,
                                 kind=kind, cancelled=cancelled)
        except Exception:
            cancelled("Служба не приняла задание: повторите позже")
            raise

    def _check_length(self, text: str) -> None:
        if len(text) > self.max_text_chars:
            raise TextTooLong(f"текст длиннее {self.max_text_chars} знаков")

    def _apply(
        self, chat_id: str, work: Work, expected: int | None = None, after: Callable[[int], None] | None = None,
        *, validate: Callable[[], None] | None = None,
    ) -> list[Item]:
        """Работа над загруженным состоянием и запись одной транзакцией.

        Исключение ядра отбрасывает изменённое состояние: в базе ничего не меняется.
        Если чат успели изменить, работа повторяется на свежем состоянии — кроме правки после предпросмотра
        (expected — версия, которую он показал): её последствия посчитаны для той версии, и она отклоняется.
        after получает версию, которую дала запись.
        """
        if rust is not None:
            return rust.apply_chat(self.repo, chat_id, work, _ATTEMPTS, StaleState, lambda: EditRefused(_CHANGED),
                                   expected, after, validate)
        for _ in range(_ATTEMPTS):
            state, version = self.repo.load_state(chat_id)
            if expected is not None and version != expected:
                raise EditRefused(_CHANGED)
            new_items, updated = work(state, self.repo.items(chat_id), self.repo.settings())
            try:
                if validate is None:
                    self.repo.commit_chat(chat_id, state, version, new_items, updated)
                else:
                    self.repo.commit_chat(chat_id, state, version, new_items, updated, validate=validate)
            except StaleState:
                continue
            if after is not None:
                after(version + 1)
            return new_items
        raise StaleState(chat_id)

    # --- слои 4 и 5 (FR-3.8) ---------------------------------------------------------

    def layers(self, chat_id: str) -> dict[str, bool]:
        """Слои 4 и 5 чата: явное решение пользователя, иначе умолчание администратора."""
        chosen = self.repo.chat_layers(chat_id)
        return {name: chosen.get(name, default) for name, default in self.repo.layer_defaults().items()}

    def _enabled(self, chat_id: str) -> dict[str, bool]:
        return self.layers(chat_id) if self.engines is not None else {name: False for name in LAYERS}

    def set_layer(self, chat_id: str, user_id: str, layer: str, enabled: bool) -> None:
        if layer not in LAYERS:
            raise EditRefused("отключать можно только слои 4 и 5")
        self.repo.set_chat_layer(chat_id, layer, enabled)
        self.repo.audit("layer_changed", user_id, chat_id, layer=layer, enabled=enabled)

    def _live_layers(self, chat_id: str) -> tuple[Layers, list[str]]:
        """Слои для новой очистки: модели вызываются. Включённый, но недоступный слой — DetectorError (FR-3.7)."""
        on = self._enabled(chat_id)
        ner = self.engines.ner() if on["ner"] else None
        llm = self.engines.llm() if on["llm"] else None
        return Layers(ner=ner, llm=llm), [name for name in LAYERS if on[name]]

    # --- входные тексты: очередь и задание (раздел 14) ----------------------------

    def require_no_transfer(self, chat_id: str) -> None:
        if self.repo.manual_transfer(chat_id) is not None:
            raise ManualTransferPending("Сначала восстановите ответ или отмените перенос")

    @admitted("text")
    def add_input(self, chat_id: str, user_id: str, text: str, source: str = "paste",
                  *, strict_config: bool = False, validate: Callable[[], None] | None = None) -> Item:
        self._check_length(text)
        if source not in INPUT_SOURCES:
            raise EditRefused("неизвестный вид текста")
        def check() -> None:
            if validate is not None:
                validate()
            self.require_no_transfer(chat_id)

        item = self.repo.add_item(chat_id, Item(uuid.uuid4().hex, 0, "input", text, None, source=source, status="queued",
                                                meta={"strict_config": True} if strict_config else {}), validate=check)
        self._submit(self.submit, self.process, chat_id, item.id, user_id)
        return self.repo.item(chat_id, item.id) or item

    @admitted("text")
    def replace_manual_text(self, chat_id: str, user_id: str, item_id: str, text: str, digest: str, *,
                            raw_digest: str | None = None, revision: str = "", limit_chat: bool = False) -> None:
        text = text.replace("\r\n", "\n")
        self._check_length(text)
        with self.current_view(chat_id, item_id) as current:
            entries = current.items
            if not entries:
                raise KeyError(item_id)
            entry, = entries
            item = entry.item
            is_input = isinstance(entry, InputView)
            editable = ("done", "failed") if is_input else ("done", "partial")
            previous = item.original if is_input else entry.result.text
            if item.status not in editable or hashlib.sha256(previous.encode()).hexdigest() != digest:
                raise EditRefused(_CHANGED)
            if raw_digest is not None:
                if is_input or item.source == "local" or hashlib.sha256(item.original.encode()).hexdigest() != raw_digest:
                    raise EditRefused(_CHANGED)
            baseline = item.original if raw_digest is not None else previous
            if text == baseline.replace("\r\n", "\n"):
                return
            state, version = self.repo.load_state(chat_id)
            if is_input:
                if limit_chat and sum(len(row.original) for row in self.repo.items(chat_id)) - len(previous) + len(text) > self.max_text_chars:
                    raise TextTooLong("Достигнут предел длины диалога: начните новый")
                if item_id in state.person_splits:
                    state.person_splits[item_id] = _move_splits(state.person_splits[item_id], previous, text)
                meta = {key: value for key, value in item.meta.items()
                        if key not in ("page_bounds", "layers", "error", "progress")}
                if item.source == "file":
                    meta["edited"] = True
                updated = replace(item, original=text, sanitized=None, spans=[], notices=[], model_spans=[],
                                  status="queued", meta=meta)
            else:
                settings = self.repo.settings()
                original, restored = item.original, text
                raw_segments = entry.result.raw_segments
                meta = item.meta.copy()
                if raw_digest is not None:
                    if item.source == STUDIO_MANUAL and "received_raw_digest" not in meta:
                        meta["received_raw_digest"] = self._received_raw_digest(chat_id, item.original)
                    original = text
                    result = restore(state, original, settings, raw_marks=True)
                    # Смещения в исходнике относятся к новому тексту даже при сохранении ручной редакции.
                    raw_segments = result.raw_segments
                    manual = meta.get("manual_restoration", meta.get("restored_edited"))
                    if manual and result.text != previous and revision not in ("keep", "replace"):
                        raise ConfirmRevision(previous, result.text)
                    keep = bool(manual and revision == "keep")
                    chosen = entry.result if keep else result
                    restored, segments = chosen.text, chosen.segments
                    meta["manual_restoration"] = keep
                    meta["revised_counts"] = chosen.counters
                else:
                    meta["manual_restoration"] = True
                    segments = retained_segments(previous, restored, entry.result.segments)
                if item.source != "local":
                    sanitize(state, restored, settings, answer=True)
                updated = replace(item, original=original, sanitized=restored, meta=meta | {
                    "restored_edited": True, "unknown": sum(mark.kind == "unknown" for mark in segments),
                    "received_counts": item.meta.get("received_counts", entry.result.counters),
                    "edited_labels": sum(1 for _ in labels.WRAPPED.finditer(restored)),
                    "restored_segments": [asdict(mark) for mark in segments],
                    "raw_segments": [asdict(mark) for mark in raw_segments],
                })
            self.repo.commit_chat(chat_id, state, version, updated_items=[updated])
        if is_input:
            self._submit(self.submit, self.process, chat_id, item_id, user_id)

    @admitted("file")
    def add_file(self, chat_id: str, user_id: str, filename: str, data: bytes, ocr_all: bool = False,
                 *, strict_config: bool = False, batch: str = "", position: int = 0, encoding: str = "", csv_raw: bool = False) -> Item:
        """Файл — в очередь. Его байты живут только в памяти задания; имя нужно лишь для расширения (FR-2.7).
        ocr_all — распознать каждую страницу PDF: выбор пользователя, когда слой текста неполон или нечитаем.
        У PDF до очереди — оценка (страниц, сканов, минут распознавания) в ходе обработки, а текст заведомо длиннее
        предела отклоняется сразу, а не после минут разбора."""
        from cleaner.ingest.extract import ExtractError, detect_kind, estimate_pdf

        self.require_no_transfer(chat_id)
        meta: dict[str, object] = {}
        refused: ExtractError | None = None
        try:
            if self.engines is not None and detect_kind(filename, data) == "pdf":
                estimate = estimate_pdf(data, ocr_all)
                meta = {"progress": estimate.summary(),
                        "estimate": {"pages": estimate.pages, "ocr_pages": estimate.ocr_pages, "minutes": estimate.minutes}}
                estimate.check(self.max_text_chars)
        except ExtractError as exc:
            refused = exc if meta else None     # PDF не открылся — причину скажет само задание, как раньше
        if csv_raw:
            meta["csv_raw"] = True
        if batch:
            meta.update(batch=batch, position=position)
        if strict_config:
            meta["strict_config"] = True
        item = self.repo.add_item(
            chat_id, Item(uuid.uuid4().hex, 0, "input", "", None, source="file", status="queued", meta=meta),
            validate=lambda: self.require_no_transfer(chat_id),
        )
        if refused is not None:
            self._failed(chat_id, item.id, user_id, refused)
        else:
            self._submit(self.file_submit, self.process, chat_id, item.id, user_id, data, filename, ocr_all, encoding)
        return self.repo.item(chat_id, item.id) or item

    def process(
        self, chat_id: str, item_id: str, user_id: str, data: bytes | None = None, filename: str = "", ocr_all: bool = False,
        encoding: str = "",
    ) -> None:
        """Задание: извлечь текст файла, очистить всеми включёнными слоями, записать. Отказ — элемент failed."""
        try:
            item = self.repo.item(chat_id, item_id)
            if item is None:
                return                                  # чат удалили, пока задание ждало очереди
            self.repo.set_item_status(chat_id, item_id, "running")
            if data is not None:
                item = self._extract(chat_id, item, data, filename, ocr_all, encoding)
            self._check_length(item.original)
            layers, ran = self._live_layers(chat_id)
            if isinstance(layers.ner, NerLayer) and len(item.original) >= 10_000:
                def progress(model, done, total):
                    self.repo.set_item_progress(chat_id, item.id, f"{model} {done}/{total}")
                layers = replace(layers, ner=NerLayer(layers.ner.taggers, progress))
            report = self._sanitize_item(chat_id, item, layers, ran)
        except KeyError as exc:
            if self.repo.chat(chat_id) is not None:       # чат на месте: KeyError пришёл из слоя или библиотеки
                self._failed(chat_id, item_id, user_id, exc)
            return
        except Exception as exc:
            self._failed(chat_id, item_id, user_id, exc)
            return
        self.repo.audit("sanitize", user_id, chat_id, **report)
        if report["leaks"]:
            self.repo.audit("leak", user_id, chat_id, count=report["leaks"])

    def _extract(self, chat_id: str, item: Item, data: bytes, filename: str, ocr_all: bool = False, encoding: str = "") -> Item:
        """Текст из файла записывается сразу: если очистка не удастся, его можно очистить заново без файла."""
        from cleaner.ingest.extract import ExtractError, detect_kind

        if self.engines is None:
            raise ExtractError("Разбор файлов не подключён")
        kind = detect_kind(filename, data)
        if item.strict_config and kind != "text":
            raise ExtractError("Для строгой очистки .env нужен текстовый файл")
        # A character occupies up to four bytes. UTF-8 can also have a BOM and up to three unused trailing bytes.
        if kind == "text" and len(data) > 4 * self.max_text_chars + 6:
            raise TextTooLong(f"Файл слишком большой для текста до {self.max_text_chars} знаков")
        extracted = self.engines.extractor().extract(
            filename, data, lambda done, total: self.repo.set_item_progress(chat_id, item.id, f"{done}/{total}"),
            ocr_all=ocr_all, **({"encoding": encoding} if encoding else {}),
            **({"csv_raw": True} if item.meta.get("csv_raw") or item.strict_config else {}),
        )
        # До записи: текст, который всё равно не очистить, не хранится, и повторить нечего (файл не хранится).
        self._check_length(extracted.text)
        if rust is not None:
            meta = rust.extraction_meta(item, extracted, ocr_all)
        else:
            meta: dict[str, object] = {"kind": extracted.kind}
            if extracted.omissions:
                meta["omissions"] = extracted.omissions
            if "batch" in item.meta:
                meta.update(batch=item.meta["batch"], position=item.meta["position"])
            if item.strict_config:
                meta["strict_config"] = True
            if "estimate" in item.meta:
                meta["estimate"] = item.meta["estimate"]        # оценка при загрузке (add_file): её видит и программа
            if extracted.truncated_utf8:
                meta["truncated_utf8"] = True
            if extracted.ambiguous_encoding:
                meta["ambiguous_encoding"] = True
            if extracted.uncached_formulas:
                meta["uncached_formulas"] = extracted.uncached_formulas
            if extracted.formatted_columns:
                meta["formatted_columns"] = list(extracted.formatted_columns)
            if extracted.numeric_conflicts:
                meta["numeric_conflicts"] = list(extracted.numeric_conflicts)
            if extracted.pages:
                meta["pages"] = extracted.pages
            if extracted.page_bounds:
                meta["page_bounds"] = extracted.page_bounds
            if extracted.ocr_pages:
                meta["ocr_pages"] = list(extracted.ocr_pages)
            if extracted.unread_pages:
                meta["unread_pages"] = list(extracted.unread_pages)
            if extracted.failed_pages:
                meta["failed_pages"] = list(extracted.failed_pages)
            if extracted.hidden_sheets:
                meta["hidden_sheets"] = extracted.hidden_sheets      # только число: имена листов — данные пользователя
            if extracted.doubtful_pages:
                meta["doubtful_pages"] = list(extracted.doubtful_pages)
            if extracted.images:
                meta["images"] = extracted.images
            if extracted.omitted_attachments:
                meta["omitted_attachments"] = extracted.omitted_attachments
            if ocr_all:
                meta["ocr_all"] = True
        self.repo.set_item_original(chat_id, item.id, extracted.text, meta)
        return replace(item, original=extracted.text, meta=meta)

    def _sanitize_item(self, chat_id: str, item: Item, layers: Layers, ran: list[str]) -> dict[str, object]:
        report: dict[str, object] = {}
        cache: tuple[Span, ...] | None = None

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            nonlocal cache
            # Модели — один раз: при повторе на свежем состоянии (StaleState) их находки берутся из первого прогона.
            result = sanitize(
                state, item.original, settings, layers if cache is None else Layers(cached=cache),
                strict_config=item.strict_config, item_id=item.id,
            )
            cache = tuple(result.model_spans)
            report.clear()
            if rust is not None:
                report.update(rust.sanitize_report(result, state.entities, item, ran))
            else:
                report.update(
                    replaced=dict(Counter(state.entities[s.entity_id].type.value for s in result.spans)),
                    notices=len(result.notices), leaks=len(result.leaks),
                    blocked=len(result.blocked) + len(result.blocked_surrogates),
                    source=item.source, layers=ran,
                )
                if item.meta.get("kind"):
                    report["kind"] = item.meta["kind"]
            done = replace(
                item, sanitized=result.sanitized, spans=_spans(result), notices=_notices(result.notices), status="done",
                meta={k: v for k, v in item.meta.items() if k not in ("error", "progress")} | {"layers": ran} | _patterns(settings),
                model_spans=_model_spans(result),
            )
            return [], [done]

        self._apply(chat_id, work)
        return report

    def _failed(self, chat_id: str, item_id: str, user_id: str, exc: Exception) -> None:
        """Причина для пользователя — только из своих исключений: в чужих может оказаться его текст (SEC-11)."""
        from cleaner.ingest.extract import ExtractError

        if isinstance(exc, (ExtractError, DetectorError, TextTooLong)):
            reason = str(exc)
        elif isinstance(exc, StaleState):
            reason = _BUSY
        else:
            reason = _INTERNAL
        log.error("обработка текста: %s", type(exc).__name__)
        try:
            self.repo.set_item_status(chat_id, item_id, "failed", reason)
        except KeyError:
            return
        self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="process")

    @admitted("text")
    def retry(self, chat_id: str, user_id: str, item_id: str) -> None:
        """Очистить заново всеми включёнными слоями: после отказа, перезапуска или включения слоя."""
        item = self.repo.item(chat_id, item_id)
        if item is None or item.kind != "input":
            raise KeyError(item_id)
        if item.status in ("queued", "running"):
            raise EditRefused(_IN_PROGRESS)
        if not item.original:
            raise EditRefused("текст файла не был извлечён, а сам файл не хранится: загрузите его ещё раз")
        if not self.repo.queue_item(chat_id, item_id):        # второе нажатие успело прочесть «готово» (m-10)
            raise EditRefused(_IN_PROGRESS)
        self._submit(self.submit, self.process, chat_id, item_id, user_id)

    # --- проверка остаточного риска (FR-9.3) ------------------------------------------

    @admitted("text")
    def resume_previous(self, chat_id: str, user_id: str, item_id: str) -> None:
        def work(state, items, settings):
            item = next((row for row in items if row.id == item_id), None)
            if not item or item.status != "failed" or item.sanitized is None or not item.meta.get("retry_cancelled"):
                raise EditRefused(_CHANGED)
            layers, _ = _cached_layers(item, self._enabled(chat_id))
            result = sanitize(state, item.original, settings, layers, strict_config=item.strict_config, item_id=item_id)
            if result.leaks or result.blocked or result.blocked_surrogates or result.sanitized != item.sanitized:
                raise EditRefused("Правила изменились. Очистите текст заново.")
            meta = {k: v for k, v in item.meta.items() if k not in ("error", "retry_cancelled", "pattern_digest")} | _patterns(settings)
            return [], [replace(item, status="done", meta=meta, spans=_spans(result), notices=_notices(result.notices))]

        with self.repo.lock:
            self._apply(chat_id, work)
        self.repo.audit("sanitize", user_id, chat_id, resumed=True)

    @admitted("risk")
    def check_risk(self, chat_id: str, user_id: str, item_id: str) -> None:
        item = self.repo.item(chat_id, item_id)
        if item is None or item.kind != "input":
            raise KeyError(item_id)
        if item.status != "done":
            raise EditRefused("текст ещё не очищен")
        if self.engines is None:
            raise EditRefused("локальная модель не подключена")
        job = self.repo.queue_risk(chat_id, item_id, _RISK_IDLE)       # одним UPDATE (m-10)
        if job is None:
            raise EditRefused("проверка уже идёт")
        self._submit(self.submit, self.run_risk, chat_id, item_id, user_id, job)

    def run_risk(self, chat_id: str, item_id: str, user_id: str, job: str) -> None:
        """Задание: только очищенный текст и только локальной модели (FR-9.5).

        Сначала проверка переходит в работу, потом читается текст: если его изменят после этого, догадки
        не запишутся (set_item_risk), а не окажутся у нового текста. Каждый переход сверяет задание job:
        смена текста стирает его, и конец прежней проверки — догадки или отказ — не ложится на новую."""
        try:
            if not self.repo.set_item_risk_status(chat_id, item_id, job, "running", ("queued",)):
                return                                    # проверку отменила смена текста или чат удалён
            item = self.repo.item(chat_id, item_id)
            if item is None:
                return
            guesses = self.engines.risk()(item.sanitized or "")
            stored = self.repo.set_item_risk(chat_id, item_id, job, item.sanitized, risk.to_dict(guesses))
        except Exception as exc:
            if isinstance(exc, KeyError) and self.repo.chat(chat_id) is None:
                return                                    # чат удалили, пока шла проверка
            log.error("проверка риска: %s", type(exc).__name__)
            self.repo.set_item_risk_status(chat_id, item_id, job, "failed", ("running",))
            self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="risk")
            return
        if stored:
            self.repo.audit("risk_check", user_id, chat_id, guesses=len(guesses))

    # --- отметка «проверено пользователем» (аудит интерфейса 21.10.2026) ---------------------

    def mark_reviewed(self, chat_id: str, user_id: str, item_id: str, digest: str) -> None:
        """Пользователь отметил очищенный текст проверенным. digest — отпечаток показанного ему текста: изменённый
        после показа текст не отмечается. Подсказка маршрута в чате, а не разрешение: копирование и отправку она не
        открывает и не закрывает. Снимается при смене очищенного текста (commit_chat)."""
        item = self.repo.item(chat_id, item_id)
        if item is None or item.kind != "input":
            raise KeyError(item_id)
        if not self.repo.mark_reviewed(chat_id, item_id, digest):
            raise EditRefused("Текст изменился после показа или ещё не очищен: проверьте его ещё раз")
        self.repo.audit("reviewed", user_id, chat_id, seq=item.seq)

    # --- ответы модели и вид чата ----------------------------------------------------

    def _manual_snapshot(self, chat_id: str, receipt: str) -> list:
        try:
            if not receipt or len(receipt) > 384:
                raise ValueError
            raw, _ = crypto.open_receipt(self.repo.chat_secret(chat_id), receipt, f"manual:{chat_id}")
            data = json.loads(raw)
            if len(data) not in (2, 3):
                raise ValueError
            return data
        except (ValueError, crypto.CryptoError):
            raise EditRefused("Не удалось определить состав ручного запроса: откройте перенос заново") from None

    def manual_snapshot(self, chat_id: str, receipt: str) -> tuple[str, int]:
        turn, count, *_ = self._manual_snapshot(chat_id, receipt)
        return turn, count

    def remember_card(self, chat_id: str, item_id: str, digest: str) -> str:
        with self.current_view(chat_id, item_id) as current:
            view = current.items
            if not view or not isinstance(view[0], InputView) or not view[0].deliverable:
                raise EditRefused(_CHANGED)
            item = view[0].item
            if hashlib.sha256((item.sanitized or "").encode()).hexdigest() != digest:
                raise EditRefused(_CHANGED)
            self.repo.remember_request(chat_id, {item.seq: item.sanitized})
            payload = json.dumps([manual_turn(self.repo.items(chat_id)), len(item.spans)]).encode()
            return crypto.seal_receipt(self.repo.chat_secret(chat_id), payload, f"manual:{chat_id}")

    def remember_manual_request(self, chat_id: str, receipt: str) -> None:
        with self.repo.lock:
            _, _, *digest = self._manual_snapshot(chat_id, receipt)
            if not digest:
                return
            try:
                preview = self.manual(chat_id, self.repo.excluded_seqs(chat_id))
            except EditRefused:
                return
            if preview.manual_receipt and preview.outgoing.context.digest() == digest[0]:
                self.repo.remember_request(chat_id, preview.elements)

    @admitted("restore")
    def add_answer(self, chat_id: str, user_id: str, text: str, manual_receipt: str = "", *,
                   remembered_receipt: str = "") -> Item:
        self._check_length(text)
        counters: dict[str, int | str] = {}
        receipt = manual_receipt or remembered_receipt
        snapshot = self.manual_snapshot(chat_id, receipt) if receipt else None

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            # Модель вставленного ответа неизвестна: в отчёте «Сохранность меток» — строка «модель не указана».
            if snapshot is not None and snapshot[0] == manual_turn(items):
                in_request = snapshot[1]
            elif manual_receipt:
                raise EditRefused("В чат уже добавлен ответ после этого переноса: откройте перенос заново")
            else:
                in_request = _in_request(items, frozenset(item.seq for item in items if item.excluded))[-1]
            counters.update(
                restore(state, text, settings).counters, in_request=in_request, label_style=state.label_style,
            )
            sanitize(state, text, settings, answer=True)
            return [Item(uuid.uuid4().hex, 0, "answer", text, None, source="pasted_answer",
                         meta={"in_request": in_request})], []

        [item] = self._apply(chat_id, work)
        self.repo.audit("restore", user_id, chat_id, **counters)
        return item

    def _received_raw_digest(self, chat_id: str, text: str) -> str:
        # После правки ответа повтор исходного переноса по-прежнему узнаётся по присланному тогда тексту.
        return self.repo.manual_digest(chat_id, hashlib.sha256(b"received-answer\0" + text.encode()).hexdigest())

    def _same_transfer_answer(self, chat_id: str, item: Item, text: str) -> bool:
        if item.source != STUDIO_MANUAL:
            return False
        digest = item.meta.get("received_raw_digest")
        return digest == self._received_raw_digest(chat_id, text) if digest else item.original == text

    @admitted("restore")
    def restore_transfer(self, chat_id: str, user_id: str, transfer_id: str | None, text: str) -> Item:
        """Restore using the copied request's snapshot or the current dialogue's replacement table."""
        self._check_length(text)
        stale = "Этот перенос уже завершён или отменён"
        snapshot = None
        replacement_count = 0
        if transfer_id is not None:
            with self.repo.lock:
                existing = self.repo.item(chat_id, transfer_id)
                if existing is not None:
                    if self._same_transfer_answer(chat_id, existing, text):
                        return existing
                    raise EditRefused(stale)
                transfer = self.repo.manual_transfer(chat_id)
                if transfer is None or transfer["id"] != transfer_id:
                    raise EditRefused(stale)
                snapshot = self.repo.manual_transfer_state(chat_id, transfer)
                replacement_count = transfer["replacement_count"]
        item_id = transfer_id or uuid.uuid4().hex
        counters = {}

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            used_state = snapshot if snapshot is not None else state
            in_request = replacement_count if snapshot is not None else _in_request(
                items, frozenset(item.seq for item in items if item.excluded)
            )[-1]
            result = restore(used_state, text, settings, raw_marks=True)
            counters.update(result.counters, in_request=in_request, label_style=used_state.label_style)
            sanitize(state, text, settings, answer=True)
            return [Item(item_id, 0, "answer", text, result.text, source=STUDIO_MANUAL,
                         meta={"in_request": in_request, "received_counts": result.counters,
                               "unknown": sum(segment.kind == "unknown" for segment in result.segments),
                               "restored_segments": [asdict(mark) for mark in result.segments],
                               "raw_segments": [asdict(mark) for mark in result.raw_segments]})], []

        def consume() -> None:
            if not self.repo.consume_manual_transfer(chat_id, item_id):
                raise EditRefused(stale)

        # Consumption and answer insertion share the same transaction, including retries on a changed version.
        try:
            [item] = self._apply(chat_id, work, validate=consume if transfer_id is not None else None)
        except EditRefused:
            if transfer_id is not None:
                existing = self.repo.item(chat_id, transfer_id)
                if existing is not None and self._same_transfer_answer(chat_id, existing, text):
                    return existing
            raise
        self.repo.audit("restore", user_id, chat_id, **counters)
        return item

    def _view_leak_check(self, text: str, state: ChatState, settings: Settings, inputs: bytes) -> list[Leak]:
        """Проверка утечек для вида чата. Вид строится при каждой загрузке страниц чата, проверки и таблицы замен, а
        проверка линейна по тексту: пять текстов по 100 000 знаков — 0,45 с на загрузку, почти вся её цена. Итог
        зависит только от текста, состояния чата и настроек и запоминается по отпечатку всех троих (inputs — двух
        последних, от view); любое их изменение — другой ключ, и проверка идёт заново. В памяти процесса, давние
        вытесняются (_VIEW_RESULTS, _VIEW_FOUND); в итогах места и id сущностей, текстов нет."""
        key = inputs + hashlib.sha256(text.encode("utf-8")).digest()
        with self._view_leaks_lock:
            found = self._view_leaks.get(key)
            if found is not None:
                self._view_leaks.move_to_end(key)
                return list(found)
        found = tuple(leakcheck.check(text, state, settings))
        if len(found) > _VIEW_FOUND:
            return list(found)                  # не запоминается: вытеснил бы все остальные итоги
        with self._view_leaks_lock:
            # Тот же ключ мог успеть записать параллельный запрос: его находки не считаются дважды.
            self._view_found += len(found) - len(self._view_leaks.pop(key, ()))
            self._view_leaks[key] = found
            while len(self._view_leaks) > _VIEW_RESULTS or self._view_found > _VIEW_FOUND:
                self._view_found -= len(self._view_leaks.popitem(last=False)[1])
        return list(found)

    def _stale(self, item: Item, state: ChatState, settings: Settings, inputs: bytes) -> bool:
        if state.cache_lease is not None and not state.cache_lease.active:
            raise KeyError(state.chat_id)
        layers, _ = _cached_layers(item, self._enabled(state.chat_id))
        key = hashlib.sha256(inputs + pickle.dumps((
            item.id, item.original, item.sanitized, item.strict_config, layers.cached,
        ))).digest()
        with self._view_leaks_lock:
            if key in self._view_stale:
                self._view_stale.move_to_end(key)
                return self._view_stale[key]
        try:
            checked = sanitize(copy.deepcopy(state), item.original, settings, layers,
                               strict_config=item.strict_config, item_id=item.id)
        except (DetectorError, ValueError):
            return True
        stale = checked.sanitized != item.sanitized or bool(checked.blocked or checked.blocked_surrogates)
        with self._view_leaks_lock:
            self._view_stale[key] = stale
            if len(self._view_stale) > _VIEW_RESULTS:
                self._view_stale.popitem(last=False)
        return stale

    @contextmanager
    def current_view(self, chat_id: str, item_id: str | None = None):
        """Пересчёт вне замка. Перед действием сверяем состояние и содержимое под замком."""
        with self.repo.lock:
            version, enabled = self.repo.chat_version(chat_id), self._enabled(chat_id)
        view = self.view(chat_id, item_id)
        with self.repo.lock:
            rows = self.repo.items(chat_id) if item_id is None else [self.repo.item(chat_id, item_id)]
            if (version != self.repo.chat_version(chat_id) or enabled != self._enabled(chat_id)
                    or view.settings != self.repo.settings() or [v.item for v in view.items] != [r for r in rows if r]):
                raise EditRefused(_CHANGED)
            yield view

    def view(self, chat_id: str, item_id: str | None = None) -> ChatView:
        """item_id — вид одного входного текста (экраны проверки и выгрузки): проверка утечек других текстов и
        восстановление ответов им не нужны, а после нового текста состояние другое, и запомненные итоги не годятся."""
        state, _ = self.repo.load_state(chat_id)
        settings = self.repo.settings()
        # Отпечаток состояния — его запись в базе (полнота записи проверяется тестом кодека), настроек — pickle:
        # точная запись любых полей, и новых тоже (repr, например, обрезает длинное выражение re.Pattern).
        inputs = hashlib.sha256(state_to_json(state)).digest() + hashlib.sha256(pickle.dumps(settings)).digest()
        views: list[InputView | AnswerView] = []
        restore_answer = None

        def reconstruct(text: str) -> RestoreResult:
            nonlocal restore_answer
            if restore_answer is None:
                restore_answer = restore_answers(state, settings, raw_marks=True)
            return restore_answer(text)

        if item_id is None:
            items = self.repo.items(chat_id)
        else:
            item = self.repo.item(chat_id, item_id)
            if item is not None and item.kind == "answer" and "in_request" not in item.meta:
                items = [previous for previous in self.repo.items(chat_id) if previous.seq <= item.seq]
            else:
                items = [item] if item is not None else []
        for item, in_request in zip(items, _in_request(items)):
            if item_id is not None and item.id != item_id:
                continue
            if item.kind == "input":
                if item.status != "done":
                    views.append(InputView(item, [], []))
                    continue
                leaks = self._view_leak_check(item.sanitized or "", state, settings, inputs)
                # По сохранённым данным элемента и нынешним политикам: тип сущности фрагмента, типы находок, скрытых в нём
                # под другой меткой, и сущности вставленных замен (FR-4.2).
                policies = settings.policies
                if rust is not None:
                    def rescan():
                        hits = surrogates.Finder(state, loose=True).finditer(item.original)
                        return _notices(pasted_notices(state, settings, hits))

                    denied = {kind for kind, policy in policies.items() if policy is Policy.BLOCK}
                    blocked = rust.blocked_input(item, state.entities, denied, EntityType, rescan)
                else:
                    blocked = [
                        span for span in item.spans
                        if span["entity_id"] in state.entities
                        and _blocks(policies, (state.entities[span["entity_id"]].type, *span.get("held", ())))
                    ]
                    if Policy.BLOCK in policies.values() and any(
                        notice["code"] in ("surrogate_in_input", "surrogate_private_ip") for notice in item.notices
                    ):
                        hits = surrogates.Finder(state, loose=True).finditer(item.original)
                        blocked.extend(notice for notice in _notices(pasted_notices(state, settings, hits))
                                       if _blocks(policies, notice.get("held", ())))
                stale = False
                if item.meta.get("pattern_digest") != _patterns(settings).get("pattern_digest"):
                    stale = self._stale(item, state, settings, inputs)
                views.append(InputView(item, leaks, blocked, stale))
            elif item.source == STUDIO_MANUAL or item.meta.get("restored_edited"):
                # Studio stores the snapshot-restored answer and any subsequent user revision here.
                counts = item.meta.get("revised_counts", item.meta.get("received_counts", {}))
                counters = {**counts, "in_request": item.meta.get("in_request", in_request),
                            "unknown": item.meta.get("unknown", 0)}
                text = item.sanitized or ""
                if item.source != "local" and "restored_segments" not in item.meta:
                    reconstructed = reconstruct(item.original)
                    segments = retained_segments(reconstructed.text, text, reconstructed.segments)
                    raw_segments = reconstructed.raw_segments
                else:
                    segments = [Segment(**mark) for mark in item.meta.get("restored_segments", ())]
                    raw_segments = [Segment(**mark) for mark in item.meta.get("raw_segments", ())]
                views.append(AnswerView(item, RestoreResult(text, segments, counters, raw_segments)))
            elif item.source == "local":
                # Локальная модель видела оригиналы: в её ответе нет замен, и «восстанавливать» в нём нечего —
                # настоящий адрес в выданной подсети иначе приняли бы за выведенный (FR-7.6).
                views.append(AnswerView(item, RestoreResult(item.original, [], {})))
            else:
                result = reconstruct(item.original)
                result.counters["in_request"] = item.meta.get("in_request", in_request)
                views.append(AnswerView(item, result))
        return ChatView(state, settings, views)

    # --- облачная модель (FR-8) и локальная вместо облачной (FR-9.4) --------------------------

    def _connection(self, chat_id: str) -> tuple[Provider, str]:
        provider_id, model = self.repo.chat_provider(chat_id)
        provider = self.repo.provider(provider_id) if provider_id else None
        if provider is None:
            raise SendRefused("Выберите подключение и модель для этого чата")
        if not provider.enabled:
            raise SendRefused(f"Подключение «{provider.name}» выключено администратором")
        if model not in provider.models:
            raise SendRefused("Этой модели больше нет в подключении: выберите модель заново")
        return provider, model

    def set_provider(self, chat_id: str, provider_id: str | None, model: str) -> None:
        """FR-8.3: подключение и модель чата; None — ручной режим."""
        if provider_id is not None:
            provider = self.repo.provider(provider_id)
            if provider is None or not provider.enabled or model not in provider.models:
                raise SendRefused("Такого подключения или модели нет")
        self.repo.set_chat_provider(chat_id, provider_id, model if provider_id else "")

    def _turns(
        self, chat_id: str, items: list[Item], exclude: frozenset[int] = frozenset(),
    ) -> tuple[list[Turn], list[int], list[tuple[int, str]], list[tuple[int, str, int]]]:
        """Ходы запроса из элементов чата, номера их элементов, то, что в запрос не войдёт, с причиной, и элементы,
        которые пользователь может включить или исключить. exclude — номера исключённых им: в ходы они не входят."""
        on = self._enabled(chat_id)
        turns, seqs, skipped, candidates = [], [], [], []
        if rust is not None:
            return rust.cloud_turns(items, exclude, on, Turn, Span, EntityType, SendRefused)
        for item in items:
            if item.kind == "input":
                if item.status in ("queued", "running") and item.seq not in exclude:
                    raise SendRefused(f"Текст {item.seq} ещё обрабатывается: дождитесь очистки")
                if item.status != "done":
                    skipped.append((item.seq, "текст не очищен"))
                    continue
                layers, _ = _cached_layers(item, on)
                role = "system" if item.source == "instruction" else "user"
                turns.append(Turn(role, item.original, layers.cached or (), strict_config=item.strict_config,
                                  item_id=item.id))
            elif item.source == "local":
                skipped.append((item.seq, "ответ локальной модели: в нём оригиналы"))
                continue
            elif item.meta.get("aborted"):
                # Ответ, оборванный ошибкой провайдера, — не ход диалога: иначе повторить вопрос нельзя (FR-8.9).
                skipped.append((item.seq, "ответ оборван ошибкой провайдера"))
                continue
            elif item.status in ("done", "partial") and item.original:
                edited = item.meta.get("restored_edited")
                turns.append(Turn("assistant", (item.sanitized or "") if edited else item.original,
                                  user_supplied=bool(edited or item.source in ("pasted_answer", STUDIO_MANUAL))))
            else:
                skipped.append((item.seq, "ответа нет"))
                continue
            candidates.append((item.seq, turns[-1].role, len(turns[-1].text)))
            if item.seq in exclude:
                turns.pop()
                continue
            seqs.append(item.seq)
        return turns, seqs, skipped, candidates

    def _build(
        self, chat_id: str, state: ChatState, items: list[Item], settings: Settings, provider: Provider | None, model: str,
        exclude: frozenset[int] = frozenset(),
    ) -> Preview:
        """Запрос из элементов чата без исключённых пользователем (exclude). Отпечаток OutgoingContext покрывает все
        тексты, поэтому другой состав — другой отпечаток. Состав, который не собрать (последним остался не вопрос), —
        Preview без запроса: на странице остаётся выбор, чтобы его поправить; без исключений — отказ, как прежде."""
        turns, seqs, skipped, candidates = self._turns(chat_id, items, exclude)
        excluded = sorted(exclude & {seq for seq, _, _ in candidates})
        try:
            outgoing = build_outgoing(state, turns, settings, provider.id if provider else "", model)
        except DetectorError as exc:
            raise SendRefused(str(exc)) from None
        except NotSendable as exc:
            if not excluded:
                raise SendRefused(str(exc)) from None
            refused = "Последним в запросе должен быть вопрос: включите в запрос последний текст"
            return Preview(None, provider, sorted(skipped), candidates, excluded, refused)
        if provider is not None:
            outgoing.context = replace(outgoing.context, connection_binding=provider.binding())
        skipped += [(seqs[number], "ответ до первого вопроса") for number in outgoing.skipped]
        return Preview(outgoing, provider, sorted(skipped), candidates, excluded,
                       in_request=_in_request(items, exclude, {seqs[n]: v for n, v in outgoing.counts.items()})[-1],
                   elements={seqs[number]: text for number, text in outgoing.elements.items()})

    def outgoing(self, chat_id: str, exclude: frozenset[int] = frozenset()) -> Preview:
        """Экран подтверждения: запрос, как он уйдёт сейчас. Состояние чата не записывается."""
        provider, model = self._connection(chat_id)
        state, _ = self.repo.load_state(chat_id)
        return self._build(chat_id, state, self.repo.items(chat_id), self.repo.settings(), provider, model, exclude)

    def manual(self, chat_id: str, exclude: frozenset[int] = frozenset()) -> Preview:
        """Перенос вручную (сценарий 5.1): тот же запрос, что ушёл бы по API, — та же сборка и проверка утечек (SEC-2), —
        но без подключения; provider_id и model в OutgoingContext пусты (они нужны только отпечатку). Страница по GET
        состояние не пишет: запись подняла бы версию чата — гас бы снимок отмены последней правки, а открытый
        предпросмотр правки отказывал бы «чат изменился», хотя пользователь лишь смотрел. Если сборка выдала бы
        значениям новые замены (словарь, пополненный после очистки), — stale: метки такого текста не восстановились бы
        во вставленном ответе, и копировать его нельзя, пока тексты чата не очищены заново. В журнал — ничего: скопирован
        ли текст, серверу неизвестно."""
        state, _ = self.repo.load_state(chat_id)
        before = state_to_json(state)
        items = self.repo.items(chat_id)
        preview = self._build(chat_id, state, items, self.repo.settings(), None, "", exclude)
        preview.stale = state_to_json(state) != before
        if preview.outgoing and preview.outgoing.sendable and not preview.stale:
            payload = json.dumps([manual_turn(items), preview.in_request, preview.outgoing.context.digest()]).encode()
            preview.manual_receipt = crypto.seal_receipt(self.repo.chat_secret(chat_id), payload, f"manual:{chat_id}")
        return preview

    def request_changes(self, chat_id: str, preview: Preview) -> list[tuple[int, str, str, str]] | None:
        if preview.outgoing is None or not preview.outgoing.sendable or preview.stale:
            return None
        previous = self.repo.last_request(chat_id)
        if previous is None:
            return None
        current = preview.elements
        if rust is not None:
            return rust.request_changes(previous, current)
        result = []
        for seq in sorted(previous.keys() | current.keys()):
            if seq not in previous:
                result.append((seq, "added", "", current[seq]))
            elif seq not in current:
                result.append((seq, "removed", previous[seq], ""))
            elif previous[seq] != current[seq]:
                result.append((seq, "changed", previous[seq], current[seq]))
        return result

    def _require_active_sender(self, user_id: str) -> None:
        user = self.repo.user(user_id)
        if not user or user.disabled or (
            user.auth_source == "studio" and not self.repo.studio_key_enabled(user_id, self.studio_issuer)
        ):
            raise SendRefused("Доступ к отправке отозван")

    def _queued_cloud_guard(self, user_id: str, provider: Provider, model: str, settings: Settings,
                            current: Callable[[], tuple[Provider, str]]) -> Callable[[], None]:
        binding = provider.binding()
        policies = dict(settings.policies)

        def validate() -> None:
            try:
                self._require_active_sender(user_id)
                active, active_model = current()
            except SendRefused:
                raise SendRefused("Подключение изменилось: проверьте запрос ещё раз") from None
            if active.binding() != binding or active_model != model or self.repo.policies() != policies:
                raise SendRefused("Подключение или политика типов изменились: проверьте запрос ещё раз")

        return validate

    @admitted("send")
    def send(self, chat_id: str, user_id: str, digest: str, exclude: frozenset[int] = frozenset()) -> Item:
        """FR-8.4: запрос собирается заново и уходит, только если он совпал с показанным на экране подтверждения.
        exclude — исключённые пользователем элементы, как на экране: с другим составом отпечаток не совпадёт."""
        self.require_no_transfer(chat_id)
        provider, model = self._connection(chat_id)
        item_id = uuid.uuid4().hex
        built = {}
        in_request = excluded = 0

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            nonlocal in_request, excluded
            if any(i.kind == "answer" and i.source == "api" and i.status in ("queued", "running") for i in items):
                # Двойное нажатие прошло бы проверку отпечатка: идущий ответ в запрос не входит (оплаченный дубль).
                raise SendRefused("Предыдущий ответ облака ещё идёт: дождитесь его или остановите")
            preview = self._build(chat_id, state, items, settings, provider, model, exclude)
            if preview.outgoing is None:
                raise SendRefused(preview.refused)
            outgoing = preview.outgoing
            if outgoing.context.digest() != digest:
                raise SendRefused("Запрос изменился после показа: проверьте его ещё раз")
            if not outgoing.sendable:
                raise SendRefused("В запросе найден оригинал или фрагмент запрещённого типа: отправка заблокирована")
            built["context"] = outgoing.context
            built["elements"] = preview.elements
            built["validate"] = self._queued_cloud_guard(user_id, provider, model, settings, lambda: self._connection(chat_id))
            in_request, excluded = preview.in_request, len(preview.excluded)
            # Число — то, что ушло: вид чата пересчитать его не может, исключённые элементы запрос не хранит (FR-7.5).
            meta = {"provider": provider.name, "model": model, "in_request": in_request, "included": sorted(preview.elements)}
            status = "queued" if self.budget is not None else "running"
            return [Item(item_id, 0, "answer", "", None, source="api", status=status, meta=meta)], []

        self.live.start(item_id)
        try:
            [item] = self._apply(chat_id, work, validate=lambda: self.require_no_transfer(chat_id))
        except BaseException:
            self.live.finish(item_id)
            raise
        context = built["context"]
        sent = {
            "provider": provider.id, "model": model, "messages": len(context.messages),
            "chars": sum(len(text) for text in context.texts()), "excluded": excluded,
        }
        self._submit(self.send_submit, self.run_send, chat_id, item.id, user_id, context, link(provider), in_request,
                     None, sent, built["validate"], built["elements"])
        return item

    def run_send(
        self, chat_id: str, item_id: str, user_id: str, context: OutgoingContext | LocalContext, connection: cloud.Connection | None,
        in_request: int,
        get_local_client: Callable[[], Any] | None = None, sent: dict | None = None,
        validate_cloud: Callable[[], None] | None = None,
        elements: dict[int, str] | None = None,
    ) -> None:
        """Задание: поток ответа — в память для страницы, по окончании — в элемент чата. Обрыв сохраняет полученное.
        in_request — «замен в запросе» (FR-7.5) на момент отправки: для журнала, вместе со счётчиками восстановления.
        sent — поля события cloud_send (local_answer — у локальной модели): оно пишется здесь, когда запрос уходит, а не
        при постановке в очередь — снятая с очереди отправка модели не достигла."""
        live = self.live.start(item_id)
        outcome: dict = {}
        error, aborted = "", False
        state, settings = None, None

        def before_send() -> None:
            with self.repo.lock:
                if validate_cloud is not None:
                    validate_cloud()
                if live.cancel.is_set():
                    raise SendRefused(live.reason or _STOPPED)
                if sent is not None:
                    self.repo.audit("cloud_send", user_id, chat_id, **sent)

        def on_open(close) -> None:
            live.on_open(close)
            if elements is not None:
                self.repo.remember_request(chat_id, elements)

        try:
            if self.budget is not None and self.repo.item_status(chat_id, item_id) == "queued":
                self.repo.set_item_status(chat_id, item_id, "running")
            state, _ = self.repo.load_state(chat_id)
            settings = self.repo.settings()
            if get_local_client is None:
                stream = self.cloud_send(
                    context, connection, state, settings, cancel=live.cancel, outcome=outcome, on_open=on_open,
                    before_send=before_send,
                )
            else:
                messages = [{"role": m.role, "content": m.text} for m in context.messages]
                with self.repo.lock:
                    if live.cancel.is_set():
                        raise SendRefused(live.reason or _STOPPED)
                    local_client = get_local_client()
                    if sent is not None:
                        self.repo.audit("local_answer", user_id, chat_id, **sent)
                stream = local_client.answer_stream(messages, max_tokens=LOCAL_ANSWER_TOKENS, cancel=live.cancel,
                                                    outcome=outcome, on_open=live.on_open)
            for piece in stream:
                available = max(0, self.max_text_chars - live.size())
                live.append(piece[:available])
                if len(piece) > available:
                    live.stop(f"Ответ длиннее {self.max_text_chars} знаков: дальше он не читается")
                    break
            if live.cancel.is_set():
                error = live.reason or _STOPPED
            elif outcome.get("incomplete"):
                error, aborted = outcome["incomplete"], True
            elif not live.text().strip():
                error, aborted = "Провайдер не вернул текст ответа", True
            elif outcome.get("truncated"):
                aborted = bool(connection and connection.protocol == "responses")
                error = "Ответ обрезан пределом длины, заданным в подключении"
        except cloud.LeakDetected as exc:
            error = "В исходящем тексте найден оригинал: запрос не отправлен"
            self.repo.audit("leak", user_id, chat_id, count=exc.count, stage="send")
        except SendRefused as exc:
            error = str(exc)
            if not live.cancel.is_set():
                self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="send")
        except (ProviderError, CompletionError) as exc:
            error, aborted = str(exc), True
            self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="send", status=getattr(exc, "status", None))
        except Exception as exc:
            if isinstance(exc, KeyError) and self.repo.chat(chat_id) is None:
                self.live.finish(item_id)
                return                                    # чат удалили, пока шёл ответ
            log.error("отправка: %s", type(exc).__name__)
            error = _SEND_INTERNAL
            self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="send")
        text = live.text()
        status = "done" if not error else "partial" if text else "failed"
        try:
            item = self.repo.item(chat_id, item_id)
            if item is not None:
                meta = {key: value for key, value in item.meta.items() if key not in ("error", "aborted")}
                meta |= ({"error": error} if error else {}) | ({"aborted": True} if aborted and text else {})
                self.repo.finish_answer(chat_id, item_id, text, status, meta)
        except KeyError:
            pass                                          # чат удалили
        finally:
            self.live.finish(item_id)
        if live.cancel.is_set() and (live.reason or _STOPPED) == _STOPPED:
            self.repo.audit("job_cancelled", user_id, chat_id, item_id=item_id)
        if text and state is not None and get_local_client is None:
            # Подключение, модель и вид метки — для отчёта «Сохранность меток» (/settings/labels): только
            # идентификатор подключения и имя модели из настроек, данных пользователя в них нет (FR-11.2).
            self.repo.audit(
                "restore", user_id, chat_id, **restore(state, text, settings).counters, in_request=in_request,
                provider=(sent or {}).get("provider"), model=(sent or {}).get("model"), label_style=state.label_style,
            )

    def stop(self, chat_id: str, item_id: str) -> None:
        """FR-8.6: остановить потоковый ответ и сохранить полученную часть."""
        with self.repo.lock:
            item = self.repo.item(chat_id, item_id)
            if item is None or item.kind != "answer" or item.source not in ("api", "local"):
                raise KeyError(item_id)
            live = self.live.get(item_id)
            if live is None:
                if local_pending((item,)):
                    raise SendRefused("Локальный ответ без потока нельзя остановить через этот запрос")
                raise KeyError(item_id)
        pool = getattr(self.send_submit, "__self__", None)
        if hasattr(pool, "cancel_item") and pool.cancel_item(chat_id, item_id):
            return
        live.stop(_STOPPED)

    def stop_chat(self, chat_id: str, answers: list[str] | None = None) -> None:
        """Соединения закрываем без блокировки БД. При удалении берём номера до каскадного DELETE."""
        for item_id in self.repo.running_answers(chat_id) if answers is None else answers:
            if live := self.live.get(item_id):
                live.stop("Чат удалён")

    def delete_chat(self, chat_id: str, user_id: str, via: str | None = None, gold: bool = True, *,
                    shown: str | None = None, cleanup_digest: str | None = None) -> None:
        """FR-1.4: удаление строк и проверка прав под замком, остановка потоков и усечение WAL после него.
        via — откуда удалён (api), для журнала. gold — удалить и примеры эталона из этого чата (по умолчанию): без него
        они остаются в наборе под общим ключом, и удаляет их администратор."""
        with self.repo.lock:
            chat = self.repo.chat(chat_id)
            if chat is None:
                return
            if (via != "user_deleted" and chat.user_id != user_id
                    or cleanup_digest is not None and self.repo.studio_manual_owner(chat_id, cleanup_digest) != user_id):
                raise KeyError(chat_id)
            answers = self.repo.running_answers(chat_id)
            count = self.repo.remove_chat_rows(chat_id, gold=gold, shown=shown)
        self.stop_chat(chat_id, answers)
        for submit in (self.submit, self.file_submit, self.send_submit):
            pool = getattr(submit, "__self__", None)
            if hasattr(pool, "cancel_chat"):
                pool.cancel_chat(chat_id)
        wal = "truncated"
        try:
            wal = self.repo.finish_deletion(chat_id, count)
        except CheckpointBusy as exc:
            count = exc.gold_count
            # Удаление состоялось; копии страниц в журнале WAL сотрёт следующая контрольная точка — администратору в журнал.
            log.error("удаление чата: %s", type(exc).__name__)
            self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="delete")
        details = ({"via": via} if via else {}) | ({"gold" if gold else "gold_kept": count} if count else {})
        if wal == "deferred":               # журнал WAL усечётся, когда закроется идущая оценка влияния настроек
            details["wal"] = wal
        self.repo.audit("chat_deleted", user_id, chat_id, **details)

    def check_provider(self, provider: Provider, model: str) -> str:
        """FR-8.2: проверочный запрос без данных пользователя. ProviderError — отказ провайдера."""
        context = probe_context(provider.id, model)
        return "".join(self.cloud_send(context, link(provider), None, None))[:500]

    @staticmethod
    def _local_messages(
        state: ChatState, settings: Settings, items: list[Item], *, seqs: list[int] | None = None,
        require_question: bool = True,
    ) -> list[dict[str, str]]:
        """FR-9.4: локальной модели — оригиналы; ответы облака — восстановленными, локальные — как есть."""
        system, messages = [], []
        restore_answer = restore_answers(state, settings)
        if rust is not None:
            prepared = rust.local_messages(items, require_question, restore_answer, seqs)
            if prepared is None:
                raise SendRefused("Последним в чате должен быть вопрос: вставьте текст")
            return prepared
        for item in items:
            if item.excluded or item.meta.get("aborted"):
                continue
            if item.kind == "input":
                if not item.original:
                    continue
                if item.source == "instruction":
                    system.append(item.original)
                    if seqs is not None:
                        seqs.append(item.seq)
                    continue
                role, text = "user", item.original
            elif messages and item.original and item.status in ("done", "partial"):
                if item.meta.get("restored_edited") or item.source == STUDIO_MANUAL:
                    text = item.sanitized or ""
                else:
                    text = item.original if item.source == "local" else restore_answer(item.original).text
                role = "assistant"
            else:
                continue
            if messages and messages[-1]["role"] == role:
                messages[-1]["content"] += "\n\n" + text
            else:
                messages.append({"role": role, "content": text})
            if seqs is not None:
                seqs.append(item.seq)
        if require_question and (not messages or messages[-1]["role"] != "user"):
            raise SendRefused("Последним в чате должен быть вопрос: вставьте текст")
        return ([{"role": "system", "content": "\n\n".join(system)}] if system else []) + messages

    @staticmethod
    def _local_digest(target, messages):
        return hashlib.sha256(json.dumps([target.url, target.model, messages]).encode()).hexdigest()

    def local_selection(self, target, view: ChatView):
        seqs = []
        messages = self._local_messages(view.state, view.settings, [entry.item for entry in view.items],
                                        seqs=seqs, require_question=False)
        return self._local_digest(target, messages), seqs

    @admitted("local")
    def ask_local(self, chat_id: str, user_id: str, shown: str | None = None, *, confirm_originals: bool = False) -> Item:
        """FR-9.4: вопрос локальной модели вместо облачной. Текст не очищается: оригиналы уходят только по адресу
        локальной модели — петлевому, частному или доверенному (SEC-12); при частном или доверенном это другой сервер.

        Проверка идущего ответа и запись нового — в одной работе над состоянием (_apply), как у отправки облаку:
        вторая вкладка, записавшая свой ответ между чтением и записью, меняет версию чата, и повтор его видит."""
        self.require_no_transfer(chat_id)
        if self.engines is None:
            raise SendRefused("Локальная модель не подключена")
        target = local_settings(self.repo)
        if not is_loopback(target.url) and not (confirm_originals and shown):
            raise SendRefused("Подтвердите отправку оригиналов на указанный узел")
        built: dict[str, list[dict[str, str]]] = {}

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            if local_pending(items):
                # Двойная отправка формы заняла бы оба потока общего пула одной генерацией, а очистка ждала бы.
                raise SendRefused(LOCAL_PENDING)
            messages = self._local_messages(state, settings, items)
            if shown is not None and shown != self._local_digest(target, messages):
                raise SendRefused(_CHANGED)
            built["messages"] = messages
            return [Item(uuid.uuid4().hex, 0, "answer", "", None, source="local", status="queued")], []

        [item] = self._apply(chat_id, work, validate=lambda: self.require_no_transfer(chat_id))
        self._submit(self.submit, self.run_local, chat_id, item.id, user_id, built["messages"], target)
        return item

    def run_local(self, chat_id: str, item_id: str, user_id: str, messages: list[dict[str, str]], target) -> None:
        """Задание: событие local_answer — здесь, когда вопрос уходит модели, а не при постановке в очередь, как
        cloud_send в run_send: снятый с очереди вопрос модели не достиг."""
        try:
            self.repo.set_item_status(chat_id, item_id, "running")
            with self.repo.lock:
                self._require_active_sender(user_id)
                if local_settings(self.repo) != target:
                    raise DetectorError("Адрес или модель изменились. Подтвердите запрос заново.")
                client = self.engines.client()
            self.repo.audit("local_answer", user_id, chat_id, messages=len(messages))
            text, truncated = client.answer(messages, max_tokens=LOCAL_ANSWER_TOKENS)
            if truncated == "content_filter":
                self.repo.finish_answer(chat_id, item_id, text, "partial", {
                    "error": "Ответ ограничен фильтром провайдера", "aborted": True,
                })
            elif truncated:
                self.repo.finish_answer(chat_id, item_id, text, "partial", {"error": "Ответ обрезан пределом длины"})
            else:
                self.repo.finish_answer(chat_id, item_id, text, "done", {})
        except KeyError:
            return                                        # чат удалили, пока ждали модель
        except Exception as exc:
            reason = str(exc) if isinstance(exc, (DetectorError, CompletionError, SendRefused)) else _SEND_INTERNAL
            log.error("ответ локальной модели: %s", type(exc).__name__)
            try:
                self.repo.finish_answer(chat_id, item_id, "", "failed", {"error": reason})
            except KeyError:
                return
            self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="local_answer")

    # --- правки (FR-6) -------------------------------------------------------------

    def _edit(
        self, chat_id: str, user_id: str, action: str, change: Callable[[ChatState, list[Item]], None],
        version: int | None = None, dry: bool = False, undone: str = "", summary: bool = False,
    ) -> EditPreview | None:
        """Правка состояния и повторная очистка входных текстов чата (FR-6.5, FR-6.8). Модели не вызываются.

        dry — предпросмотр: та же работа над загруженным состоянием, но без записи; итог — сводка последствий.
        version — версия чата, для которой показан предпросмотр: изменился чат — правка отклоняется (_CHANGED).
        Правка из UNDOABLE оставляет снимок состояния до себя для отмены (undo), одной глубины; undone — вид
        отменяемой правки, для журнала отмены."""
        version, expected_settings = _edit_version(version)
        leaks = Counter()
        on = self._enabled(chat_id)
        done: dict[str, Any] = {}

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            done["settings"] = settings
            if expected_settings and _settings_digest(settings, on) != expected_settings:
                raise EditRefused(_CHANGED)
            before = set(state.rules)
            if action in UNDOABLE and not dry:
                done["before"] = state_to_json(state)
            change(state, items)
            # Новые правила «скрывать» (выделение, смена типа) и что с ними стало: тип находки, политика которой строже
            # типа правила, остаётся (5.7, шаг 4), и правка, которая нигде не легла, — отказ с причиной, а не тишина.
            # Отмена возвращает правила, которые уже прошли эту проверку: ей не отказывают.
            added = {} if action == "undo" else {
                normalize(r.value): r.type for r in state.rules if r.action == "mask" and r not in before
            }
            held, applied = None, False
            ruled = resolve.name_rules((r.value, r.type) for r in state.rules if r.action == "mask")
            leaks.clear()                       # при повторе на свежем состоянии считаем заново

            def replay_input(item):
                layers, ran = _cached_layers(item, on)
                try:
                    result = sanitize(state, item.original, settings, layers, strict_config=item.strict_config,
                                      item_id=item.id)
                except DetectorError as exc:
                    raise EditRefused(str(exc)) from None
                return result, ran

            def replay_answer(text):
                sanitize(state, text or "", settings, answer=True)

            if rust is not None:
                ranks = {kind: STRICTNESS.get(policy, 0) for kind, policy in settings.policies.items()}
                pairs, leaks["count"], refused = rust.replay_edit(
                    state, items, added, ranks, lambda value: _name_parts(value, added, ruled),
                    labels.SHAPE, _patterns(settings), replay_answer, replay_input, replace,
                )
                held = EntityType(refused) if refused is not None else None
            else:
                pairs = []
                for item in items:
                    if item.kind == "answer" and item.source != "local" and item.status in ("done", "partial") and (
                            item.source in ("pasted_answer", STUDIO_MANUAL) or item.meta.get("restored_edited")):
                        text = item.sanitized if item.meta.get("restored_edited") else item.original
                        replay_answer(text)
                    if item.kind != "input" or item.status != "done":
                        continue
                    result, ran = replay_input(item)
                    leaks["count"] += len(result.leaks)
                    for span in result.spans if added else ():
                        value = item.original[span.start:span.end]
                        wanted = added.get(normalize(value))
                        if wanted is None:
                            # Правило на целой части имени с точками (исключение владельца 15.10.2026): легло, если часть
                            # получила метку его типа; нет — её держит политика HOST или DOMAIN (resolve._manual).
                            parts = _name_parts(value, added, ruled)
                            for _, own, wanted in parts:
                                if _labelled(state, span.surrogate, wanted):
                                    applied = True
                                elif _stricter(settings, own, wanted):
                                    held = own
                            # Правило внутри фрагмента не на целой части поглощено им (или поглотило его): тип фрагмента —
                            # записи, если её политика строже (5.7, шаг 4), а задетая правилом часть — с меткой правила.
                            wanted = None if parts else next((t for v, t in added.items() if v in normalize(value)), None)
                            if wanted is None:
                                continue
                            if _labelled(state, span.surrogate, wanted):
                                applied = True
                                continue
                        found = state.entities[span.entity_id].type
                        if found is not wanted and _stricter(settings, found, wanted):
                            held = found
                        else:
                            applied = True
                    # Текст, очищенный до слоёв 4 и 5 (этап 1), отметки о них не получает: выключенными они не были (m-12).
                    meta = {k: v for k, v in item.meta.items() if k != "pattern_digest"} | _patterns(settings)
                    if "layers" in meta:
                        meta["layers"] = ran
                    spans, notices = _spans(result), _notices(result.notices)
                    # Тот же текст с другой разметкой — тоже запись: типы, которые держат блокировку (held), у текстов,
                    # очищенных раньше, появляются при обновлении чата.
                    if result.sanitized != item.sanitized or meta != item.meta or (spans, notices) != (item.spans, item.notices):
                        fresh = replace(item, sanitized=result.sanitized, spans=spans, notices=notices, meta=meta)
                        pairs.append((item, fresh))
            if held is not None and not applied:
                raise EditRefused(
                    f"Тип не изменён: значение найдено как {held.value}, и политика этого типа "
                    f"(«{_STRICT_POLICIES[settings.policies[held]]}») строже выбранного. "
                    "Открыть значение можно, сняв с него замену"
                )
            for old, fresh in pairs:
                opened = {leak.entity_id for leak in leakcheck.check(old.sanitized or "", state, settings) if leak.entity_id}
                fresh.exposed = sorted(set(old.exposed) | opened)
            done["pairs"], done["items"] = pairs, items
            return [], [fresh for _, fresh in pairs]

        if dry:
            # Предпросмотр только читает: в журнал не пишется, как и экран подтверждения отправки (outgoing).
            state, current = self.repo.load_state(chat_id)
            if version is not None and current != version:
                raise EditRefused(_CHANGED)
            items, settings = self.repo.items(chat_id), self.repo.settings()
            before = restore_answers(state, settings) if action == "restore_value" else None
            previous = {}
            fixed = 0
            if before:
                for item in items:
                    if item.kind != "answer" or item.source == "local":
                        continue
                    if item.source == STUDIO_MANUAL or item.meta.get("restored_edited"):
                        fixed += 1
                    else:
                        previous[item.id] = before(item.original).text
            work(state, items, settings)
            preview = EditPreview(action, f"{current}.{_settings_digest(settings, on)}",
                                  _changes(done["pairs"], done["items"]), leaks["count"], snapshots=fixed)
            if previous:
                after_restore = restore_answers(state, settings)
                for item in items:
                    if item.id in previous and (text := after_restore(item.original).text) != previous[item.id]:
                        preview.answers += 1
                        if preview.answers <= 3:
                            preview.examples.append(_example(previous[item.id], text))
            return preview

        def after(committed: int) -> None:
            done["version"] = committed
            # Снимок — сразу за записью и только для версии, которую она дала (save_undo): успела другая запись —
            # снимка нет. Отмена его стирает; правка не из UNDOABLE сменила версию, и прежний снимок не действует.
            if "before" in done:
                self.repo.save_undo(chat_id, done["before"], committed, action)
            elif action == "undo":
                self.repo.clear_undo(chat_id, committed - 1)

        def validate():
            if self.repo.settings() != done["settings"] or self._enabled(chat_id) != on:
                raise EditRefused(_CHANGED)

        self._apply(chat_id, work, expected=version, after=after, validate=validate if version is not None else None)
        # В журнал — вид правки и сколько текстов она изменила, без значений (FR-11.2).
        changed = sum(1 for old, fresh in done["pairs"] if fresh.sanitized != old.sanitized)
        if action == "undo":
            self.repo.audit("edit_undo", user_id, chat_id, action=undone, texts=changed)
        else:
            self.repo.audit("edit", user_id, chat_id, action=action, texts=changed)
        if leaks["count"]:
            self.repo.audit("leak", user_id, chat_id, count=leaks["count"])
        return EditPreview(action, done["version"], _changes(done["pairs"], done["items"]), leaks["count"]) if summary else None

    @admitted("rule")
    def refresh(self, chat_id: str, user_id: str) -> None:
        self._edit(chat_id, user_id, "refresh", lambda state, items: None)

    @admitted("rule")
    def undo(self, chat_id: str, user_id: str, version: int | str | None = None, dry: bool = False) -> EditPreview | None:
        """Отменить последнюю правку из UNDOABLE: состояние — из снимка до неё (ops.revert: выданные ею замены остаются
        за своими сущностями), входные тексты очищаются заново, как при правке. Снимок действует, только пока после
        правки в чате ничего не записано: иначе он не содержит новых сущностей, и отмена отказывает. Уже переданное —
        скопированное, скачанное, отправленное облаку — отмена не возвращает."""
        snapshot = self.repo.undo_snapshot(chat_id)
        if snapshot is None:
            if version is not None and self.repo.chat_version(chat_id) != _edit_version(version)[0]:
                raise EditRefused(_UNDO_STALE)
            raise EditRefused(_NOTHING_TO_UNDO)
        before, kind, made, current = snapshot
        if made != current:
            if not dry:
                self.repo.clear_undo(chat_id, made)
            raise EditRefused(_UNDO_STALE)
        if version is not None and _edit_version(version)[0] != made:
            raise EditRefused(_CHANGED)
        # Версия — всегда та, что дала правка: запись, успевшая между чтением снимка и отменой, её отклонит.
        result = self._edit(chat_id, user_id, "undo", lambda state, items: ops.revert(state, before), version if version is not None else made, dry, kind)
        if result is not None:
            result.action = kind
        return result

    @admitted("rule")
    def mask_value(
        self, chat_id: str, user_id: str, item_id: str, value: str, type_: EntityType,
        version: int | None = None, dry: bool = False, *, summary: bool = False,
    ) -> EditPreview | None:
        def change(state: ChatState, items: list[Item]) -> None:
            item = next((i for i in items if i.id == item_id and i.kind == "input" and i.status == "done"), None)
            cleaned = value.strip()
            if item is None or not cleaned:
                raise EditRefused("выделите фрагмент текста")
            if normalize(cleaned) not in normalize(item.original):
                raise EditRefused("такого фрагмента в тексте нет")
            ops.mask(state, cleaned, type_)

        return self._edit(chat_id, user_id, "mask", change, version, dry, summary=summary)

    @admitted("rule")
    def unmask(
        self, chat_id: str, user_id: str, values: Iterable[str], version: int | None = None, dry: bool = False, *, summary: bool = False,
    ) -> EditPreview | None:
        """Снять замену со значений во всём чате (FR-6.2). Таблица чата передаёт все написания сущности."""
        cleaned = [value.strip() for value in values if value.strip()]
        if not cleaned:
            raise EditRefused("пустое значение")

        def change(state: ChatState, items: list[Item]) -> None:
            for value in cleaned:
                ops.unmask(state, value)

        return self._edit(chat_id, user_id, "unmask", change, version, dry, summary=summary)

    @admitted("rule")
    def retype(
        self, chat_id: str, user_id: str, entity_id: str, type_: EntityType, version: int | None = None, dry: bool = False,
    ) -> EditPreview | None:
        def change(state, items):
            if state.entities[entity_id].key.startswith("occurrence:"):
                raise EditRefused("Для отдельного вхождения смена типа недоступна. Сначала отмените разделение или объедините его.")
            ops.retype(state, entity_id, type_)

        return self._edit(chat_id, user_id, "retype", change, version, dry)

    @admitted("rule")
    def split_person(self, chat_id: str, user_id: str, item_id: str, selected: set[str], value: str,
                     version: int | None = None, dry: bool = False) -> EditPreview | None:
        def change(state: ChatState, items: list[Item]) -> None:
            if state.written:
                raise EditRefused(_WRITTEN)
            item = next((i for i in items if i.id == item_id and i.kind == "input" and i.status == "done"), None)
            if item is None:
                raise KeyError(item_id)
            spans = {f"{span['start']}:{span['end']}": span["entity_id"] for span in item.spans}
            if not selected or not selected <= spans.keys() or not 1 <= len(value) <= 200:
                raise EditRefused("Выберите вхождения и укажите имя для восстановления")
            owners = {spans[key] for key in selected}
            if len(owners) != 1:
                raise EditRefused("Выберите вхождения одной замены")
            entity = state.entities[next(iter(owners))]
            if entity.type is not EntityType.PERSON and not (
                entity.type is EntityType.ORG and orgs.legal_forms_differ(entity.forms)
            ):
                raise EditRefused("Выберите вхождения человека или организации с разными правовыми формами")
            count = sum(span["entity_id"] in owners for i in items if i.kind == "input" for span in i.spans)
            if len(selected) >= count:
                raise EditRefused("Оставьте хотя бы одно вхождение под прежней заменой")
            ops.split_person(state, item_id, selected, value, entity.type)

        return self._edit(chat_id, user_id, "split", change, version, dry)

    @admitted("rule")
    def merge(
        self, chat_id: str, user_id: str, keep_id: str, drop_id: str, version: int | None = None, dry: bool = False,
    ) -> EditPreview | None:
        if keep_id == drop_id:
            raise EditRefused("выберите две разные сущности")

        def change(state: ChatState, items: list[Item]) -> None:
            if state.written:
                raise EditRefused(_WRITTEN)
            if state.entities[keep_id].type is not state.entities[drop_id].type:
                raise EditRefused("объединять можно только сущности одного типа")
            ops.merge_entities(state, keep_id, drop_id)

        return self._edit(chat_id, user_id, "merge", change, version, dry)

    @admitted("rule")
    def set_restore_value(self, chat_id: str, user_id: str, entity_id: str, value: str,
                          version=None, dry=False) -> EditPreview | None:
        cleaned = value.strip()
        if not cleaned:
            raise EditRefused("пустое значение")

        def change(state: ChatState, items: list[Item]) -> None:
            if state.written:
                raise EditRefused(_WRITTEN)
            ops.set_restore_value(state, entity_id, cleaned)

        return self._edit(chat_id, user_id, "restore_value", change, version, dry)

    # --- эталонный набор (FR-6.10, QA-1) --------------------------------------------------

    @staticmethod
    def gold_digest(item: Item, state: ChatState, revision: str) -> str:
        kinds = [state.entities[span["entity_id"]].type.value for span in item.spans]
        return hashlib.sha256(json.dumps([item.original, item.spans, kinds, item.strict_config, revision],
                                         sort_keys=True).encode()).hexdigest()

    def gold_defaults(self, chat_id: str, item: Item) -> tuple[dict, dict]:
        previous = {}
        for gold_id, meta in self.repo.gold_links(chat_id).items():
            if meta.get("item") == item.id:
                row = self.repo.gold_annotation(gold_id)
                if row is None or row[0] != item.original:
                    previous = meta | {"checks": []}
                    continue
                contexts = {(span["start"], span["end"]): span.get("secret_context", "") for span in row[1]}
                return meta, {sp["entity_id"]: contexts.get((sp["start"], sp["end"]), "") for sp in item.spans}
        return previous, {}

    def save_gold(self, chat_id: str, user_id: str, item_id: str, *, scenario: str | None = None,
                  checks: tuple[str, ...] | None = None, purpose: str = "", source: str | None = None,
                  secret_contexts: dict[str, str] | None = None, shown: str | None = None) -> str:
        """Проверенный пользователем текст и итоговая разметка — копией под общим ключом."""
        from cleaner.eval.coverage import metadata

        state, version = self.repo.load_state(chat_id)
        item = self.repo.item(chat_id, item_id)
        if item is None or item.kind != "input":
            raise KeyError(item_id)
        if item.status != "done":
            raise EditRefused("текст ещё не очищен")
        revision = self.repo.gold_item_revision(chat_id, item_id, item.original) if shown is not None else None
        if shown is not None and shown != self.gold_digest(item, state, revision):
            raise EditRefused(_CHANGED)
        previous, contexts = self.gold_defaults(chat_id, item)
        try:
            reviewed = metadata(
                previous.get("scenario", "") if scenario is None else scenario,
                previous.get("checks", ()) if checks is None else checks,
                purpose or previous.get("purpose", ""),
                (previous.get("source") if source is None else source) or f"chat:{chat_id}",
            )
            reviewed["strict_config"] = item.strict_config
        except ValueError as exc:
            raise EditRefused(str(exc)) from None
        secret_contexts = contexts | (secret_contexts or {})
        if any(value not in ("", "format_key", "free") for value in secret_contexts.values()):
            raise EditRefused("Неизвестный вид эталонного секрета")
        if rust is not None:
            spans = rust.gold_spans(item.spans, state.entities, secret_contexts)
        else:
            numbers: dict[str, int] = {}
            spans = []
            for span in sorted(item.spans, key=lambda s: s["start"]):
                entity = state.entities.get(span["entity_id"])
                if entity is None:
                    continue
                spans.append({
                    "start": span["start"], "end": span["end"], "type": entity.type.value,
                    "entity": numbers.setdefault(entity.id, len(numbers)), "origin": entity.origin,
                })
                if entity.type is EntityType.SECRET:
                    spans[-1]["secret_context"] = secret_contexts.get(entity.id, "")
        try:
            gold_id = self.repo.add_gold(
                user_id, item.original, spans, reviewed, source_item=(chat_id, item_id, version), shown=revision,
            )
        except StaleState:
            raise EditRefused(_CHANGED) from None
        except ValueError as exc:
            raise EditRefused(str(exc)) from None
        self.repo.audit("gold_added", user_id, chat_id, spans=len(spans))
        return gold_id
