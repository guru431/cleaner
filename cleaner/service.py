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
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from functools import wraps
from typing import Any

from cleaner.core import leakcheck, risk, surrogates
from cleaner.core.detect.base import DetectorError
from cleaner.core.detect.llm import CompletionError
from cleaner.core.detect.ner import NerLayer
from cleaner.core.entities import hostmap, labels, resolve
from cleaner.core.leakcheck import Leak
from cleaner.core.match import normalize
from cleaner.core.pipeline import (
    Layers, LocalContext, Notice, Outgoing, OutgoingContext, SanitizeResult, Turn,
    pasted_notices, probe_context, sanitize,
)
from cleaner.core.restore import RestoreResult, restore, restore_answers
from cleaner.core.types import ChatState, EntityType, Policy, Settings, Span
from cleaner.egress import ProviderError, cloud
from cleaner.engines import local_settings
from cleaner.local_llm import is_loopback
from cleaner.native import rust
from cleaner.queueing import Budget
from cleaner.storage.codec import state_to_json
from cleaner.storage.repo import CheckpointBusy, Item, Provider, Repository, StaleState

log = logging.getLogger("cleaner.service")

_ATTEMPTS = 3
LAYERS = ("ner", "llm")          # слой 4 и слой 5; совпадают с источником их фрагментов
_INTERNAL = "Внутренняя ошибка очистки: текст не обработан и никуда не передан"
_BUSY = "Чат меняли одновременно, текст не обработан — запустите его ещё раз"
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


def _notices(notices: Iterable[Notice]) -> list[dict]:
    return rust.record_spans(notices, True)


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
    return rust.record_models(result.model_spans)


def _edit_version(version):
    if isinstance(version, str):
        if not EDIT_PREVIEW_VERSION.fullmatch(version):
            raise EditRefused(_CHANGED)
        number, digest = version.split(".")
        return int(number), digest
    return version, ""


def _patterns(settings):
    return {"pattern_digest": hashlib.sha256(repr(settings.patterns).encode()).hexdigest()} if settings.patterns else {}


def _settings_digest(settings, layers):
    return hashlib.sha256(json.dumps([asdict(settings), layers], sort_keys=True, default=sorted).encode()).hexdigest()


def last_included(items):
    return rust.last_included(items)


def _in_request(items: list[Item], exclude: frozenset[int] = frozenset(), replacements=None) -> list[int]:
    """«Замен в запросе» (FR-7.5) ответа на месте каждого элемента и ответа после всех: замены во входных текстах
    после предыдущего ответа, у первого — с начала чата. Отказ без текста и ответ, оборванный ошибкой провайдера
    (FR-8.9), границей не считаются: вопрос уходит снова, и в запросе следующего ответа — те же тексты. exclude —
    номера элементов, исключённых пользователем из запроса (раздел 10.1): исключённый текст в счёт не идёт, исключённый
    ответ — не граница (его в запросе нет, и вопросы до и после него уходят одним ходом)."""
    return rust.request_counts(items, exclude, replacements)


def manual_turn(items: Iterable[Item]) -> str:
    """Последний ответ отделяет переносы, сделанные до него, от следующего ручного запроса."""
    return rust.manual_turn(list(items))


LOCAL_PENDING = "Предыдущий ответ локальной модели ещё идёт: дождитесь его"


def local_pending(items: Iterable[Item]) -> bool:
    """Ответ локальной модели в очереди или в работе: новый вопрос ей не задаётся (кнопка в чате и ask_local)."""
    return rust.local_pending(items)


def _cached_layers(item: Item, on: dict[str, bool]) -> tuple[Layers, list[str]]:
    """Для повторной очистки после правки: находки слоёв, которые работали и всё ещё включены, — без моделей."""
    cached, ran = rust.cached_layers(item, on, Span, EntityType)
    return Layers(cached=cached), ran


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


def _example(before: str, after: str) -> tuple[str, str]:
    """«Было → станет»: окно вокруг первого различия, общее начало и конец отрезаны, середина — не длиннее
    _EXAMPLE_WIDTH. Пример один на текст: правка меняет одно значение, остальные места выглядят так же."""
    return rust.edit_example(before, after, _EXAMPLE_CONTEXT, _EXAMPLE_WIDTH)


def _changes(pairs: list[tuple[Item, Item]], items: list[Item]) -> list[TextChange]:
    """Only delivery with a known composition is evidence of a cloud transfer."""
    return rust.text_changes(pairs, items, TextChange, _EXAMPLES, _EXAMPLE_CONTEXT, _EXAMPLE_WIDTH)


class LiveAnswer(rust.AnswerBuffer):
    """Ответ облака, пока он идёт: фрагменты копятся в памяти, страница получает их событиями сервера."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.cancel = threading.Event()
        self.reason = ""                                 # почему ответ прерван: остановка, удаление чата, служба
        self._closer: Callable[[], None] | None = None
        self.finished = False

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
        self._view_cache = rust.ViewCache()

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
                rust.chat_cancelled(self.repo, chat_id, item_id, kind, args, reason)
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
        return rust.apply_chat(self.repo, chat_id, work, _ATTEMPTS, StaleState, lambda: EditRefused(_CHANGED),
                               expected, after, validate)

    # --- слои 4 и 5 (FR-3.8) ---------------------------------------------------------

    def layers(self, chat_id: str) -> dict[str, bool]:
        """Слои 4 и 5 чата: явное решение пользователя, иначе умолчание администратора."""
        return rust.chat_layers(self.repo, chat_id)

    def _enabled(self, chat_id: str) -> dict[str, bool]:
        return self.layers(chat_id) if self.engines is not None else {name: False for name in LAYERS}

    def set_layer(self, chat_id: str, user_id: str, layer: str, enabled: bool) -> None:
        rust.chat_set_layer(self.repo, chat_id, user_id, layer, enabled, LAYERS)

    def _live_layers(self, chat_id: str) -> tuple[Layers, list[str]]:
        """Слои для новой очистки: модели вызываются. Включённый, но недоступный слой — DetectorError (FR-3.7)."""
        return rust.chat_live_layers(self.engines, self._enabled(chat_id), LAYERS, Layers)

    # --- входные тексты: очередь и задание (раздел 14) ----------------------------

    def require_no_transfer(self, chat_id: str) -> None:
        if self.repo.manual_transfer(chat_id) is not None:
            raise ManualTransferPending("Сначала восстановите ответ или отмените перенос")

    @admitted("text")
    def add_input(self, chat_id: str, user_id: str, text: str, source: str = "paste",
                  *, strict_config: bool = False, validate: Callable[[], None] | None = None) -> Item:
        self._check_length(text)

        def check() -> None:
            if validate is not None:
                validate()
            self.require_no_transfer(chat_id)

        item = rust.chat_queue_input(self.repo, chat_id, uuid.uuid4().hex, text, source, strict_config, None, check)
        self._submit(self.submit, self.process, chat_id, item.id, user_id)
        return self.repo.item(chat_id, item.id) or item

    @admitted("text")
    def replace_manual_text(self, chat_id: str, user_id: str, item_id: str, text: str, digest: str, *,
                            raw_digest: str | None = None, revision: str = "", limit_chat: bool = False) -> None:
        text = text.replace("\r\n", "\n")
        self._check_length(text)
        with self.current_view(chat_id, item_id) as current:
            is_input = rust.manual_revision(
                self, chat_id, item_id, current.items, text, digest, raw_digest, revision, limit_chat,
            )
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
        item = rust.chat_queue_input(
            self.repo, chat_id, uuid.uuid4().hex, "", "file", strict_config,
            (meta, batch, position, csv_raw), lambda: self.require_no_transfer(chat_id),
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
        def progress(done, total):
            self.repo.set_item_progress(chat_id, item.id, f"{done}/{total}")

        return rust.chat_extract(self, chat_id, item, data, filename, ocr_all, encoding, progress)

    def _sanitize_item(self, chat_id: str, item: Item, layers: Layers, ran: list[str]) -> dict[str, object]:
        report, cache = None, None

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            nonlocal report, cache
            # Модели — один раз: при повторе на свежем состоянии (StaleState) их находки берутся из первого прогона.
            enabled = layers if cache is None else Layers(cached=cache)
            done, cache, report = rust.chat_sanitize_item(state, item, settings, enabled, ran)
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
        rust.chat_retry_input(self.repo, chat_id, item_id)
        self._submit(self.submit, self.process, chat_id, item_id, user_id)

    # --- проверка остаточного риска (FR-9.3) ------------------------------------------

    @admitted("text")
    def resume_previous(self, chat_id: str, user_id: str, item_id: str) -> None:
        def work(state, items, settings):
            return [], [rust.chat_resume_input(state, items, settings, item_id, self._enabled(chat_id))]

        with self.repo.lock:
            self._apply(chat_id, work)
        self.repo.audit("sanitize", user_id, chat_id, resumed=True)

    @admitted("risk")
    def check_risk(self, chat_id: str, user_id: str, item_id: str) -> None:
        job = rust.chat_queue_risk(self, chat_id, item_id, _RISK_IDLE)
        self._submit(self.submit, self.run_risk, chat_id, item_id, user_id, job)

    def run_risk(self, chat_id: str, item_id: str, user_id: str, job: str) -> None:
        """Задание: только очищенный текст и только локальной модели (FR-9.5).

        Сначала проверка переходит в работу, потом читается текст: если его изменят после этого, догадки
        не запишутся (set_item_risk), а не окажутся у нового текста. Каждый переход сверяет задание job:
        смена текста стирает его, и конец прежней проверки — догадки или отказ — не ложится на новую."""
        try:
            count = rust.chat_run_risk(self, chat_id, item_id, job, risk.to_dict)
        except Exception as exc:
            if isinstance(exc, KeyError) and self.repo.chat(chat_id) is None:
                return                                    # чат удалили, пока шла проверка
            log.error("проверка риска: %s", type(exc).__name__)
            self.repo.set_item_risk_status(chat_id, item_id, job, "failed", ("running",))
            self.repo.audit("error", user_id, chat_id, kind=type(exc).__name__, stage="risk")
            return
        if count is not None:
            self.repo.audit("risk_check", user_id, chat_id, guesses=count)

    # --- отметка «проверено пользователем» (аудит интерфейса 21.10.2026) ---------------------

    def mark_reviewed(self, chat_id: str, user_id: str, item_id: str, digest: str) -> None:
        """Пользователь отметил очищенный текст проверенным. digest — отпечаток показанного ему текста: изменённый
        после показа текст не отмечается. Подсказка маршрута в чате, а не разрешение: копирование и отправку она не
        открывает и не закрывает. Снимается при смене очищенного текста (commit_chat)."""
        rust.chat_mark_reviewed(self.repo, chat_id, user_id, item_id, digest)

    # --- ответы модели и вид чата ----------------------------------------------------

    def manual_snapshot(self, chat_id: str, receipt: str) -> tuple[str, int]:
        turn, count, _ = rust.manual_snapshot(self.repo, chat_id, receipt)
        return turn, count

    def remember_card(self, chat_id: str, item_id: str, digest: str) -> str:
        with self.current_view(chat_id, item_id) as current:
            return rust.remember_card(self.repo, chat_id, current.items, digest)

    def remember_manual_request(self, chat_id: str, receipt: str) -> None:
        with self.repo.lock:
            _, _, digest = rust.manual_snapshot(self.repo, chat_id, receipt)
            if not digest:
                return
            try:
                preview = self.manual(chat_id, self.repo.excluded_seqs(chat_id))
            except EditRefused:
                return
            if preview.manual_receipt and preview.outgoing.context.digest() == digest:
                self.repo.remember_request(chat_id, preview.elements)

    @admitted("restore")
    def add_answer(self, chat_id: str, user_id: str, text: str, manual_receipt: str = "", *,
                   remembered_receipt: str = "") -> Item:
        self._check_length(text)
        receipt = manual_receipt or remembered_receipt
        turn, count = self.manual_snapshot(chat_id, receipt) if receipt else (None, 0)
        counters = None

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            nonlocal counters
            item, counters = rust.chat_manual_answer(
                state, items, settings, uuid.uuid4().hex, text, False, None, count, turn, bool(manual_receipt),
            )
            return [item], []

        [item] = self._apply(chat_id, work)
        self.repo.audit("restore", user_id, chat_id, **counters)
        return item

    @admitted("restore")
    def restore_transfer(self, chat_id: str, user_id: str, transfer_id: str | None, text: str) -> Item:
        """Restore using the copied request's snapshot or the current dialogue's replacement table."""
        self._check_length(text)
        stale = "Этот перенос уже завершён или отменён"
        snapshot = None
        replacement_count = 0
        if transfer_id is not None:
            with self.repo.lock:
                existing = rust.transfer_answer(self.repo, chat_id, transfer_id, text)
                if existing is not None:
                    return existing
                transfer = self.repo.manual_transfer(chat_id)
                if transfer is None or transfer["id"] != transfer_id:
                    raise EditRefused(stale)
                snapshot = self.repo.manual_transfer_state(chat_id, transfer)
                replacement_count = transfer["replacement_count"]
        item_id = transfer_id or uuid.uuid4().hex
        counters = None

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            nonlocal counters
            item, counters = rust.chat_manual_answer(
                state, items, settings, item_id, text, True, snapshot, replacement_count, None, False,
            )
            return [item], []

        def consume() -> None:
            if not self.repo.consume_manual_transfer(chat_id, item_id):
                raise EditRefused(stale)

        # Consumption and answer insertion share the same transaction, including retries on a changed version.
        try:
            [item] = self._apply(chat_id, work, validate=consume if transfer_id is not None else None)
        except EditRefused:
            if transfer_id is not None:
                existing = rust.transfer_answer(self.repo, chat_id, transfer_id, text)
                if existing is not None:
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
        return self._view_cache.check(text, state, settings, inputs, leakcheck.check, Leak, _VIEW_RESULTS, _VIEW_FOUND)

    def _stale(self, item: Item, state: ChatState, settings: Settings, inputs: bytes) -> bool:
        if state.cache_lease is not None and not state.cache_lease.active:
            raise KeyError(state.chat_id)
        layers, _ = _cached_layers(item, self._enabled(state.chat_id))
        key = pickle.dumps((item.id, item.original, item.sanitized, item.strict_config, layers.cached))

        def verify():
            try:
                checked = sanitize(copy.deepcopy(state), item.original, settings, layers,
                                   strict_config=item.strict_config, item_id=item.id)
            except (DetectorError, ValueError):
                return None
            return checked.sanitized != item.sanitized or bool(checked.blocked or checked.blocked_surrogates)

        return self._view_cache.stale(inputs, key, verify, _VIEW_RESULTS)

    @contextmanager
    def current_view(self, chat_id: str, item_id: str | None = None):
        """Пересчёт вне замка. Перед действием сверяем состояние и содержимое под замком."""
        with self.repo.lock:
            version, enabled = self.repo.chat_version(chat_id), self._enabled(chat_id)
        view = self.view(chat_id, item_id)
        with self.repo.lock:
            rust.validate_chat_view(self, chat_id, item_id, version, enabled, view)
            yield view

    def view(self, chat_id: str, item_id: str | None = None) -> ChatView:
        """item_id — вид одного входного текста (экраны проверки и выгрузки): проверка утечек других текстов и
        восстановление ответов им не нужны, а после нового текста состояние другое, и запомненные итоги не годятся."""
        state, _ = self.repo.load_state(chat_id)
        settings = self.repo.settings()
        # Отпечаток состояния — его запись в базе (полнота записи проверяется тестом кодека), настроек — pickle:
        # точная запись любых полей, и новых тоже (repr, например, обрезает длинное выражение re.Pattern).
        inputs = hashlib.sha256(state_to_json(state)).digest() + hashlib.sha256(pickle.dumps(settings)).digest()
        denied = {kind for kind, policy in settings.policies.items() if policy is Policy.BLOCK}
        pattern_digest = _patterns(settings).get("pattern_digest")

        def check_input(item):
            leaks = self._view_leak_check(item.sanitized or "", state, settings, inputs)

            def rescan():
                hits = surrogates.Finder(state, loose=True).finditer(item.original)
                return _notices(pasted_notices(state, settings, hits))

            blocked = rust.blocked_input(item, state.entities, denied, EntityType, rescan)
            stale = item.meta.get("pattern_digest") != pattern_digest and self._stale(item, state, settings, inputs)
            return InputView(item, leaks, blocked, stale)

        return rust.chat_view(self.repo, chat_id, item_id, state, settings, check_input)

    # --- облачная модель (FR-8) и локальная вместо облачной (FR-9.4) --------------------------

    def _connection(self, chat_id: str) -> tuple[Provider, str]:
        return rust.chat_connection(self.repo, chat_id)

    def set_provider(self, chat_id: str, provider_id: str | None, model: str) -> None:
        """FR-8.3: подключение и модель чата; None — ручной режим."""
        rust.chat_set_provider(self.repo, chat_id, provider_id, model)

    def _turns(
        self, chat_id: str, items: list[Item], exclude: frozenset[int] = frozenset(),
    ) -> tuple[list[Turn], list[int], list[tuple[int, str]], list[tuple[int, str, int]]]:
        """Ходы запроса из элементов чата, номера их элементов, то, что в запрос не войдёт, с причиной, и элементы,
        которые пользователь может включить или исключить. exclude — номера исключённых им: в ходы они не входят."""
        on = self._enabled(chat_id)
        return rust.cloud_turns(items, exclude, on, Turn, Span, EntityType, SendRefused)

    def _build(
        self, chat_id: str, state: ChatState, items: list[Item], settings: Settings, provider: Provider | None, model: str,
        exclude: frozenset[int] = frozenset(),
    ) -> Preview:
        """Запрос из элементов чата без исключённых пользователем (exclude). Отпечаток OutgoingContext покрывает все
        тексты, поэтому другой состав — другой отпечаток. Состав, который не собрать (последним остался не вопрос), —
        Preview без запроса: на странице остаётся выбор, чтобы его поправить; без исключений — отказ, как прежде."""
        return rust.chat_preview(self, chat_id, state, items, settings, provider, model, exclude)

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
        return rust.manual_request(self, chat_id, exclude)

    def request_changes(self, chat_id: str, preview: Preview) -> list[tuple[int, str, str, str]] | None:
        if preview.outgoing is None or not preview.outgoing.sendable or preview.stale:
            return None
        previous = self.repo.last_request(chat_id)
        if previous is None:
            return None
        current = preview.elements
        return rust.request_changes(previous, current)

    def _require_active_sender(self, user_id: str) -> None:
        rust.active_sender(self, user_id, None)

    def _queued_cloud_guard(self, user_id: str, provider: Provider, model: str, settings: Settings,
                            current: Callable[[], tuple[Provider, str]]) -> Callable[[], None]:
        binding = provider.binding()
        policies = dict(settings.policies)

        def validate() -> None:
            rust.check_queued_cloud(self, user_id, current, binding, model, policies)

        return validate

    @admitted("send")
    def send(self, chat_id: str, user_id: str, digest: str, exclude: frozenset[int] = frozenset()) -> Item:
        """FR-8.4: запрос собирается заново и уходит, только если он совпал с показанным на экране подтверждения.
        exclude — исключённые пользователем элементы, как на экране: с другим составом отпечаток не совпадёт."""
        self.require_no_transfer(chat_id)
        provider, model = self._connection(chat_id)
        item_id = uuid.uuid4().hex
        preview, sent, validate = None, None, None

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            nonlocal preview, sent, validate
            item, preview, sent = rust.chat_cloud_submission(
                self, chat_id, item_id, state, items, settings, provider, model, exclude, digest,
            )
            validate = self._queued_cloud_guard(user_id, provider, model, settings, lambda: self._connection(chat_id))
            return [item], []

        self.live.start(item_id)
        try:
            [item] = self._apply(chat_id, work, validate=lambda: self.require_no_transfer(chat_id))
        except BaseException:
            self.live.finish(item_id)
            raise
        self._submit(self.send_submit, self.run_send, chat_id, item.id, user_id, preview.outgoing.context,
                     link(provider), preview.in_request, None, sent, validate, preview.elements)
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
                rust.chat_before_send(self.repo, chat_id, user_id, live, sent, validate_cloud, None)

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
                    local_client = rust.chat_before_send(self.repo, chat_id, user_id, live, sent, None, get_local_client)
                stream = local_client.answer_stream(messages, max_tokens=LOCAL_ANSWER_TOKENS, cancel=live.cancel,
                                                    outcome=outcome, on_open=live.on_open)
            error, aborted = rust.read_answer(live, stream, self.max_text_chars, outcome, connection)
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
        try:
            rust.finish_stream(self.repo, chat_id, item_id, text, error, aborted)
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
            live = rust.chat_stop_target(self, chat_id, item_id)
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
            removed = rust.chat_delete_rows(self.repo, chat_id, user_id, via, gold, shown, cleanup_digest)
            if removed is None:
                return
            answers, count = removed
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
        restore_answer = restore_answers(state, settings)
        prepared = rust.local_messages(items, require_question, restore_answer, seqs)
        if prepared is None:
            raise SendRefused("Последним в чате должен быть вопрос: вставьте текст")
        return prepared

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
        messages = None

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            nonlocal messages
            item, messages = rust.chat_local_submission(self, uuid.uuid4().hex, state, items, settings, target, shown)
            return [item], []

        [item] = self._apply(chat_id, work, validate=lambda: self.require_no_transfer(chat_id))
        self._submit(self.submit, self.run_local, chat_id, item.id, user_id, messages, target)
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
            rust.finish_local(self.repo, chat_id, item_id, text, truncated)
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
        self, chat_id: str, user_id: str, action: str, arguments: tuple,
        version: int | None = None, dry: bool = False, undone: str = "", summary: bool = False,
    ) -> EditPreview | None:
        """Правка состояния и повторная очистка входных текстов чата (FR-6.5, FR-6.8). Модели не вызываются.

        dry — предпросмотр: та же работа над загруженным состоянием, но без записи; итог — сводка последствий.
        version — версия чата, для которой показан предпросмотр: изменился чат — правка отклоняется (_CHANGED).
        Правка из UNDOABLE оставляет снимок состояния до себя для отмены (undo), одной глубины; undone — вид
        отменяемой правки, для журнала отмены."""
        version, expected_settings = _edit_version(version)
        on = self._enabled(chat_id)
        done: dict[str, Any] = {}

        def work(state: ChatState, items: list[Item], settings: Settings) -> tuple[list[Item], list[Item]]:
            added, ruled, ranks = rust.chat_edit(
                state, items, settings, on, action, arguments, expected_settings, dry, done,
            )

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

            pairs, leaks, held = rust.replay_edit(
                state, items, added, ranks, lambda value: _name_parts(value, added, ruled),
                labels.SHAPE, _patterns(settings), replay_answer, replay_input, replace,
            )
            return [], rust.edit_updates(state, settings, done, pairs, leaks, held, leakcheck.check)

        if dry:
            return rust.preview_edit(self.repo, chat_id, action, version, on, work, done)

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
        if action == "undo":
            self.repo.audit("edit_undo", user_id, chat_id, action=undone, texts=done["changed"])
        else:
            self.repo.audit("edit", user_id, chat_id, action=action, texts=done["changed"])
        if done["leaks"]:
            self.repo.audit("leak", user_id, chat_id, count=done["leaks"])
        return EditPreview(action, done["version"], _changes(done["pairs"], done["items"]), done["leaks"]) if summary else None

    @admitted("rule")
    def refresh(self, chat_id: str, user_id: str) -> None:
        self._edit(chat_id, user_id, "refresh", ())

    @admitted("rule")
    def undo(self, chat_id: str, user_id: str, version: int | str | None = None, dry: bool = False) -> EditPreview | None:
        """Отменить последнюю правку из UNDOABLE: состояние — из снимка до неё (ops.revert: выданные ею замены остаются
        за своими сущностями), входные тексты очищаются заново, как при правке. Снимок действует, только пока после
        правки в чате ничего не записано: иначе он не содержит новых сущностей, и отмена отказывает. Уже переданное —
        скопированное, скачанное, отправленное облаку — отмена не возвращает."""
        return rust.undo_edit(self, chat_id, user_id, version, dry)

    @admitted("rule")
    def mask_value(
        self, chat_id: str, user_id: str, item_id: str, value: str, type_: EntityType,
        version: int | None = None, dry: bool = False, *, summary: bool = False,
    ) -> EditPreview | None:
        return self._edit(chat_id, user_id, "mask", (item_id, value, type_), version, dry, summary=summary)

    @admitted("rule")
    def unmask(
        self, chat_id: str, user_id: str, values: Iterable[str], version: int | None = None, dry: bool = False, *, summary: bool = False,
    ) -> EditPreview | None:
        """Снять замену со значений во всём чате (FR-6.2). Таблица чата передаёт все написания сущности."""
        cleaned = [value.strip() for value in values if value.strip()]
        if not cleaned:
            raise EditRefused("пустое значение")

        return self._edit(chat_id, user_id, "unmask", tuple(cleaned), version, dry, summary=summary)

    @admitted("rule")
    def retype(
        self, chat_id: str, user_id: str, entity_id: str, type_: EntityType, version: int | None = None, dry: bool = False,
    ) -> EditPreview | None:
        return self._edit(chat_id, user_id, "retype", (entity_id, type_), version, dry)

    @admitted("rule")
    def split_person(self, chat_id: str, user_id: str, item_id: str, selected: set[str], value: str,
                     version: int | None = None, dry: bool = False) -> EditPreview | None:
        return self._edit(chat_id, user_id, "split", (item_id, selected, value), version, dry)

    @admitted("rule")
    def merge(
        self, chat_id: str, user_id: str, keep_id: str, drop_id: str, version: int | None = None, dry: bool = False,
    ) -> EditPreview | None:
        if keep_id == drop_id:
            raise EditRefused("выберите две разные сущности")

        return self._edit(chat_id, user_id, "merge", (keep_id, drop_id), version, dry)

    @admitted("rule")
    def set_restore_value(self, chat_id: str, user_id: str, entity_id: str, value: str,
                          version=None, dry=False) -> EditPreview | None:
        cleaned = value.strip()
        if not cleaned:
            raise EditRefused("пустое значение")

        return self._edit(chat_id, user_id, "restore_value", (entity_id, cleaned), version, dry)

    # --- эталонный набор (FR-6.10, QA-1) --------------------------------------------------

    @staticmethod
    def gold_digest(item: Item, state: ChatState, revision: str) -> str:
        return rust.chat_gold_digest(item, state, revision)

    def gold_defaults(self, chat_id: str, item: Item) -> tuple[dict, dict]:
        return rust.chat_gold_defaults(self.repo, chat_id, item)

    def save_gold(self, chat_id: str, user_id: str, item_id: str, *, scenario: str | None = None,
                  checks: tuple[str, ...] | None = None, purpose: str = "", source: str | None = None,
                  secret_contexts: dict[str, str] | None = None, shown: str | None = None) -> str:
        """Проверенный пользователем текст и итоговая разметка — копией под общим ключом."""
        return rust.chat_save_gold(
            self.repo, chat_id, user_id, item_id, scenario, checks, purpose, source, secret_contexts, shown,
        )
