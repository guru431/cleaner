"""Действия пользователя над чатами: ядро очистки плюс хранилище."""
from __future__ import annotations

import inspect
import logging
import re
import threading
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import wraps
from typing import Any

from cleaner.core.detect.base import DetectorError as DetectorError
from cleaner.core.detect.llm import CompletionError as CompletionError
from cleaner.core.entities import labels as labels
from cleaner.core.leakcheck import Leak
from cleaner.core.pipeline import (
    Layers, LocalContext, Outgoing, OutgoingContext, SanitizeResult, Turn,
    probe_context, sanitize as sanitize,
)
from cleaner.core.restore import RestoreResult, restore as restore, restore_answers
from cleaner.core.types import ChatState, EntityType, Policy, Settings, Span
from cleaner.egress import ProviderError as ProviderError, cloud
from cleaner.engines import local_settings as local_settings
from cleaner.local_llm import is_loopback as is_loopback
from cleaner.native import rust
from cleaner.queueing import Budget
from cleaner.storage.codec import state_to_json as state_to_json
from cleaner.storage.repo import Item, Provider, Repository, StaleState as StaleState

log = logging.getLogger("cleaner.service")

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
            arguments = (self, *args)
            values = signature.bind(*arguments, **kwargs).arguments
            return rust.admitted(fn, arguments, kwargs, values, kind, supplied)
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
        return rust.input_readiness(self)[1]

    @property
    def readiness(self) -> str:
        """Готовность текста к передаче (аудит интерфейса 21.10.2026): processing | failed | blocked | review | reviewed.
        «Проверено» — отметка пользователя, а не гарантия: подсказка, копирование и отправку она не запрещает."""
        return rust.input_readiness(self)[0]


@dataclass
class AnswerView:
    item: Item
    result: RestoreResult


@dataclass
class ChatView:
    state: ChatState
    settings: Settings
    items: list[InputView | AnswerView]


def _model_spans(result: SanitizeResult) -> list[dict]:
    """Находки слоёв 4–5 — позиции и тип, без значений: хранятся открыто, как spans."""
    return rust.record_models(result.model_spans)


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


LiveAnswer = rust.AnswerBuffer


class LiveAnswers(rust.LiveAnswers):
    """Идущие ответы видны очереди, кнопке остановки и читателям SSE."""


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
        rust.submit_reserved(self, pool, fn, args, admission)

    def _check_length(self, text: str) -> None:
        if len(text) > self.max_text_chars:
            raise TextTooLong(f"текст длиннее {self.max_text_chars} знаков")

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
        return rust.add_text(self, chat_id, user_id, text, source, strict_config, validate)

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
        return rust.add_file(self, chat_id, user_id, filename, data, ocr_all, strict_config, batch, position, encoding, csv_raw)

    def process(
        self, chat_id: str, item_id: str, user_id: str, data: bytes | None = None, filename: str = "", ocr_all: bool = False,
        encoding: str = "",
    ) -> None:
        """Задание: извлечь текст файла, очистить всеми включёнными слоями, записать. Отказ — элемент failed."""
        rust.process_input(self, chat_id, item_id, user_id, data, filename, ocr_all, encoding)

    @admitted("text")
    def retry(self, chat_id: str, user_id: str, item_id: str) -> None:
        """Очистить заново всеми включёнными слоями: после отказа, перезапуска или включения слоя."""
        rust.chat_retry_input(self.repo, chat_id, item_id)
        self._submit(self.submit, self.process, chat_id, item_id, user_id)

    # --- проверка остаточного риска (FR-9.3) ------------------------------------------

    @admitted("text")
    def resume_previous(self, chat_id: str, user_id: str, item_id: str) -> None:
        rust.resume_input(self, chat_id, user_id, item_id)

    @admitted("risk")
    def check_risk(self, chat_id: str, user_id: str, item_id: str) -> None:
        job = rust.chat_queue_risk(self, chat_id, item_id, _RISK_IDLE)
        self._submit(self.submit, self.run_risk, chat_id, item_id, user_id, job)

    def run_risk(self, chat_id: str, item_id: str, user_id: str, job: str) -> None:
        """Задание: только очищенный текст и только локальной модели (FR-9.5).

        Сначала проверка переходит в работу, потом читается текст: если его изменят после этого, догадки
        не запишутся (set_item_risk), а не окажутся у нового текста. Каждый переход сверяет задание job:
        смена текста стирает его, и конец прежней проверки — догадки или отказ — не ложится на новую."""
        rust.run_risk(self, chat_id, item_id, user_id, job)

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
        rust.remember_manual(self, chat_id, receipt)

    @admitted("restore")
    def add_answer(self, chat_id: str, user_id: str, text: str, manual_receipt: str = "", *,
                   remembered_receipt: str = "") -> Item:
        return rust.add_manual_answer(self, chat_id, user_id, text, False, None,
                                      manual_receipt or remembered_receipt, bool(manual_receipt))

    @admitted("restore")
    def restore_transfer(self, chat_id: str, user_id: str, transfer_id: str | None, text: str) -> Item:
        """Restore using the copied request's snapshot or the current dialogue's replacement table."""
        return rust.add_manual_answer(self, chat_id, user_id, text, True, transfer_id, "", False)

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
        return rust.chat_view(self, chat_id, item_id)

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
        return rust.preview_changes(self.repo, chat_id, preview)

    def _require_active_sender(self, user_id: str) -> None:
        rust.active_sender(self, user_id, None)

    @admitted("send")
    def send(self, chat_id: str, user_id: str, digest: str, exclude: frozenset[int] = frozenset()) -> Item:
        """FR-8.4: запрос собирается заново и уходит, только если он совпал с показанным на экране подтверждения.
        exclude — исключённые пользователем элементы, как на экране: с другим составом отпечаток не совпадёт."""
        return rust.send_chat(self, chat_id, user_id, digest, exclude)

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
        rust.run_send(self, chat_id, item_id, user_id, context, connection, in_request,
                      get_local_client, sent, validate_cloud, elements)

    def stop(self, chat_id: str, item_id: str) -> None:
        """FR-8.6: остановить потоковый ответ и сохранить полученную часть."""
        rust.stop_answer(self, chat_id, item_id)

    def stop_chat(self, chat_id: str, answers: list[str] | None = None) -> None:
        """Соединения закрываем без блокировки БД. При удалении берём номера до каскадного DELETE."""
        rust.stop_chat(self, chat_id, answers)

    def delete_chat(self, chat_id: str, user_id: str, via: str | None = None, gold: bool = True, *,
                    shown: str | None = None, cleanup_digest: str | None = None) -> None:
        """FR-1.4: удаление строк и проверка прав под замком, остановка потоков и усечение WAL после него.
        via — откуда удалён (api), для журнала. gold — удалить и примеры эталона из этого чата (по умолчанию): без него
        они остаются в наборе под общим ключом, и удаляет их администратор."""
        rust.delete_chat(self, chat_id, user_id, via, gold, shown, cleanup_digest)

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

    _local_digest = staticmethod(rust.local_digest)

    def local_selection(self, target, view: ChatView):
        return rust.local_selection(self, target, view)

    @admitted("local")
    def ask_local(self, chat_id: str, user_id: str, shown: str | None = None, *, confirm_originals: bool = False) -> Item:
        """FR-9.4: вопрос локальной модели вместо облачной. Текст не очищается: оригиналы уходят только по адресу
        локальной модели — петлевому, частному или доверенному (SEC-12); при частном или доверенном это другой сервер.

        Проверка идущего ответа и запись нового — в одной работе над состоянием, как у отправки облаку:
        вторая вкладка, записавшая свой ответ между чтением и записью, меняет версию чата, и повтор его видит."""
        return rust.ask_local(self, chat_id, user_id, shown, confirm_originals)

    def run_local(self, chat_id: str, item_id: str, user_id: str, messages: list[dict[str, str]], target) -> None:
        """Задание: событие local_answer — здесь, когда вопрос уходит модели, а не при постановке в очередь, как
        cloud_send в run_send: снятый с очереди вопрос модели не достиг."""
        rust.run_local(self, chat_id, item_id, user_id, messages, target)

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
        return rust.run_edit(self, chat_id, user_id, action, arguments, version, dry, undone, summary)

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
        return self._edit(chat_id, user_id, "unmask", tuple(values), version, dry, summary=summary)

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
        return self._edit(chat_id, user_id, "merge", (keep_id, drop_id), version, dry)

    @admitted("rule")
    def set_restore_value(self, chat_id: str, user_id: str, entity_id: str, value: str,
                          version=None, dry=False) -> EditPreview | None:
        return self._edit(chat_id, user_id, "restore_value", (entity_id, value), version, dry)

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
