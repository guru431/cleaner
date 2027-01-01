"""Действия пользователя над чатами: ядро очистки плюс хранилище."""
from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from cleaner.core.detect.base import DetectorError as DetectorError
from cleaner.core.detect.llm import CompletionError as CompletionError
from cleaner.core.entities import labels as labels
from cleaner.core.leakcheck import Leak
from cleaner.core.pipeline import (
    Layers, Outgoing, SanitizeResult, Turn,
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


class ChatService(rust.ChatOperations):
    """Адаптеры службы чатов. Допуск, правки, восстановление и отправка выполняются в Rust."""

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

    @contextmanager
    def current_view(self, chat_id: str, item_id: str | None = None):
        """Пересчёт вне замка. Перед действием сверяем состояние и содержимое под замком."""
        with self.repo.lock:
            version, enabled = self.repo.chat_version(chat_id), self._enabled(chat_id)
        view = self.view(chat_id, item_id)
        with self.repo.lock:
            rust.validate_chat_view(self, chat_id, item_id, version, enabled, view)
            yield view

    def _turns(
        self, chat_id: str, items: list[Item], exclude: frozenset[int] = frozenset(),
    ) -> tuple[list[Turn], list[int], list[tuple[int, str]], list[tuple[int, str, int]]]:
        """Ходы запроса из элементов чата, номера их элементов, то, что в запрос не войдёт, с причиной, и элементы,
        которые пользователь может включить или исключить. exclude — номера исключённых им: в ходы они не входят."""
        on = self._enabled(chat_id)
        return rust.cloud_turns(items, exclude, on, Turn, Span, EntityType, SendRefused)

    _local_digest = staticmethod(rust.local_digest)
