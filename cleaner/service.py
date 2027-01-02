"""Действия пользователя над чатами: ядро очистки плюс хранилище."""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from typing import Any

from cleaner.core.detect.base import DetectorError as DetectorError
from cleaner.core.detect.llm import CompletionError as CompletionError
from cleaner.core.entities import labels as labels
from cleaner.core.leakcheck import Leak as Leak
from cleaner.core.pipeline import (
    Layers as Layers, SanitizeResult, Turn,
    probe_context as probe_context, sanitize as sanitize,
)
from cleaner.core.restore import restore as restore, restore_answers as restore_answers
from cleaner.core.types import EntityType as EntityType, Span as Span
from cleaner.egress import ProviderError as ProviderError, cloud
from cleaner.engines import local_settings as local_settings
from cleaner.local_llm import is_loopback as is_loopback
from cleaner.native import rust
from cleaner.queueing import Budget
from cleaner.storage.repo import Item, Repository, StaleState as StaleState

log = logging.getLogger("cleaner.service")

LAYERS = rust.LAYERS
UNDOABLE = rust.UNDOABLE
INPUT_SOURCES = rust.INPUT_SOURCES
LOCAL_PENDING = rust.LOCAL_PENDING

# Итоги проверки утечек для вида чата в памяти процесса: не больше стольких итогов и находок в них всех вместе
# (находка — около 200 байт, 50 000 — около 10 МБ; один итог с тысячами находок иначе раздувал бы память).
_VIEW_RESULTS, _VIEW_FOUND = 1024, 50_000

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


InputView = rust.InputView
AnswerView = rust.AnswerView
ChatView = rust.ChatView


def _model_spans(result: SanitizeResult) -> list[dict]:
    """Находки слоёв 4–5 — позиции и тип, без значений: хранятся открыто, как spans."""
    return rust.record_models(result.model_spans)


last_included = rust.last_included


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


local_pending = rust.local_pending


# Повторно используем только находки слоёв, которые по-прежнему включены.
_cached_layers = rust.cached


class SendRefused(EditRefused):
    """Отправка невозможна; причина без данных пользователя."""

    def __init__(self, message: str, *, code: str = "conflict"):
        super().__init__(message)
        self.code = code


Preview = rust.Preview
TextChange = rust.TextChange
EditPreview = rust.EditPreview


_example = rust.edit_example
_changes = rust.text_changes


LiveAnswer = rust.AnswerBuffer


class LiveAnswers(rust.LiveAnswers):
    """Идущие ответы видны очереди, кнопке остановки и читателям SSE."""


link = rust.provider_connection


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
        version, enabled, view = rust.prepare_chat_view(self, chat_id, item_id)
        with self.repo.lock:
            rust.validate_chat_view(self, chat_id, item_id, version, enabled, view)
            yield view

    def _turns(
        self, chat_id: str, items: list[Item], exclude: frozenset[int] = frozenset(),
    ) -> tuple[list[Turn], list[int], list[tuple[int, str]], list[tuple[int, str, int]]]:
        """Ходы запроса из элементов чата, номера их элементов, то, что в запрос не войдёт, с причиной, и элементы,
        которые пользователь может включить или исключить. exclude — номера исключённых им: в ходы они не входят."""
        return rust.cloud_turns(self, chat_id, items, exclude)

    _local_digest = staticmethod(rust.local_digest)
