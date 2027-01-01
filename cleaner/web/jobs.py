"""Фоновые задания: извлечение текста, слои 4 и 5, запросы к локальной модели (раздел 14 спецификации).

Пулы потоков в процессе службы: общий из двух, свои у разбора файлов и отправок облаку (app.create_app).
Состояние пишет само задание — в items.status; страница опрашивает его раз в секунду. Очередь не переживает
перезапуск: прерванное становится failed (NFR-6).
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import Executor, Future, ThreadPoolExecutor, wait
from datetime import datetime, timezone

from cleaner.native import rust
from cleaner.queueing import Budget, Reservation

log = logging.getLogger("cleaner.jobs")

WORKERS = 2
INTERRUPTED = "Обработка прервана перезапуском службы: запустите её ещё раз"
# Разбор файла до извлечения текста повторить нельзя: файл не хранится (как FILE_CANCELLED).
FILE_INTERRUPTED = "Обработка прервана перезапуском службы, а исходный файл не хранится: загрузите файл ещё раз"
# Сколько остановка службы ждёт идущие задания. systemd ждёт остановки 90 с, а страница распознавания
# идёт до минуты: дольше ждать незачем, недождавшиеся помечаются прерванными.
STOP_WAIT = 30.0
MAX_WAIT = 300.0
CANCELLED = "Отменено до начала обработки: запустите её ещё раз"
FILE_CANCELLED = "Отменено до начала обработки, а исходный файл не хранится: загрузите файл ещё раз"
EXPIRED = "Время ожидания истекло: запустите обработку ещё раз"


class Task(rust.Job):
    def __new__(cls, fn, args, reservation, user, chat, item, kind, cancelled, now, max_wait):
        return super().__new__(cls, uuid.uuid4().hex, (user, chat, item), kind, now().isoformat(),
                               time.monotonic(), max_wait)

    def __init__(self, fn, args, reservation, user, chat, item, kind, cancelled, now, max_wait):
        self.fn, self.args, self.reservation = fn, tuple(args), reservation
        self.cancelled = cancelled
        self.lock = threading.RLock()
        self.future: Future | None = None
        self.cancellation_done = threading.Event()
        self.timer: threading.Timer | None = None
        self.settled = Future()


class Jobs(rust.JobPool):
    def __init__(self, executor: Executor | None = None, stop_wait: float = STOP_WAIT,
                 budget: Budget | None = None, max_wait: float = MAX_WAIT, now=None):
        self._executor = executor or ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="cleaner-job")
        self._stop_wait = stop_wait
        self.budget = budget or Budget()
        self.max_wait = max_wait
        self.now = now or (lambda: datetime.now(timezone.utc))
        self._tasks: dict[str, Task] = {}
        self.lock = threading.RLock()
        self._pending: set[Future] = set()

    def submit(self, fn: Callable[..., None], *args: object) -> None:
        reservation = self.budget.reserve("")
        self.submit_reserved(fn, args, reservation)

    def submit_reserved(self, fn, args, reservation: Reservation, *, user="", chat="", item="", kind="",
                        cancelled=None) -> None:
        task = Task(fn, args, reservation, user, chat, item, kind, cancelled, self.now, self.max_wait)
        self.enqueue(task, threading.Timer)

    def shutdown(self) -> int:
        return shutdown(self)


def shutdown(*pools: Jobs) -> int:
    """Остановка службы: новые задания не принимаются, ждущие в очереди отменяются сразу во всех пулах, идущие —
    ждём вместе не дольше stop_wait секунд. По очереди пул файлов брал бы следующий скан, пока ждётся общий,
    а остановка росла бы на stop_wait с каждым пулом. Возвращает число недождавшихся: их элементы помечает
    прерванными вызывающий, пока соединение с базой открыто (app.lifespan)."""
    return rust.shutdown_jobs(pools, time.monotonic, wait)
