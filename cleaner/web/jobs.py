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


def _cancelled(kind: str) -> str:
    return FILE_CANCELLED if kind == "file" else CANCELLED


class Task(rust.Job):
    def __new__(cls, fn, args, reservation, user, chat, item, kind, cancelled, now, max_wait):
        return super().__new__(cls, uuid.uuid4().hex, (user, chat, item), kind, now().isoformat(),
                               time.monotonic(), max_wait)

    def __init__(self, fn, args, reservation, user, chat, item, kind, cancelled, now, max_wait):
        self.fn, self.args, self.reservation = fn, args, reservation
        self.cancelled = cancelled
        self.lock = threading.RLock()
        self.future: Future | None = None
        self.cancellation_done = threading.Event()
        self.timer: threading.Timer | None = None

    def run(self):
        with self.lock:
            work = self.claim(time.monotonic())
        if work is None:
            return
        if self.state == "cancelled":
            self._cancelled(EXPIRED, *work)
        else:
            _run(*work)

    def cancel(self, reason):
        with self.lock:
            work = self.claim(None)
        if work is None:
            return False
        self._cancelled(reason, *work)
        return True

    def _cancelled(self, reason, callback, future):
        try:
            if callback:
                callback(reason)
        except Exception as exc:
            log.error("отмена задания: %s", type(exc).__name__)
        finally:
            self.reservation.release()
            self.cancellation_done.set()
            if future:
                future.cancel()


class Jobs:
    def __init__(self, executor: Executor | None = None, stop_wait: float = STOP_WAIT,
                 budget: Budget | None = None, max_wait: float = MAX_WAIT, now=None):
        self._executor = executor or ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="cleaner-job")
        self._stop_wait = stop_wait
        self.budget = budget or Budget()
        self.max_wait = max_wait
        self.now = now or (lambda: datetime.now(timezone.utc))
        self._tasks: dict[str, Task] = {}
        self._lock = threading.RLock()
        # add, discard и копия set(...) в shutdown атомарны под GIL (копия множества идёт в C без обхода на Python):
        # отдельный замок не нужен.
        self._pending: set[Future] = set()

    def submit(self, fn: Callable[..., None], *args: object) -> None:
        reservation = self.budget.reserve("")
        self.submit_reserved(fn, args, reservation)

    def submit_reserved(self, fn, args, reservation: Reservation, *, user="", chat="", item="", kind="",
                        cancelled=None) -> None:
        task = Task(fn, args, reservation, user, chat, item, kind, cancelled, self.now, self.max_wait)
        reservation.attached = True
        with self._lock:
            self._tasks[task.id] = task
        try:
            future = self._executor.submit(task.run)
        except BaseException:
            with self._lock:
                self._tasks.pop(task.id, None)
            reservation.release()
            raise
        task.future = future
        settled = Future()
        self._pending.add(settled)

        def finished(future):
            task.settle(INTERRUPTED, FILE_INTERRUPTED)
            with self._lock:
                self._tasks.pop(task.id, None)
            settled.set_result(None)
            self._pending.discard(settled)

        future.add_done_callback(finished)
        with task.lock:
            task.arm(threading.Timer, self.max_wait, EXPIRED)

    def owned(self, user: str) -> list[dict]:
        with self._lock:
            return rust.owned_jobs(self._tasks, user)

    def overview(self) -> dict:
        """Для панели состояния службы: потоки, сколько в работе и в очереди, самое давнее ожидающее и его срок — без
        владельцев, чатов и элементов. expires — когда истечёт самое давнее ожидающее со сроком (у разбора файлов срока нет)."""
        with self._lock:
            return rust.job_overview(self._tasks, getattr(self._executor, "_max_workers", 0), self.max_wait)

    def cancel(self, task_id: str, user: str) -> bool | None:
        with self._lock:
            task = self._tasks.get(task_id)
        return task.cancel(_cancelled(task.kind)) if task is not None and task.user == user else None

    def cancel_item(self, chat: str, item: str) -> bool:
        with self._lock:
            tasks = rust.cancel_targets(self._tasks, chat, item)
        return any(task.cancel(_cancelled(task.kind)) for task in tasks)

    def cancel_chat(self, chat: str) -> None:
        with self._lock:
            tasks = rust.cancel_targets(self._tasks, chat, None)
        for task in tasks:
            task.cancel(_cancelled(task.kind))

    def shutdown(self) -> int:
        return shutdown(self)


def shutdown(*pools: Jobs) -> int:
    """Остановка службы: новые задания не принимаются, ждущие в очереди отменяются сразу во всех пулах, идущие —
    ждём вместе не дольше stop_wait секунд. По очереди пул файлов брал бы следующий скан, пока ждётся общий,
    а остановка росла бы на stop_wait с каждым пулом. Возвращает число недождавшихся: их элементы помечает
    прерванными вызывающий, пока соединение с базой открыто (app.lifespan)."""
    return rust.shutdown_jobs(pools, time.monotonic, wait)


def _run(fn: Callable[..., None], args: tuple[object, ...]) -> None:
    """Задание само отмечает отказ в элементе; сюда доходит только непредвиденное — в лог по виду, без текста (SEC-11)."""
    try:
        fn(*args)
    except Exception as exc:
        log.error("фоновое задание %s: %s", getattr(fn, "__name__", "?"), type(exc).__name__)
