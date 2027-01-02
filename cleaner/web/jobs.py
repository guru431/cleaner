"""Фоновые задания: извлечение текста, слои 4 и 5, запросы к локальной модели (раздел 14 спецификации).

Пулы потоков в процессе службы: общий из двух, свои у разбора файлов и отправок облаку (app.create_app).
Состояние пишет само задание — в items.status; страница опрашивает его раз в секунду. Очередь не переживает
перезапуск: прерванное становится failed (NFR-6).
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import Executor, Future, ThreadPoolExecutor, wait
from datetime import datetime, timezone

from cleaner.native import rust
from cleaner.queueing import Budget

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
    """Ссылки на Future и аргументы задания видны сборщику циклических ссылок Python."""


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

    def shutdown(self) -> int:
        return shutdown(self)


def shutdown(*pools: Jobs) -> int:
    """Остановка службы: новые задания не принимаются, ждущие в очереди отменяются сразу во всех пулах, идущие —
    ждём вместе не дольше stop_wait секунд. По очереди пул файлов брал бы следующий скан, пока ждётся общий,
    а остановка росла бы на stop_wait с каждым пулом. Возвращает число недождавшихся: их элементы помечает
    прерванными вызывающий, пока соединение с базой открыто (app.lifespan)."""
    return rust.shutdown_jobs(pools, time.monotonic, wait)
