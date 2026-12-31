"""Общий бюджет работы службы: резерв до чтения файла и до записи задания в БД."""
from __future__ import annotations

import threading

from cleaner.native import rust


class QueueFull(Exception):
    def __init__(self, personal: bool = False):
        self.status = 429 if personal else 503
        self.retry_after = 5
        super().__init__("Личная очередь заполнена: повторите позже" if personal else "Служба занята: повторите позже")


class Budget:
    def __init__(self, jobs: int = 64, bytes_: int = 512 * 1024 * 1024,
                 user_jobs: int = 16, user_bytes: int = 256 * 1024 * 1024):
        self.max_jobs, self.max_bytes = jobs, bytes_
        self.user_jobs, self.user_bytes = user_jobs, user_bytes
        self._lock = threading.Lock()
        self._native = rust.QueueUsage()

    def reserve(self, user: str | None, size: int = 0, count: int = 1, user_bytes: int | None = None) -> Reservation:
        """user_bytes — свой личный предел объёма вместо общего для пользователей (у адреса клиента он меньше)."""
        self._acquire(user, size, count, user_bytes)
        return Reservation(self, user, size, count)

    def _acquire(self, user: str | None, size: int, count: int, user_bytes: int | None = None) -> None:
        with self._lock:
            personal = self.user_bytes if user_bytes is None else user_bytes
            refused = self._native.acquire(user, (count, size), (self.user_jobs, personal),
                                           (self.max_jobs, self.max_bytes))
            if refused is not None:
                raise QueueFull(refused)
            return

    def _release(self, user: str | None, size: int, count: int) -> None:
        with self._lock:
            self._native.give_back(user, (count, size))
            return

    def usage(self) -> tuple[int, int]:
        with self._lock:
            return self._native.usage()


class Reservation:
    def __init__(self, budget: Budget, user: str | None, size: int, count: int = 1):
        self.budget, self.user, self.size, self.count = budget, user, size, count
        self.attached = False
        self._lock = threading.Lock()
        self._released = False

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
            self.budget._release(self.user, self.size, self.count)

    def release_unused(self) -> None:
        if not self.attached:
            self.release()

    def grow(self, size: int, count: int = 0) -> None:
        with self._lock:
            if self._released:
                raise ValueError("резерв уже освобождён")
            if size > self.size or count > self.count:
                self.budget._acquire(self.user, max(0, size - self.size), max(0, count - self.count))
                self.size, self.count = max(self.size, size), max(self.count, count)

    def split(self, sizes: list[int]) -> list[Reservation]:
        """Уже зарезервированный пакет становится независимыми заданиями без нового допуска."""
        with self._lock:
            if self._released or len(sizes) > self.count or sum(sizes) > self.size:
                raise ValueError("резерв пакета недостаточен")
            self._released = True
            self.budget._release(self.user, self.size - sum(sizes), self.count - len(sizes))
            return [Reservation(self.budget, self.user, size) for size in sizes]
