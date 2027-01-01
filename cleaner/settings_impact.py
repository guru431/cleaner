"""Read-only aggregate previews and version-bound application of shared settings."""
from __future__ import annotations

import copy
from contextlib import contextmanager

from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore as restore
from cleaner.core.detect.base import StrictConfigError
from cleaner.core.entities import hostmap
from cleaner.eval import runner as runner
from cleaner.native import rust
from cleaner.service import _cached_layers
from cleaner.storage import db
from cleaner.storage.db import transaction
from cleaner.storage.repo import Repository

_UNDO = "settings.impact.undo"
# Счётчики по чужим чатам показываются, только если затронуты чаты не меньше чем трёх других владельцев. Иначе
# оценка одной записи словаря отвечала бы, есть ли строка в текстах конкретного человека (раздел 4 ТЗ): при одном
# или двух владельцах администратор, знающий круг подозреваемых, узнаёт чей текст. Ноль тоже скрыт — иначе
# «скрыто» само означало бы «встречается».
MIN_OWNERS = 3


def snapshot(repo):
    """Политики и словарь в виде JSON: типы строками, варианты списками."""
    return rust.impact_snapshot(repo)


def listed(before, config):
    """Тексты изменений получает только страница оценки администратора."""
    return rust.impact_listed(before, config)


def settings_for(settings, config):
    return rust.impact_defaults(settings, config)


@contextmanager
def _reading(repo):
    """Согласованный снимок базы отдельным соединением (BEGIN DEFERRED, журнал WAL): пересчёт идёт без общего замка
    и без транзакции записи — сессии, шлюз агентов и задания его не ждут. У базы в памяти второго соединения нет:
    тогда, как прежде, под замком. Пока снимок открыт, удаление чата не ждёт его, а усечение журнала WAL выполняется
    при его закрытии (Repository.reading)."""
    path = repo._one("PRAGMA database_list")["file"]
    if not path:
        with repo.lock, transaction(repo.conn):
            yield repo
        return
    with repo.reading():
        conn = db.connect(path, read_only=True)
        try:
            conn.execute("BEGIN DEFERRED")
            conn.execute("SELECT COUNT(*) FROM settings").fetchone()       # снимок фиксируется первым чтением
            yield Repository(conn, repo.master, repo.clock, read_only=True)
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()


def changed(repo, operation, before):
    return rust.impact_changed(repo, operation, before)[0]


def conflict_changes(before, after):
    return rust.impact_conflicts(before, after)


def _trial(state, text, settings, layers=None, **options):
    if state.cache_lease is not None and not state.cache_lease.active:
        raise ValueError("Чат удалён")
    original = state
    if options["strict_config"]:
        state = copy.deepcopy(state)
    with hostmap.using_suffixes(settings.internal_suffixes):
        try:
            args = (layers,) if layers is not None else ()
            return sanitize(state, text, settings, *args, **options), "", state
        except StrictConfigError as exc:
            return None, str(exc), original


def _trial_for(on):
    def trial(item, state, settings):
        layers, _ = _cached_layers(item, on)
        return _trial(state, item.original, settings, layers, strict_config=item.strict_config, item_id=item.id)
    return trial


def preview(repo, user_id, operation):
    with _reading(repo) as snap:
        preview = rust.impact_preview(snap, user_id, operation)
    return rust.impact_finish(repo, user_id, operation, preview)


def apply(repo, user_id, receipt):
    return rust.impact_confirm(repo, user_id, receipt)
