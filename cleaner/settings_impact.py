"""Read-only aggregate previews and version-bound application of shared settings."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import secrets
from contextlib import contextmanager
from dataclasses import replace

from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.detect import dictionary
from cleaner.core.detect.base import StrictConfigError
from cleaner.core.entities import hostmap
from cleaner.core.types import ChatState, EntityType, Policy
from cleaner.eval import runner
from cleaner.native import rust
from cleaner.service import _cached_layers
from cleaner.storage import crypto, db
from cleaner.storage.db import transaction
from cleaner.storage.repo import Repository

_AAD = "settings-impact"
_UNDO = "settings.impact.undo"
_PREVIEW_TTL = 600
_MAX_PENDING = 128
_MAX_BYTES = 64 * 1024 * 1024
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
    rows = config["dictionary"]
    return replace(settings, policies={EntityType(t): Policy(p) for t, p in config["policies"].items()},
                   always=tuple(dictionary.entry(EntityType(r["type"]), r["value"], tuple(r["aliases"]), r.get("inflect", False))
                                for r in rows if r["list"] == "always" and r["type"] is not None),
                   never=frozenset(v.strip().lower() for r in rows if r["list"] == "never" for v in (r["value"], *r["aliases"]) if v.strip()))


def _binding(repo, config, settings, tuning):
    """Подтверждение связано с настройками и эталоном, но не с версиями чатов: каждый ход агента и каждый новый
    текст поднимают версию, и пока кто-то работает, применить было бы нельзя. Тексты, изменённые после оценки,
    в её числах не учтены и очищаются уже по новым настройкам при обычных действиях Cleaner."""
    raw = [config, runner.settings_fingerprint(settings, repo.global_key),
           runner.fingerprint(tuning, repo.global_key), repo.setting("settings.impact.version")]
    return hashlib.sha256(json.dumps(raw, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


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


def _undo(repo):
    raw = repo.setting(_UNDO)
    if not raw:
        raise ValueError("Предыдущей конфигурации нет")
    return json.loads(crypto.unseal(repo.global_key, base64.b64decode(raw), _UNDO))


def changed(repo, operation, before):
    undo = _undo(repo) if operation["kind"] == "undo" else None
    return rust.impact_change(before, operation, undo)


def _save_undo(repo, undo):
    sealed = crypto.seal(repo.global_key, json.dumps(undo).encode(), _UNDO)
    repo.set_setting(_UNDO, base64.b64encode(sealed).decode())


def _issue(repo, user_id, binding, operation):
    receipt = secrets.token_urlsafe(24)
    payload = {"user": user_id, "binding": binding, "operation": operation}
    sealed = crypto.seal(repo.global_key, json.dumps(payload, ensure_ascii=False).encode(), _AAD + receipt)
    with repo.lock:
        now = repo.clock.now().timestamp()
        used = rust.impact_expire(repo.settings_previews, now)
        if len(repo.settings_previews) >= _MAX_PENDING or used + len(sealed) > _MAX_BYTES:
            raise ValueError("Слишком много ожидающих подтверждений: примените готовую правку или повторите позже")
        repo.settings_previews[receipt] = (now + _PREVIEW_TTL, sealed)
    return receipt


def _intersection(config):
    """Пересечения фактически проверяемых форм и цифровых ключей."""
    rows = config["dictionary"]
    forms = []
    for number, row in enumerate(rows):
        kind = EntityType(row["type"]) if row["type"] else None
        aliases = tuple(row["aliases"])
        if kind:
            aliases = dictionary.entry(kind, row["value"], aliases, row.get("inflect", False)).aliases
        forms.append((row["id"] or row["list"] + ":" + row["value"], kind, [row["value"], *aliases]))
        continue
    return {key: (rows[i], rows[j], reason, decisions)
            for key, i, j, reason, decisions in rust.settings_conflicts(forms, config["policies"])}


def conflict_changes(before, after):
    previous, current = _intersection(before), _intersection(after)
    return rust.conflict_changes(previous, current, 100)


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
        before_config = snapshot(snap)
        config = changed(snap, operation, before_config)
        before = snap.settings(apply_suffixes=False)
        after = settings_for(before, config)
        totals = rust.impact_chats(snap, user_id, before, after, _trial_for, restore, MIN_OWNERS)
        examples = runner.gold_examples(snap, "tuning")
        comparable = [
            e for e in examples if not e.strict_config or all(
                _trial(ChatState("eval", bytes(32)), e.text, s, strict_config=True)[0] is not None
                for s in (before, after)
            )
        ]
        old = runner.run(comparable, before, ["1-3"], None)["1-3"]
        new = runner.run(comparable, after, ["1-3"], None)["1-3"]
        quality = rust.eval_impact(old.classes, new.classes)
        binding = _binding(snap, before_config, before, examples)
        # Возврат по снимку прежнего вида подставляет конфигурацию целиком: страница объясняет, почему удаляются
        # записи, добавленные после последнего применения.
        former = operation["kind"] == "undo" and "dictionary" in _undo(snap)
    # Оценка — в журнал (раздел 4 ТЗ, FR-11.2): вид правки и числа, без значений словаря.
    changes = listed(before_config, config)
    repo.audit("settings_previewed", user_id, kind="import" if operation.get("import") else operation["kind"],
               policies=len(changes["policies"]), added=len(changes["added"]), removed=len(changes["removed"]),
               edited=len(changes["edited"]))
    receipt = _issue(repo, user_id, binding, operation) if any(changes.values()) else None
    return totals | {"quality": quality, "tuning_examples": len(comparable), "strict_skipped": len(examples) - len(comparable),
                     "conflicts": conflict_changes(before_config, config), "receipt": receipt,
                     "kind": operation["kind"], "changes": changes, "former": former}


def apply(repo, user_id, receipt):
    stale = "Настройки изменились или подтверждение истекло: оцените влияние ещё раз"
    with repo.lock:
        rust.impact_expire(repo.settings_previews, repo.clock.now().timestamp())
        entry = repo.settings_previews.get(receipt)
        if entry is None:
            raise ValueError(stale)
        payload = json.loads(crypto.unseal(repo.global_key, entry[1], _AAD + receipt))
        if payload["user"] != user_id:
            raise ValueError("Предпросмотр недействителен")
        with transaction(repo.conn):
            current = snapshot(repo)
            settings = repo.settings(apply_suffixes=False)
            if payload["binding"] != _binding(repo, current, settings, runner.gold_examples(repo, "tuning")):
                raise ValueError(stale)
            operation = payload["operation"]
            config = changed(repo, operation, current)
            changes = listed(current, config)
            if not any(changes.values()):
                del repo.settings_previews[receipt]
                return operation.get("return")
            added = rust.impact_apply(repo, user_id, config, changes, bool(operation.get("import")), _save_undo)
        del repo.settings_previews[receipt]
        destination = operation.get("return")
        if destination and added and not destination.get("focus"):
            destination["focus"] = added[0]
        return destination
