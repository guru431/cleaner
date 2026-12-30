"""Read-only aggregate previews and version-bound application of shared settings."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import secrets
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, replace

from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.match import normalize, digit_keys
from cleaner.core.detect import dictionary
from cleaner.core.detect.base import StrictConfigError
from cleaner.core.entities import hostmap
from cleaner.core.types import ChatState, EntityType, Policy
from cleaner.eval import runner
from cleaner.native import rust
from cleaner.service import STUDIO_MANUAL, _cached_layers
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
    return {"policies": {t.value: p.value for t, p in repo.policies().items()},
            "dictionary": [asdict(row) | {"type": row.type.value if row.type else None, "aliases": list(row.aliases)}
                           for row in repo.dictionary()]}


def _fields(row):
    """Изменяемые поля записи словаря — то, что меняет правка записи."""
    return list(row["aliases"]), row["comment"], bool(row.get("inflect", False))


def listed(before, config):
    """Изменения конфигурации по спискам: удаляемые и добавляемые записи, изменяемые записи (было, станет) и
    изменяемые политики (тип, было, станет). Значения словаря — для страницы оценки администратора, не для журнала."""
    if rust is not None:
        old, new = before["dictionary"], config["dictionary"]
        removed, added, edited, policies = rust.settings_diff(
            [(r["id"], *_fields(r)) for r in old], [(r["id"], *_fields(r)) for r in new],
            before["policies"], config["policies"],
        )
        return {"removed": [old[i] for i in removed], "added": [new[i] for i in added],
                "edited": [(old[i], new[j]) for i, j in edited], "policies": policies}
    was = {r["id"]: r for r in before["dictionary"]}
    will = {r["id"] for r in config["dictionary"]}
    return {"removed": [r for r in before["dictionary"] if r["id"] not in will],
            "added": [r for r in config["dictionary"] if r["id"] not in was],
            "edited": [(was[r["id"]], r) for r in config["dictionary"]
                       if r["id"] in was and _fields(r) != _fields(was[r["id"]])],
            "policies": [(t, before["policies"].get(t), p) for t, p in sorted(config["policies"].items())
                         if before["policies"].get(t) != p]}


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


def _entries(rows):
    return [(r["id"], r["list"], r["value"], r.get("created_at") or "") for r in rows]


def changed(repo, operation, before):
    config = {"policies": before["policies"].copy(), "dictionary": before["dictionary"].copy()}
    if operation["kind"] == "policies":
        config["policies"].update(operation["policies"])
    elif operation["kind"] == "add":
        if rust is not None:
            rows = [*config["dictionary"], *operation["rows"]]
            indices = rust.dictionary_add(_entries(rows), len(config["dictionary"]), bool(operation.get("import")))
            if indices is None:
                raise ValueError("Такое значение уже есть в этом списке")
            return config | {"dictionary": [rows[i] for i in indices]}
        present = {(r["list"], r["value"].lower()) for r in config["dictionary"]}
        for row in operation["rows"]:
            key = row["list"], row["value"].lower()
            if key in present:
                if operation.get("import"):
                    continue
                raise ValueError("Такое значение уже есть в этом списке")
            config["dictionary"].append(row)
            present.add(key)
    elif operation["kind"] == "delete":
        config["dictionary"] = [r for r in config["dictionary"] if r["id"] != operation["id"]]
    elif operation["kind"] == "edit":
        row = operation["row"]
        if not any(r["id"] == row["id"] for r in config["dictionary"]):
            raise ValueError("Запись не найдена")
        config["dictionary"] = [row if r["id"] == row["id"] else r for r in config["dictionary"]]
    elif operation["kind"] == "undo":
        undo = _undo(repo)
        if "dictionary" in undo:            # снимок прежнего вида (до 12.11.2026) — конфигурация целиком
            return undo
        # Обратная правка последнего применения: записи, добавленные потом мимо оценки (экран проверки, ручное
        # добавление, импорт), и политики, изменённые потом, остаются. Возвращённая запись, значение которой уже снова
        # есть в том же списке, не дублируется.
        added = set(undo["added"])
        if rust is not None:
            rows = [*config["dictionary"], *undo["removed"], *undo.get("edited", ())]
            indices = rust.dictionary_undo(_entries(rows), len(config["dictionary"]), len(undo["removed"]), added)
            config["dictionary"] = [rows[i] for i in indices]
        else:
            config["dictionary"] = [r for r in config["dictionary"] if r["id"] not in added]
            present = {(r["list"], r["value"].lower()) for r in config["dictionary"]}
            config["dictionary"].extend(r for r in undo["removed"] if (r["list"], r["value"].lower()) not in present)
            former = {r["id"]: r for r in undo.get("edited", ())}
            config["dictionary"] = [former.get(r["id"], r) for r in config["dictionary"]]
            config["dictionary"].sort(key=lambda row: (not row.get("created_at"), row.get("created_at", ""), row["id"]))
        for type_, (was, applied) in undo["policies"].items():
            if config["policies"].get(type_) == applied:
                config["policies"][type_] = was
    else:
        raise ValueError("Неизвестная правка настроек")
    return config


def _prune_previews(repo, now):
    for receipt, (expires, _) in list(repo.settings_previews.items()):
        if expires <= now:
            del repo.settings_previews[receipt]


def _issue(repo, user_id, binding, operation):
    receipt = secrets.token_urlsafe(24)
    payload = {"user": user_id, "binding": binding, "operation": operation}
    sealed = crypto.seal(repo.global_key, json.dumps(payload, ensure_ascii=False).encode(), _AAD + receipt)
    with repo.lock:
        now = repo.clock.now().timestamp()
        _prune_previews(repo, now)
        used = sum(len(value) for _, value in repo.settings_previews.values())
        if len(repo.settings_previews) >= _MAX_PENDING or used + len(sealed) > _MAX_BYTES:
            raise ValueError("Слишком много ожидающих подтверждений: примените готовую правку или повторите позже")
        repo.settings_previews[receipt] = (now + _PREVIEW_TTL, sealed)
    return receipt


def _changes(before, config, imported=False):
    """События журнала по каждому изменению — с теми же полями, что пишут прямые правки (FR-11.1), без значений.
    imported — правка из импорта CSV (признак import операции): добавленные — как импорт, при любом их числе;
    иначе — как добавление. Несколько добавленных, удалённых или изменённых (возврат) — одним событием с числом."""
    if rust is not None:
        return rust.settings_events(listed(before, config), bool(imported))
    events = [("policy_changed", {"type": type_, "policy": policy}) for type_, policy in sorted(config["policies"].items())
              if before["policies"].get(type_) != policy]
    kept, known = {r["id"] for r in config["dictionary"]}, {r["id"] for r in before["dictionary"]}
    changed_rows = listed(before, config)["edited"]
    for list_ in ("always", "never"):
        removed = sum(1 for r in before["dictionary"] if r["list"] == list_ and r["id"] not in kept)
        added = sum(1 for r in config["dictionary"] if r["list"] == list_ and r["id"] not in known)
        edited = sum(1 for was, _ in changed_rows if was["list"] == list_)
        if edited:
            events.append(("dictionary_changed", {"action": "edit", "list": list_} | ({"count": edited} if edited > 1 else {})))
        if removed:
            events.append(("dictionary_changed", {"action": "delete", "list": list_} | ({"count": removed} if removed > 1 else {})))
        if added and imported:
            events.append(("dictionary_import", {"list": list_, "count": added}))
        elif added:
            events.append(("dictionary_changed", {"action": "add", "list": list_} | ({"count": added} if added > 1 else {})))
    return events


def _intersection(config):
    """Пересечения фактически проверяемых форм и цифровых ключей."""
    index, result = {}, {}
    rows = config["dictionary"]
    forms = []
    for number, row in enumerate(rows):
        kind = EntityType(row["type"]) if row["type"] else None
        aliases = tuple(row["aliases"])
        if kind:
            aliases = dictionary.entry(kind, row["value"], aliases, row.get("inflect", False)).aliases
        if rust is not None:
            forms.append((row["id"] or row["list"] + ":" + row["value"], kind, [row["value"], *aliases]))
            continue
        for value in (row["value"], *aliases):
            keys = [("Написание", normalize(value))]
            if kind:
                keys.extend(("Цифровой ключ", n) for n in digit_keys(kind, value))
            for reason, key in keys:
                matches = index.setdefault((reason, key), {})
                for other, (first, original) in matches.items():
                    if other == number:
                        continue
                    signature = tuple(sorted(
                        (r["id"] or r["list"] + ":" + r["value"], spelling.lower())
                        for r, spelling in ((first, original), (row, value))
                    ))
                    if signature in result:
                        continue
                    rank = ("off", "mask", "hide", "block")
                    policies = [config["policies"].get(r["type"], "mask") if r["type"] else "off"
                                for r in (first, row)]
                    if first["type"] and kind:
                        policy = max(policies, key=rank.index)
                        decisions = [(original, policy)]
                    elif not (first["type"] or kind) or original.lower() == value.lower():
                        decisions = [(original, "off")]
                    else:
                        decisions = [(original, policies[0]), (value, policies[1])]
                    result[signature] = (first, row, reason, decisions)
                matches[number] = row, value
    if rust is not None:
        return {key: (rows[i], rows[j], reason, decisions)
                for key, i, j, reason, decisions in rust.settings_conflicts(forms, config["policies"])}
    return result


def conflict_changes(before, after):
    previous, current = _intersection(before), _intersection(after)
    if rust is not None:
        return rust.conflict_changes(previous, current, 100)
    groups = (("Новые пересечения", [current[key] for key in current if key not in previous]),
              ("Устранённые пересечения", [previous[key] for key in previous if key not in current]),
              ("Сохранившиеся пересечения", [current[key] for key in current if key in previous]))
    remaining = 100
    shown = []
    for title, rows in groups:
        if rows:
            displayed = rows[:remaining]
            shown.append((title, displayed, len(rows) - len(displayed)))
            remaining -= len(displayed)
    return shown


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


def preview(repo, user_id, operation):
    with _reading(repo) as snap:
        before_config = snapshot(snap)
        config = changed(snap, operation, before_config)
        before = snap.settings(apply_suffixes=False)
        after = settings_for(before, config)
        mine, others = (
            dict(chats=0, items=0, blocked=0, replacements=0, answers=0, snapshots=0,
                 unavailable=[0, 0], reasons=[Counter(), Counter()]) for _ in range(2)
        )
        owners, pending, frozen = set(), 0, 0
        own = []
        for user in snap.users():
            counts = mine if user.id == user_id else others
            for chat in snap.chats(user.id):
                if chat.kind == "client":       # контексты Studio: их тысячи, а текст интерфейс не показывает (6.2 п. 11)
                    continue
                if chat.kind == "agent":
                    frozen += 1
                    continue
                old, _ = snap.load_state(chat.id)
                new = copy.deepcopy(old)
                touched = False
                on = snap.layer_defaults() | snap.chat_layers(chat.id)
                if rust is not None:
                    def trial(item, state, settings):
                        layers, _ = _cached_layers(item, on)
                        return _trial(state, item.original, settings, layers,
                                      strict_config=item.strict_config, item_id=item.id)

                    touched, waiting = rust.preview_chat(
                        snap.items(chat.id), old, new, before, after, trial, restore, counts,
                        own if user.id == user_id else None,
                    )
                    pending += waiting
                    if touched and user.id != user_id:
                        owners.add(user.id)
                    continue
                for item in snap.items(chat.id):
                    if item.kind != "input":
                        if item.source == STUDIO_MANUAL or item.meta.get("restored_edited"):
                            counts["snapshots"] += 1
                        elif item.source != "local" and item.original and (
                                restore(old, item.original, before).text != restore(new, item.original, after).text):
                            counts["answers"] += 1
                            touched = True
                        continue
                    if item.status != "done":
                        pending += 1
                        continue
                    layers, _ = _cached_layers(item, on)
                    options = {"strict_config": item.strict_config, "item_id": item.id}
                    a, was_refused, old_trial = _trial(old, item.original, before, layers, **options)
                    b, is_refused, new_trial = _trial(new, item.original, after, layers, **options)
                    if was_refused or is_refused:
                        for index, reason in enumerate((was_refused, is_refused)):
                            if reason:
                                counts["unavailable"][index] += 1
                                counts["reasons"][index][reason] += 1
                        if was_refused != is_refused:
                            counts["items"] += 1
                            touched = True
                        continue
                    # Строгий текст меняет историю обеих проб только при успехе обеих.
                    old, new = old_trial, new_trial
                    if (a.sanitized, bool(a.blocked), bool(a.blocked_surrogates)) != (b.sanitized, bool(b.blocked), bool(b.blocked_surrogates)):
                        touched = True
                        counts["items"] += 1
                        counts["blocked"] += bool(b.blocked or b.blocked_surrogates) and not bool(a.blocked or a.blocked_surrogates)
                        counts["replacements"] += len(b.spans) - len(a.spans)
                        if user.id == user_id and len(own) < 10:
                            own.append({"before": a.sanitized, "after": b.sanitized})
                counts["chats"] += touched
                if touched and user.id != user_id:
                    owners.add(user.id)
        examples = runner.gold_examples(snap, "tuning")
        comparable = [
            e for e in examples if not e.strict_config or all(
                _trial(ChatState("eval", bytes(32)), e.text, s, strict_config=True)[0] is not None
                for s in (before, after)
            )
        ]
        old = runner.run(comparable, before, ["1-3"], None)["1-3"]
        new = runner.run(comparable, after, ["1-3"], None)["1-3"]
        quality = [{"title": title, "before": runner.share(*old.classes.get(title, (0, 0))),
                    "after": runner.share(*new.classes.get(title, (0, 0)))} for title in set(old.classes) | set(new.classes)]
        binding = _binding(snap, before_config, before, examples)
        # Возврат по снимку прежнего вида подставляет конфигурацию целиком: страница объясняет, почему удаляются
        # записи, добавленные после последнего применения.
        former = operation["kind"] == "undo" and "dictionary" in _undo(snap)
    # Оценка — в журнал (раздел 4 ТЗ, FR-11.2): вид правки и числа, без значений словаря.
    was, will = {r["id"] for r in before_config["dictionary"]}, {r["id"] for r in config["dictionary"]}
    repo.audit("settings_previewed", user_id, kind="import" if operation.get("import") else operation["kind"],
               policies=sum(event == "policy_changed" for event, _ in _changes(before_config, config)),
               added=sum(1 for r in config["dictionary"] if r["id"] not in was),
               removed=sum(1 for r in before_config["dictionary"] if r["id"] not in will),
               edited=len(listed(before_config, config)["edited"]))
    changes = listed(before_config, config)
    receipt = _issue(repo, user_id, binding, operation) if any(changes.values()) else None
    shown = len(owners) >= MIN_OWNERS
    return {"mine": mine, "others": others if shown else None, "owners": len(owners) if shown else None,
            "min_owners": MIN_OWNERS, "pending": pending, "frozen": frozen, "own": own, "quality": quality,
            "tuning_examples": len(comparable), "strict_skipped": len(examples) - len(comparable), "conflicts": conflict_changes(before_config, config),
            "receipt": receipt, "kind": operation["kind"], "changes": changes, "former": former}


def apply(repo, user_id, receipt):
    stale = "Настройки изменились или подтверждение истекло: оцените влияние ещё раз"
    with repo.lock:
        _prune_previews(repo, repo.clock.now().timestamp())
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
            repo.set_setting("settings.impact.version", str(int(repo.setting("settings.impact.version") or "0") + 1))
            repo.conn.execute("DELETE FROM policies")
            for type_, policy in config["policies"].items():
                repo.set_policy(EntityType(type_), Policy(policy))
            for row in changes["removed"]:
                repo.delete_dictionary(row["id"])
            stamps = repo.dictionary_timestamps()
            added = [repo._insert_dictionary(row["list"], row["value"], EntityType(row["type"]) if row["type"] else None,
                                             tuple(row["aliases"]), row["comment"], row.get("inflect", False),
                                              entry_id=row["id"], created_at=row.get("created_at") or next(stamps))
                     for row in changes["added"]]
            for _, row in changes["edited"]:
                repo.update_dictionary(row["id"], tuple(row["aliases"]), row["comment"], row.get("inflect", False))
            # Обратная правка сохраняет записи, добавленные мимо оценки после применения.
            undo = {"added": added, "removed": changes["removed"], "edited": [was for was, _ in changes["edited"]],
                    "policies": {type_: [was, policy] for type_, was, policy in changes["policies"]}}
            repo.set_setting(_UNDO, base64.b64encode(crypto.seal(repo.global_key, json.dumps(undo).encode(), _UNDO)).decode())
            for event, details in _changes(current, config, operation.get("import", False)):
                repo.audit(event, user_id, **details)
            repo.audit("settings_changed", user_id, section="shared", action="preview_applied")
        del repo.settings_previews[receipt]
        destination = operation.get("return")
        if destination and added and not destination.get("focus"):
            destination["focus"] = added[0]
        return destination
