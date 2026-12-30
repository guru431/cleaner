"""Правки пользователя над состоянием чата. Действуют при следующей очистке."""
from __future__ import annotations

from uuid import uuid4

from cleaner.core import surrogates
from cleaner.core.entities import netmap
from cleaner.core.entities.names import FIXED_RANK
from cleaner.core.types import STRICT_TYPES, ChatRule, ChatState, Entity, EntityType, Settings
from cleaner.native import rust


def unmasked(state: ChatState) -> frozenset[str]:
    """Значения, открытые правилом пользователя «открыть» (FR-6.2), в нижнем регистре: «открыто по решению пользователя»."""
    if rust is not None:
        return frozenset(rust.unmasked(state.rules))
    return frozenset(rule.value.lower() for rule in state.rules if rule.action == "unmask")


def open_values(state: ChatState, settings: Settings) -> frozenset[str]:
    """Все открытые значения: список «никогда не скрывать» (FR-3.6) и правила «открыть» (FR-6.2), в нижнем регистре."""
    return settings.never | unmasked(state)


def _forget(state: ChatState, value: str) -> None:
    state.rules[:] = [rule for rule in state.rules if rule.value.lower() != value.lower()]


def mask(state: ChatState, value: str, type_: EntityType, bounds: str = "none") -> None:
    """Скрывать значение во всех текстах чата. Выделенное пользователем ищется где угодно (5.4)."""
    if rust is not None:
        rust.put_chat_rule(state.rules, ChatRule("mask", value, type_, bounds))
        return
    _forget(state, value)
    state.rules.append(ChatRule("mask", value, type_, bounds))


def unmask(state: ChatState, value: str) -> None:
    """Снять замену со значения во всех текстах чата. Прежняя замена остаётся восстановимой."""
    if rust is not None:
        rust.put_chat_rule(state.rules, ChatRule("unmask", value))
        return
    _forget(state, value)
    state.rules.append(ChatRule("unmask", value))


def set_restore_value(state: ChatState, entity_id: str, value: str) -> None:
    entity = state.entities[entity_id]
    entity.restore_value = value
    entity.restore_rank = FIXED_RANK        # разбор имён больше не меняет значение, заданное пользователем


def split_person(state: ChatState, item_id: str, occurrences: set[str], value: str, type_: EntityType = EntityType.PERSON) -> None:
    """Assign selected occurrences to a separate entity without modifying earlier labels."""
    if rust is not None:
        rust.split_occurrences(state, item_id, occurrences, value, type_, Entity, FIXED_RANK)
        return
    identifier = uuid4().hex
    number = state.counters.get(type_.value, 0) + 1
    state.counters[type_.value] = number
    state.entities[identifier] = Entity(identifier, type_, number, f"occurrence:{identifier}", value, "manual",
                                        restore_rank=FIXED_RANK)
    state.person_splits.setdefault(item_id, {}).update(dict.fromkeys(occurrences, identifier))


def _original(state: ChatState, entity: Entity) -> str:
    """Значение из текста, которому выдана подмена сущности. Значение для восстановления мог задать пользователь."""
    for slot, fake in state.issued.items():
        surrogate = state.surrogates.get(fake)
        if slot.startswith(f"{entity.id}|") and surrogate is not None and surrogate.original:
            return surrogate.original
    return entity.restore_value


def retype(state: ChatState, entity_id: str, new_type: EntityType) -> None:
    """Сменить тип: написания переходят в правила с новым типом, старая метка остаётся в таблице.
    У средней части имени узла написаний нет (отдельно она не ищется) — в правило идёт её значение из текста."""
    if rust is not None:
        rust.retype_entity(state, entity_id, new_type, (Entity, ChatRule), (FIXED_RANK, STRICT_TYPES, netmap.MAPPED_DOTTED))
        return
    entity = state.entities[entity_id]
    # Правило ищет то же, что искали до смены типа: значение правила — как прежде (выделенное — где угодно),
    # остальное — с границами известных значений прежнего типа. Без границ часть имени «corp» скрывала бы
    # «Corporate», а «db-corp-02.contoso.ru» поглощала целиком (5.4).
    if new_type is entity.type:
        return
    kept = {rule.value.lower(): rule.bounds for rule in state.rules if rule.action == "mask"}
    bounds = "strict" if entity.type in STRICT_TYPES else "letters"
    for form in entity.forms or [_original(state, entity)]:
        mask(state, form, new_type, kept.get(form.lower(), bounds))
    if entity.forms and (entity.id in state.key_alias.values() or entity.restore_rank == FIXED_RANK):
        from cleaner.core.entities.resolve import entity_key

        keys = [entity_key(new_type, form, written=state.written) for form in entity.forms]
        target = state.entities.get(state.key_alias.get(f"{new_type.value}:{keys[0]}", ""))
        target = target or next((e for e in state.entities.values() if e.type is new_type and e.key == keys[0]), None)
        if target is None:
            number = state.counters.get(new_type.value, 0) + 1
            state.counters[new_type.value] = number
            target = Entity(uuid4().hex, new_type, number, keys[0], entity.restore_value, "manual")
            state.entities[target.id] = target
        target = _final(state, target)
        if entity.restore_rank == FIXED_RANK and target.restore_rank != FIXED_RANK:
            set_restore_value(state, target.id, entity.restore_value)
        for key in keys:
            state.key_alias[f"{new_type.value}:{key}"] = target.id
    entity.forms = []


def _final(state: ChatState, entity: Entity) -> Entity:
    """Сущность, в которую entity уже влита прежними объединениями, или она сама."""
    for _ in range(len(state.key_alias)):       # петля в таблице не зациклит
        target = state.entities.get(state.key_alias.get(f"{entity.type.value}:{entity.key}", ""))
        if target is None or target is entity:
            break
        entity = target
    return entity


def merge_entities(state: ChatState, keep_id: str, drop_id: str) -> None:
    """Дальше оба значения получают замену сущности keep."""
    if rust is not None:
        rust.merge_entities(state, keep_id, drop_id)
        return
    keep, drop = state.entities[keep_id], state.entities[drop_id]
    if keep.type is not drop.type:
        raise ValueError("объединять можно только сущности одного типа")
    # Уже влитая сущность своей замены не выдаёт: объединение идёт с той, куда её влили, иначе
    # цепочка merge(a, b), merge(b, c) оставила бы c под меткой b, которой в тексте уже нет.
    keep, drop = _final(state, keep), _final(state, drop)
    if keep is drop:
        return
    keep.forms += [form for form in drop.forms if form not in keep.forms]
    drop.forms = []
    for role, value in drop.parts.items():
        keep.parts.setdefault(role, value)
    for value in [*drop.parts.values(), *drop.words]:
        if value not in keep.words and value not in keep.parts.values():
            keep.words.append(value)        # упоминания обоих написаний находят оставленную сущность (5.9)
    for key, target in state.key_alias.items():
        if target == drop.id:
            state.key_alias[key] = keep.id      # прежние объединения ведут туда же
    state.key_alias[f"{drop.type.value}:{drop.key}"] = keep.id


def revert(state: ChatState, before: ChatState) -> None:
    """Отменить правку: правила, объединения и сущности — как в снимке before, сделанном до неё.

    Выданное правкой не забывается (FR-5.2: одна сущность — одна замена). Тексты с её заменами могли уже уйти, и
    номер, вернувшийся в счётчик, достался бы другой сущности, а ответ облака восстановился бы чужим значением.
    Поэтому сущности, которых в снимке нет, остаются без написаний — не ищутся, но их замены восстанавливаются, как у
    сущности после смены типа (retype); замены, номера и подсети — объединением со снимком."""
    if rust is not None:
        rust.revert_entities(state, before, surrogates.held_types(state), surrogates.held_types(before))
        return
    created = {key: entity for key, entity in state.entities.items() if key not in before.entities}
    for entity in created.values():
        entity.forms = []
    state.surrogate_held = {
        key: types for key, types in surrogates.held_types(state).items() if key not in before.surrogates
    } | surrogates.held_types(before)
    state.entities = before.entities | created
    state.surrogates = state.surrogates | before.surrogates
    state.issued = state.issued | before.issued
    state.rules = before.rules
    state.person_splits = before.person_splits
    state.key_alias = before.key_alias
    state.foreign_labels = state.foreign_labels | before.foreign_labels
    state.counters = {
        type_: max(state.counters.get(type_, 0), before.counters.get(type_, 0))
        for type_ in state.counters.keys() | before.counters.keys()
    }
    state.net6 = state.net6 | before.net6
