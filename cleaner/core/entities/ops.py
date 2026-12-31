"""Правки пользователя над состоянием чата. Действуют при следующей очистке."""
from __future__ import annotations


from cleaner.core import surrogates
from cleaner.core.entities import netmap
from cleaner.core.entities.names import FIXED_RANK
from cleaner.core.types import STRICT_TYPES, ChatRule, ChatState, Entity, EntityType, Settings
from cleaner.native import rust


def unmasked(state: ChatState) -> frozenset[str]:
    """Значения, открытые правилом пользователя «открыть» (FR-6.2), в нижнем регистре: «открыто по решению пользователя»."""
    return frozenset(rust.unmasked(state.rules))


def open_values(state: ChatState, settings: Settings) -> frozenset[str]:
    """Все открытые значения: список «никогда не скрывать» (FR-3.6) и правила «открыть» (FR-6.2), в нижнем регистре."""
    return settings.never | unmasked(state)


def mask(state: ChatState, value: str, type_: EntityType, bounds: str = "none") -> None:
    """Скрывать значение во всех текстах чата. Выделенное пользователем ищется где угодно (5.4)."""
    rust.put_chat_rule(state.rules, ChatRule("mask", value, type_, bounds))
    return


def unmask(state: ChatState, value: str) -> None:
    """Снять замену со значения во всех текстах чата. Прежняя замена остаётся восстановимой."""
    rust.put_chat_rule(state.rules, ChatRule("unmask", value))
    return


def set_restore_value(state: ChatState, entity_id: str, value: str) -> None:
    entity = state.entities[entity_id]
    entity.restore_value = value
    entity.restore_rank = FIXED_RANK        # разбор имён больше не меняет значение, заданное пользователем


def split_person(state: ChatState, item_id: str, occurrences: set[str], value: str, type_: EntityType = EntityType.PERSON) -> None:
    """Assign selected occurrences to a separate entity without modifying earlier labels."""
    rust.split_occurrences(state, item_id, occurrences, value, type_, Entity, FIXED_RANK)
    return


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
    rust.retype_entity(state, entity_id, new_type, (Entity, ChatRule), (FIXED_RANK, STRICT_TYPES, netmap.MAPPED_DOTTED))
    return


def merge_entities(state: ChatState, keep_id: str, drop_id: str) -> None:
    """Дальше оба значения получают замену сущности keep."""
    rust.merge_entities(state, keep_id, drop_id)
    return


def revert(state: ChatState, before: ChatState) -> None:
    """Отменить правку: правила, объединения и сущности — как в снимке before, сделанном до неё.

    Выданное правкой не забывается (FR-5.2: одна сущность — одна замена). Тексты с её заменами могли уже уйти, и
    номер, вернувшийся в счётчик, достался бы другой сущности, а ответ облака восстановился бы чужим значением.
    Поэтому сущности, которых в снимке нет, остаются без написаний — не ищутся, но их замены восстанавливаются, как у
    сущности после смены типа (retype); замены, номера и подсети — объединением со снимком."""
    rust.revert_entities(state, before, surrogates.held_types(state), surrogates.held_types(before))
    return
