"""Проверка утечек: нет ли в тексте, который уходит наружу, известных оригиналов."""
from __future__ import annotations

import bisect
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace

from cleaner.core import surrogates
from cleaner.core.entities import netmap, ops
from cleaner.core.match import DIGIT_TYPES, Digits, Forms, digit_keys
from cleaner.core.types import STRICT_TYPES, ChatState, DictEntry, EntityType, Policy, Settings
from cleaner.native import rust

# Записи адресов — как их находит слой 3: IPv4 (и с нулями впереди, и через «\.» или «\\.») с длиной префикса и без, IPv6
# в любой записи, в том числе сразу за подписью («Source:2a00:…»; подпись в запись не входит). У IPv6 берётся и длина
# префикса: сеть из правила пользователя записана с ней. Каждая попытка ограничена словом, и поиск линеен.
_ADDRESS = re.compile(
    r"(?<![\w.])\d{1,3}(\\{0,2}\.)\d{1,3}\1\d{1,3}\1\d{1,3}(?:/\d{1,2})?(?!\w|\\{0,2}\.\d)"
    r"|(?<![\w:.])(?:(?=\w*[^\W\dA-Fa-f])\w+:|\w{5,}:)?"
    r"(?P<v6>(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?P<length>/\d{1,3})?(?![\w:])"
)


@dataclass(frozen=True)
class Leak:
    start: int
    end: int
    entity_id: str | None      # None — значение из словаря организации


def _mode(type_: EntityType) -> str:
    return "strict" if type_ in STRICT_TYPES else "letters"


def _other_notations(
    text: str, keys: dict[str, str | None], state: ChatState, found: set[Leak],
) -> set[Leak]:
    """Адреса IP в записи, которой нет среди написаний: «2a00:1450:4010:0:0:0:0:65» при известном
    «2A00:1450:4010:0::0065», «010.001.002.005» при «10.1.2.5». Каждая запись адреса в тексте сводится к
    каноническому виду и сравнивается с ключами словарём. Запись, которую уже нашло написание, второй находкой не
    становится; запись выданной подмены — подмена, как на шаге 1 (её IPv4 с нулями впереди Finder не вырезает)."""
    spans = sorted((leak.start, leak.end) for leak in found)
    starts = [start for start, _ in spans]
    reach: list[int] = []               # самый дальний конец находок, начатых не позже каждой
    for _, end in spans:
        reach.append(max(end, reach[-1]) if reach else end)
    fakes: set[str] | None = None
    parsed: dict[str, set[str]] = {}    # разбор адреса дорог, а одна запись в тексте обычно повторяется
    leaks: set[Leak] = set()
    for m in _ADDRESS.finditer(text):
        token, start = m.group(), m.start()
        if m.group("v6") is not None:
            token, start = m.group("v6"), m.start("v6")
            if m.group("length"):
                token += m.group("length")
            elif token.endswith(":") and not token.endswith("::"):
                token = token[:-1]          # двоеточие после адреса — знак препинания («…::65: занят»)
        end = start + len(token)
        i = bisect.bisect_left(starts, end) - 1
        if i >= 0 and reach[i] > start:
            continue
        if token not in parsed:
            parsed[token] = netmap.canonical_forms(token)
        forms = parsed[token]
        # Сеть сравнивается сначала целиком: «10.1.2.0/24» — сущность сети, если она есть, а не адреса 10.1.2.0.
        key = next((form for form in sorted(forms, key=len, reverse=True) if form in keys), None)
        if key is None:
            continue
        if fakes is None:
            fakes = netmap.addresses(
                fake for fake, surrogate in state.surrogates.items() if surrogate.kind in ("ip", "ip6")
            )
        if not forms & fakes:
            leaks.add(Leak(start, end, keys[key]))
    return leaks


_Entities = tuple[tuple[str, ...], tuple[EntityType, ...], tuple[str | tuple[str, ...], ...]]  # id, тип, одиночная форма или несколько


@dataclass(frozen=True)
class _Index:
    """Таблицы проверки одного содержимого: открытые значения, написания сущностей и словаря, ключи адресов и цифровых
    значений (ключ сущности — раньше ключа словаря, у сущностей — первой по порядку). После сборки не меняются."""

    open_values: frozenset[str]
    opened: Forms[None]
    entities: Forms[str | None]
    always: Forms[None]
    entity_keys: dict[str, str]
    keys: dict[str, str | None]
    entity_digits: dict[str, str]
    digits: Digits[str | None]


# Таблицы последней проверки каждого чата (не больше _INDEXES чатов, как STATE_CACHE шлюза): на 20 000 сущностях их
# сборка стоила 0,3 с на проверку, а запрос шлюза проверяет дважды (pipeline и egress). Подпись — копия всего, из чего
# они собраны: написаний сущностей по порядку, словаря, выключенных политикой типов, открытых значений; таблицы собираются
# из неё же, а не из изменяемых списков состояния. Подпись равна прежней — таблицы прежние; отличается только новыми
# сущностями в конце — к прежним таблицам добавляются их написания (как при сборке с начала); иначе — сборка с начала.
_INDEXES = 8
_indexes: OrderedDict[str, tuple[tuple, _Index]] = OrderedDict()
_indexes_lock = threading.Lock()
_generation = 0


def forget_chat(chat_id: str) -> None:
    global _generation
    with _indexes_lock:
        _indexes.pop(chat_id, None)
        _generation += 1


def _index(state: ChatState, settings: Settings) -> _Index:
    from cleaner.core.cache import lease_of

    lease = lease_of(state)
    # Три кортежа, а не кортеж на сущность: кортежи строк сборщик мусора не отслеживает, и тысячи кортежей подписи в
    # памяти не удлиняют каждую полную сборку.
    values = state.entities.values()
    entities: _Entities = (
        tuple([entity.id for entity in values]), tuple([entity.type for entity in values]),
        tuple([entity.forms[0] if len(entity.forms) == 1 else tuple(entity.forms) for entity in values]),
    )
    rest = (
        tuple(settings.always),
        frozenset(type_ for type_, policy in settings.policies.items() if policy is Policy.OFF),
        ops.open_values(state, settings),
    )
    with _indexes_lock:
        cached = _indexes.get(state.chat_id) if lease.active else None
        generation = _generation
    if cached is not None and cached[0][1:] == rest:
        before, index = cached[0][0], cached[1]
        if before == entities:
            with _indexes_lock:
                if state.chat_id in _indexes:
                    _indexes.move_to_end(state.chat_id)
            return index
        count = len(before[0])
        if rust is not None and not rest[0] and index.base_size < len(entities[0]) <= 2 * index.base_size and all(
            now[:index.base_size] == was[:index.base_size] for now, was in zip(entities, before)
        ):
            # Keep one immutable base and rebuild only its tail. A dictionary
            # must follow every chat spelling, so use the full build with one.
            rows = _native_rows(tuple(column[index.base_size:] for column in entities))
            index = index.extended(set(rest[2]), rows, set(rest[1]))
        elif rust is None and count < len(entities[0]) and all(now[:count] == was for now, was in zip(entities, before)):
            index = _extend(index, tuple(now[count:] for now in entities), rest[1])
        else:
            index = _build(entities, *rest)
    else:
        index = _build(entities, *rest)
    with _indexes_lock:
        if generation != _generation or not lease.active:
            from cleaner.core.cache import clear_strings
            clear_strings()
            return index
        _indexes[state.chat_id] = ((entities, *rest), index)
        _indexes.move_to_end(state.chat_id)
        while len(_indexes) > _INDEXES:
            _indexes.popitem(last=False)
    return index


def _opened(open_values: frozenset[str]) -> Callable[[str, EntityType], bool]:
    opened_addresses: set[str] | None = None

    def opened(form: str, type_: EntityType) -> bool:
        """Написание открыто. Адрес — в любой записи, как его оставляет открытым merge: в списке «2a00:…:0:0:65», в
        тексте и у сущности — «2a00:…::65», и вырезать открытое значение по записи из текста не получится."""
        nonlocal opened_addresses
        if form.lower() in open_values:
            return True
        if type_ is not EntityType.IP:
            return False
        if opened_addresses is None:
            opened_addresses = netmap.addresses(open_values)
        return bool(netmap.canonical_forms(form) & opened_addresses)

    return opened


def _searched(
    pairs: Iterable[tuple[str | None, EntityType, Iterable[str]]], off: frozenset[EntityType],
    opened: Callable[[str, EntityType], bool],
) -> tuple[list[tuple[str, str, str | None]], dict[str, str | None], dict[str, str | None]]:
    """Написания, которые ищутся, ключи адресов и цифровых значений. Адрес IP сравнивается и по адресу, телефон, ИНН,
    паспорт и другие номера — по цифрам (match.digit_keys): написания — только записи, которые чат видел. Ключи —
    канонические записи тех же написаний, поэтому открытые и выключенные политикой не участвуют."""
    forms: list[tuple[str, str, str | None]] = []
    keys: dict[str, str | None] = {}
    digits: dict[str, str | None] = {}
    for payload, type_, values in pairs:
        if type_ in off:
            continue
        for form in (values,) if isinstance(values, str) else values:
            if not opened(form, type_):
                forms.append((form, _mode(type_), payload))
                key = netmap.canonical_key(form) if type_ is EntityType.IP else None
                if key is not None:
                    keys.setdefault(key, payload)
                for key in digit_keys(type_, form) if type_ in DIGIT_TYPES else ():
                    digits.setdefault(key, payload)
    return forms, keys, digits


def _native_rows(entities):
    return [(owner, kind, (v,) if isinstance(v, str) else v) for owner, kind, v in zip(*entities)]


def _build(
    entities: _Entities, always: tuple[DictEntry, ...], off: frozenset[EntityType], open_values: frozenset[str],
) -> _Index:
    if rust is not None:
        rows = _native_rows(entities)
        rows.extend((None, entry.type, (entry.value, *entry.aliases)) for entry in always)
        return rust.Leaks(set(open_values), rows, set(off))
    opened = _opened(open_values)
    entity_forms, entity_keys, entity_digits = _searched(zip(*entities), off, opened)
    always_forms, always_keys, always_digits = _searched(
        ((None, entry.type, (entry.value, *entry.aliases)) for entry in always), off, opened,
    )
    return _Index(
        open_values, Forms([(value, "letters", None) for value in open_values]), Forms(entity_forms),
        Forms(always_forms), entity_keys, always_keys | entity_keys, entity_digits, Digits(always_digits | entity_digits),
    )


def _extend(index: _Index, entities: _Entities, off: frozenset[EntityType]) -> _Index:
    """Таблицы index и сущностей entities после его сущностей — те же, что собранные с начала."""
    forms, keys, digits = _searched(zip(*entities), off, _opened(index.open_values))
    added = {key: payload for key, payload in keys.items() if key not in index.entity_keys}
    numbers = {key: payload for key, payload in digits.items() if key not in index.entity_digits}
    return replace(
        index, entities=index.entities.extended(forms), entity_keys=index.entity_keys | added, keys=index.keys | added,
        entity_digits=index.entity_digits | numbers, digits=index.digits.extended(numbers),
    )


def check(text: str, state: ChatState, settings: Settings) -> list[Leak]:
    index = _index(state, settings)
    if rust is not None:
        return [Leak(*hit) for hit in index.check(text, surrogates._tables_of(state).native)]
    # Выданные замены вырезаются: подмена может случайно совпасть с настоящим значением.
    remaining = text
    ranges = surrogates.find(state, text)
    if ranges:
        chars = list(text)
        for start, end in ranges:
            chars[start:end] = " " * (end - start)
        remaining = "".join(chars)
    # Открытое значение покрывает свои части, но не скрывает находку, выходящую за его границы.
    opened_starts: list[int] = []
    opened_ends: list[int] = []
    for start, end, _ in sorted(index.opened.find(remaining)):
        if not opened_ends or end > opened_ends[-1]:
            opened_starts.append(start)
            opened_ends.append(end)

    def outside_open(start: int, end: int) -> bool:
        position = bisect.bisect_right(opened_starts, start) - 1
        return position < 0 or end > opened_ends[position]

    # Одно место — одна утечка: значение, которое нашли и написание сущности, и словарь, удваивало счётчик утечек
    # (LeakDetected). Сущность важнее словаря — по ней видно, чьё значение ушло; из сущностей — первая по порядку.
    places: dict[tuple[int, int], Leak] = {}
    for start, end, payload in index.entities.find(remaining):
        if outside_open(start, end):
            places.setdefault((start, end), Leak(start, end, payload))
    for start, end, _ in index.always.find(remaining):
        if outside_open(start, end):
            places.setdefault((start, end), Leak(start, end, None))
    found = set(places.values())
    if index.keys:
        found.update(leak for leak in _other_notations(remaining, index.keys, state, found)
                     if outside_open(leak.start, leak.end))
    if index.digits.keys:
        # Номер в другой записи: «9031112233» при известном «+7 (903) 111-22-33». Найденное написанием — уже находка.
        found |= {
            Leak(start, end, payload)
            for start, end, payload in index.digits.find(remaining, [(leak.start, leak.end) for leak in found])
            if outside_open(start, end)
        }
    return sorted(found, key=lambda leak: (leak.start, leak.end))
