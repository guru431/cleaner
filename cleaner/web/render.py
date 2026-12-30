"""Готовый HTML текстов с выделением. Единственное место, где разметка собирается из строк; содержимое экранируется."""
from __future__ import annotations

import bisect
from collections import Counter

from markupsafe import Markup, escape

from cleaner.core.entities import ops
from cleaner.core.leakcheck import Leak
from cleaner.core.match import find_forms
from cleaner.core.restore import Segment
from cleaner.core.types import ChatState
from cleaner.core.types import EntityType as T
from cleaner.native import rust
from cleaner.storage.repo import Item
from cleaner.web.i18n import identity

TYPE_NAMES = {
    T.PERSON: "Человек", T.ORG: "Организация", T.ADDRESS: "Адрес", T.EMAIL: "Почта", T.PHONE: "Телефон",
    T.BIRTHDATE: "Дата рождения", T.PASSPORT: "Паспорт", T.INN: "ИНН", T.SNILS: "СНИЛС", T.OGRN: "ОГРН",
    T.KPP: "КПП", T.OMS: "Полис ОМС", T.CARD: "Карта", T.BANK_ACCOUNT: "Банковский счёт", T.SECRET: "Секрет",
    T.ACCOUNT: "Учётная запись", T.IP: "IP-адрес", T.MAC: "MAC-адрес", T.HOST: "Узел", T.DOMAIN: "Домен",
    T.SID: "SID", T.DN: "DN", T.TERM: "Термин",
}

SEGMENT_NAMES = {
    "restored": "восстановлено",
    "altered": "восстановлено из искажённой записи",
    "derived": "выведено",
    "unknown": "неизвестная метка",
    "kept_by_policy": "не восстанавливается по политике",
    "foreign_link": "посторонняя ссылка",
}

# Кто нашёл фрагмент (spans[*].sources) — в порядке слоёв; так их называют экран проверки и его фильтры.
SOURCE_NAMES = {
    "manual": "вручную — решение пользователя в этом чате",
    "rules": "слой 1 — правила",
    "secrets": "слой 2 — секреты",
    "infra": "слой 3 — инфраструктура",
    "dict": "слой 3 — словарь организации, шаблоны, известные значения чата",
    "ner": "слой 4 — модели распознавания имён",
    "llm": "слой 5 — локальная модель",
}

Mark = tuple[int, int, dict[str, str]]     # начало, конец, атрибуты <mark>; имена атрибутов — только из этого модуля


def highlight(text: str, marks: list[Mark]) -> Markup:
    """Текст с участками <mark>. При пересечении утечка имеет приоритет над другими метками."""
    if rust is not None:
        return Markup(rust.highlight(text, marks))
    leaks = []
    for start, end, attrs in sorted((mark for mark in marks if mark[2].get("class") == "leak"), key=lambda mark: mark[:2]):
        if end <= start:
            continue
        if leaks and start <= leaks[-1][1]:
            previous, limit, label = leaks[-1]
            leaks[-1] = (previous, max(limit, end), label)
        else:
            leaks.append((start, end, attrs))
    if leaks:
        fragments = leaks.copy()
        ends = [end for _, end, _ in leaks]
        for start, end, attrs in marks:
            if attrs.get("class") == "leak":
                continue
            index = bisect.bisect_right(ends, start)
            while index < len(leaks) and leaks[index][0] < end:
                left, right, _ = leaks[index]
                if start < left:
                    fragments.append((start, left, attrs))
                start = right
                index += 1
            if start < end:
                fragments.append((start, end, attrs))
        marks = fragments
    pieces: list[Markup] = []
    position = 0
    for start, end, attrs in sorted(marks, key=lambda mark: (mark[0], -mark[1])):
        if start < position or end <= start:
            continue
        rendered = "".join(f' {name}="{escape(value)}"' for name, value in attrs.items())
        pieces += [escape(text[position:start]), Markup(f"<mark{rendered}>"), escape(text[start:end]), Markup("</mark>")]
        position = end
    pieces.append(escape(text[position:]))
    return Markup("").join(pieces)


Blocked = frozenset[tuple[int, int]]       # места в оригинале фрагментов и вставленных замен, блокирующих выдачу


def blocked_at(blocked: list[dict]) -> Blocked:
    """Места из InputView.blocked: блокирует фрагмент, а не сущность — у одной сущности фрагмент со скрытой в нём
    находкой строже (held) блокирует, а другой нет."""
    return frozenset((entry["start"], entry["end"]) for entry in blocked)


def _entity_mark(start: int, end: int, span: dict, state: ChatState, blocked: Blocked = frozenset(), *, tr=identity) -> Mark:
    entity = state.entities.get(span["entity_id"])
    code = entity.type.value if entity else "X"
    name = tr(TYPE_NAMES[entity.type]) if entity else "?"
    classes = f"t-{code}" + (" blocked" if (span["start"], span["end"]) in blocked else "")
    return start, end, {
        "class": classes, "data-entity": span["entity_id"], "data-occurrence": f"{span['start']}:{span['end']}",
        "title": f"{name}: {span['surrogate']}",
    }


def original_marks(item: Item, state: ChatState, blocked: Blocked = frozenset(), *, tr=identity) -> list[Mark]:
    """Заменённые фрагменты оригинала: цвет по типу, id сущности для парной подсветки (FR-6.1)."""
    marks = [_entity_mark(span["start"], span["end"], span, state, blocked, tr=tr) for span in item.spans]
    marks.extend(
        (notice["start"], notice["end"], {"class": "blocked", "title": tr("Замена сущности с политикой «блокировать»")})
        for notice in item.notices if (notice["start"], notice["end"]) in blocked
    )
    return marks


def sanitized_marks(
    item: Item, state: ChatState, leaks: list[Leak], blocked: Blocked = frozenset(), *, tr=identity,
) -> list[Mark]:
    """Те же фрагменты в очищенном тексте (со сдвигом на разницу длин), вставленные замены заблокированных сущностей и
    оригиналы, найденные проверкой утечек."""
    marks: list[Mark] = []
    if rust is not None:
        spans, held = rust.project_marks(
            [(s["start"], s["end"], len(s["surrogate"])) for s in item.spans],
            [(n["start"], n["end"]) for n in item.notices if (n["start"], n["end"]) in blocked],
        )
        marks = [_entity_mark(a, b, item.spans[i], state, blocked, tr=tr) for i, a, b in spans]
        marks.extend((a, b, {"class": "blocked", "title": tr("Замена сущности с политикой «блокировать»")})
                     for a, b in held)
        marks.extend((leak.start, leak.end, {"class": "leak", "title": tr("Оригинал в очищенном тексте")})
                     for leak in leaks)
        return marks
    shift = 0
    ends, shifts = [], []           # конец каждого фрагмента в оригинале и сдвиг после него
    for span in sorted(item.spans, key=lambda s: s["start"]):
        start = span["start"] + shift
        marks.append(_entity_mark(start, start + len(span["surrogate"]), span, state, blocked, tr=tr))
        shift += len(span["surrogate"]) - (span["end"] - span["start"])
        ends.append(span["end"])
        shifts.append(shift)
    for notice in item.notices:
        # Вставленная замена стоит в очищенном тексте как есть — со сдвигом фрагментов перед ней (с ней они не пересекаются).
        if (notice["start"], notice["end"]) in blocked:
            i = bisect.bisect_right(ends, notice["start"]) - 1
            start = notice["start"] + (shifts[i] if i >= 0 else 0)
            title = tr("Замена сущности с политикой «блокировать»")
            marks.append((start, start + notice["end"] - notice["start"], {"class": "blocked", "title": title}))
    marks += [(leak.start, leak.end, {"class": "leak", "title": tr("Оригинал в очищенном тексте")}) for leak in leaks]
    return marks


OPENED = "Открыто по решению пользователя"


def opened_marks(text: str, state: ChatState, marks: list[Mark], *, tr=identity) -> list[Mark]:
    """Значения, с которых пользователь снял замену (правила unmask чата): без метки их видно только по счётчику. Поиск
    — как у проверки утечек (целыми словами); вхождение, которое задевает другую метку панели (часть замены
    «domain-1.example» при открытом «domain»), не выделяется — иначе highlight пропустил бы ту метку. В атрибутах —
    только подпись, без значения."""
    values = ops.unmasked(state)
    if not values:
        return []
    if rust is not None:
        hits = find_forms(text, [(value, "letters", None) for value in values])
        opened = rust.opened_marks([(a, b) for a, b, _ in marks], [(a, b) for a, b, _ in hits])
        return [(a, b, {"class": "opened", "title": tr(OPENED)}) for a, b in opened]
    taken = sorted((start, end) for start, end, _ in marks)
    starts, reach = [start for start, _ in taken], []
    for _, end in taken:
        reach.append(max(end, reach[-1]) if reach else end)        # самый дальний конец меток, начатых не позже
    result: list[Mark] = []
    for start, end, _ in find_forms(text, [(value, "letters", None) for value in values]):
        i = bisect.bisect_left(starts, end) - 1
        if i < 0 or reach[i] <= start:
            result.append((start, end, {"class": "opened", "title": tr(OPENED)}))
    return result


def leak_marks(leaks: list[Leak], *, tr=identity) -> list[Mark]:
    """Оригиналы, найденные проверкой утечек в исходящем тексте (FR-8.7)."""
    return [(leak.start, leak.end, {"class": "leak", "title": tr("Оригинал в исходящем тексте")}) for leak in leaks]


ROLE_NAMES = {"system": "Инструкция", "user": "Вопрос", "assistant": "Ответ модели"}


def dialogue_heading(role: str, *, tr=identity) -> str:
    return f"=== {tr(ROLE_NAMES[role])} ===\n"


def dialogue(system: str, messages: list[tuple[str, str]], leaks: list[tuple[int, Leak]], *, tr=identity) -> Markup:
    """Очищенный диалог одним текстом для переноса вручную: роли — строками-заголовками, оригиналы, найденные проверкой
    утечек (номер сообщения, -1 — системная часть), выделены. Кнопка копирует textContent — этот же текст без разметки."""
    def part(number: int, role: str, text: str) -> Markup:
        found = [leak for index, leak in leaks if index == number]
        return escape(dialogue_heading(role, tr=tr)) + highlight(text, leak_marks(found, tr=tr))

    parts = [part(-1, "system", system)] + [part(number, role, text) for number, (role, text) in enumerate(messages)]
    return Markup("\n\n").join(parts)


def restored_marks(segments: list[Segment], *, tr=identity) -> list[Mark]:
    return [(s.start, s.end, {"class": f"r-{s.kind}", "title": tr(SEGMENT_NAMES.get(s.kind, s.kind)),
                              **({"data-result-type": s.type} if s.type else {})}) for s in segments]


def surrogates_by_entity(state: ChatState) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for text, surrogate in state.surrogates.items():
        result.setdefault(surrogate.entity_id, []).append(text)
    return result


def summary(item: Item, state: ChatState) -> list[tuple[str, int]]:
    """Число замен по типам (FR-6.7), самые частые первыми."""
    counts = Counter(state.entities[s["entity_id"]].type for s in item.spans if s["entity_id"] in state.entities)
    ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0].value))
    return [(TYPE_NAMES[type_], count) for type_, count in ordered]
