"""Готовый HTML текстов с выделением. Единственное место, где разметка собирается из строк; содержимое экранируется."""
from __future__ import annotations


from markupsafe import Markup

from cleaner.core.leakcheck import Leak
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
    return Markup(rust.highlight(text, marks))


Blocked = frozenset[tuple[int, int]]       # места в оригинале фрагментов и вставленных замен, блокирующих выдачу


def original_marks(item: Item, state: ChatState, blocked: Blocked = frozenset(), *, tr=identity) -> list[Mark]:
    """Заменённые фрагменты оригинала: цвет по типу, id сущности для парной подсветки (FR-6.1)."""
    return rust.review_marks(item, state.entities, set(blocked), None, TYPE_NAMES, tr)


def sanitized_marks(
    item: Item, state: ChatState, leaks: list[Leak], blocked: Blocked = frozenset(), *, tr=identity,
) -> list[Mark]:
    """Те же фрагменты в очищенном тексте (со сдвигом на разницу длин), вставленные замены заблокированных сущностей и
    оригиналы, найденные проверкой утечек."""
    return rust.review_marks(item, state.entities, set(blocked), [(s.start, s.end) for s in leaks], TYPE_NAMES, tr)


OPENED = "Открыто по решению пользователя"


ROLE_NAMES = {"system": "Инструкция", "user": "Вопрос", "assistant": "Ответ модели"}


def restored_marks(segments: list[Segment], *, tr=identity) -> list[Mark]:
    return rust.restored_marks(segments, SEGMENT_NAMES, tr)


def surrogates_by_entity(state: ChatState) -> dict[str, list[str]]:
    return rust.surrogate_names(state.surrogates)


def summary(item: Item, state: ChatState) -> list[tuple[str, int]]:
    """Число замен по типам (FR-6.7), самые частые первыми."""
    return rust.review_summary(item.spans, state.entities, TYPE_NAMES)
