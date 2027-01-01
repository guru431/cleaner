"""Слой 4: модели распознавания имён (раздел 5.5). Здесь — разбор находок; сами модели — в ner_models.py."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from cleaner.core.detect.base import DetectContext
from cleaner.core.entities.names import animate, common_nouns
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "ner"
THRESHOLD = 0.25          # низкий порог — в пользу полноты (раздел 5.5)

# Метка модели -> категория. Метки, которых здесь нет (EMAIL, PHONE, INN, SNILS, OMS, CREDIT_CARD, PASSPORT,
# IP_ADDRESS, URL), надёжнее находят слои 1–3: находки модели по ним отбрасываются.
_CATEGORY = {
    "FIRST_NAME": "person", "LAST_NAME": "person", "MIDDLE_NAME": "person", "name": "person",
    "organization": "org",
    "location address": "address",
    "STREET": "street", "HOUSE": "street",
    "COUNTRY": "place", "REGION": "place", "DISTRICT": "place", "CITY": "place",
    # Номера документов без своего типа в ТЗ и без правила в слоях 1–3.
    "DRIVER_LICENSE": "document", "MILITARY_ID": "document", "BIRTH_CERTIFICATE": "document",
}
ADDRESS_GAP_MAX = 40


@dataclass(frozen=True)
class Found:
    """Находка одной модели: позиции в тексте, метка модели как есть, уверенность."""

    start: int
    end: int
    label: str
    score: float


class Tagger(Protocol):
    def tag(self, text: str, *, progress=None) -> list[Found]: ...


def windows(
    text: str, size: int = 200, overlap: int = 40, *,
    splitter: Callable[[str], Iterable[tuple[str, int, int]]] | None = None,
) -> list[tuple[int, int]]:
    """Окна по токенам модели с перекрытием и смещениями в исходном тексте."""
    tokens = [(start, end) for _, start, end in splitter(text)] if splitter is not None else None
    return rust.model_windows(text, size, overlap, tokens)


# Не организации, хотя GLiNER при пороге 0,25 называет их так, заглавными и без названия рядом: номера документов
# и реестры, страховки, налоги и режимы налогообложения, ЖКХ, а также организационно-правовая форма сама по себе
# («ИП», «ООО»; форма с названием в кавычках — правило orgs.py, формы — те же, что там). На открытых наборах это
# самый частый шум ORG. Государственные органы (ФНС, ПФР, МВД, ГИБДД, МФЦ) — организации и сюда не входят: их
# открывает словарь «никогда не скрывать» (раздел 5.5 ТЗ), а не модель.
# Сверх этого замер 15.10.2026 на тех же наборах нашёл: документ с обычным словом («полис ОМС», «ИНН юрлица»),
# экзамены, анализы и происшествия, слова ИТ, страны, обычное существительное с заглавной буквы («Банк ответил»,
# «Сервер упал»). Только целой находкой: «Банк «Восток»», «Правительство РФ», «фонд ОМС» остаются. «Система» и
# «Центр» сюда не входят: бывают названиями (АФК «Система»).
_NOT_ORGANISATIONS = frozenset({
    "снилс", "инн", "кпп", "огрн", "огрнип", "бик", "окпо", "оквэд", "октмо", "окато", "егрюл", "егрип", "егрн",
    "птс", "стс", "ву", "эцп", "кэп", "укэп", "фио", "паспорт", "тс", "пдн",
    "омс", "дмс", "осаго", "каско", "полис омс", "полис дмс", "полис осаго", "полис каско",
    "инн юрлица", "инн физлица", "инн организации", "огрн организации", "юрлицо", "юрлица", "физлицо", "физлица",
    "ндс", "ндфл", "усн", "енвд", "псн", "осно", "есхн", "нпд", "енс", "енп", "аусн", "жкх", "жку",
    "егэ", "огэ", "гиа", "дтп", "орз", "орви", "узи", "мрт", "пцр", "бцж",
    "ии", "ai", "it", "ит", "hr", "pr", "smm", "crm", "llm", "jwt", "смс", "sms", "тз", "пк",
    "сша", "рф", "оаэ", "вов", "сво",
    "банк", "bank", "сервер", "компания", "организация", "фирма", "офис", "филиал", "отдел", "бухгалтерия",
    "администрация", "магазин", "налоговая",
    "ооо", "оао", "зао", "пао", "нао", "ао", "ип", "фгуп", "фгбу", "фгбоу", "гуп", "муп", "гбу", "мбу", "ано", "нко",
    "тоо", "тсж", "снт", "общество с ограниченной ответственностью", "акционерное общество",
    "публичное акционерное общество", "непубличное акционерное общество", "закрытое акционерное общество",
    "открытое акционерное общество", "llc", "ltd", "inc", "gmbh", "jsc", "plc",
})
_TABLE_WORDS = frozenset("месяц продажи товар цена количество стоимость сумма".split())
_MONTHS = frozenset("январь февраль март апрель май июнь июль август сентябрь октябрь ноябрь декабрь".split())


def identifier(text: str, span: Span) -> bool:
    """PERSON или ORG, похожий на пароль («sunflower77»); слово берётся целиком — модель может пометить «sunflower»
    внутри «sunflower77»."""
    return span.type in (EntityType.PERSON, EntityType.ORG) and rust.model_passwords(text, [(span.start, span.end)])[0]


def visible(text: str, spans: list[Span]) -> list[Span]:
    """Перед слоем 5 оставляем значения, похожие на пароль, доступными для распознавания."""
    return rust.visible_model_hits(text, spans)


def _noun(value: str, inanimate: bool) -> bool:
    return common_nouns(value) and (not inanimate or not animate(value.lower()))


class NerLayer:
    """Обе модели проходят по всему тексту, находки складываются (раздел 5.5)."""

    name = name

    def __init__(self, taggers: Sequence[Tagger], progress=None):
        self.progress = progress
        self.taggers = tuple(taggers)

    def detect(self, text: str, ctx: DetectContext | None = None) -> list[Span]:
        lists = (_NOT_ORGANISATIONS, _TABLE_WORDS, _MONTHS)
        return rust.detect_ner(text, (self.taggers, self.progress), _CATEGORY, THRESHOLD, lists,
                               ADDRESS_GAP_MAX, (_noun, Span, EntityType))
