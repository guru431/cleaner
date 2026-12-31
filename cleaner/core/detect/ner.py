"""Слой 4: модели распознавания имён (раздел 5.5). Здесь — разбор находок; сами модели — в ner_models.py."""
from __future__ import annotations

import re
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
# Адреса GLiNER («location address») здесь нет: это часть адреса наравне с частями русской модели (_addresses).
_TYPES = {"person": EntityType.PERSON, "org": EntityType.ORG, "document": EntityType.PASSPORT}
ADDRESS_GAP_MAX = 40
# Адрес GLiNER — адрес и без улицы: открытые наборы размечают адресом и место («в Москве», «на Мойке»), и правило
# русской модели «город сам не скрывается» снизило бы полноту «Организаций и почтовых адресов» на hivetrace с 0,886
# до 0,858. Кроме находки с числом, которое не похоже на дом: «location address» GLiNER называет и «1С». Дом — число
# отдельным словом («Ленина 5», «10 Downing St»), от двух цифр («12к1»; номер документа тоже остаётся скрытым — слои 1–3
# без контекста его не находят) или слово улицы рядом с номером («ул. Мира 5А»).
_HOUSE = re.compile(
    r"\d{2}|(?<![^\W\d_])\d(?![^\W\d_])"
    r"|\b(?:ул|улиц\w*|пр|просп|пр-т|проспект\w*|пер|переул\w*|ш|шоссе|наб|набережн\w*|б-р|бульвар\w*|пл|площад\w*"
    r"|проезд\w*|тупик\w*|алле[яиюе]|мкр|микрорайон\w*|street|st|avenue|ave|road|rd|lane|ln|boulevard|blvd|drive|dr)\b",
    re.IGNORECASE,
)
_WORD = re.compile(r"\S+")
# Строчные буквы вплотную к цифрам — пароль: «sunflower77», «Qwerty2024». Не серия документа «АА1234567» и не логин
# или имя через подчёркивание («ivanov_test», «ИВАНОВА_МАРИЯ»): слой 5 их пропускает, а без находки слоя 4 они
# открыты (замер слоёв 1–5 на открытых наборах: три номера документов и одно имя).
_IDENTIFIER = re.compile(r"[a-zа-яё]{3}\d")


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


def _joined(found: list[Found]) -> list[Found]:
    """Обрывки одной сущности (модель начинает её заново посреди слова) и повторы из перекрытых окон — одна находка."""
    out: list[Found] = []
    for item in sorted(found, key=lambda f: (f.start, f.end)):
        last = out[-1] if out else None
        if last is not None and _CATEGORY[last.label] == _CATEGORY[item.label] and item.start <= last.end:
            out[-1] = Found(last.start, max(last.end, item.end), last.label, max(last.score, item.score))
        else:
            out.append(item)
    return out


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
_EDGE = " \t\r\n.,;:!?\"'«»„“”()"


_SOFTWARE = re.compile(r"(?:Ubuntu|Excel|PostgreSQL|Microsoft Teams|Zoom)(?:\s+\d+(?:\.\d+)*)?", re.I)
_COLUMN = re.compile(r"(?:столб(?:ец|ц[аеуы])\s+)?(?P<column>[A-Z]{1,3})(?:\.\s*Даты)?")
_TABLE_WORDS = frozenset("месяц продажи товар цена количество стоимость сумма".split())
_MONTHS = frozenset("январь февраль март апрель май июнь июль август сентябрь октябрь ноябрь декабрь".split())
_SEPARATOR = re.compile(r"\s*\|?\s*:?-{3,}:?\s*\|")


# Перед началом предложения — конец предыдущего («.», «!», «?», «…») или перевод строки; между ними — пробелы,
# кавычки, скобки, тире и знаки списка. Точка после слова до четырёх букв — сокращение («проф. Лебедь», «исп. Берёза»).
_OPENERS = "\"'«„“([—–-•*"
_SENTENCE_END = ".!?…"
_ABBREVIATION = 4
_LETTERS = re.compile(r"[^\W\d_]+")
_RUSSIAN_PERSON = frozenset({"FIRST_NAME", "LAST_NAME", "MIDDLE_NAME"})


def identifier(text: str, span: Span) -> bool:
    """PERSON или ORG, похожий на пароль («sunflower77»); слово берётся целиком — модель может пометить «sunflower»
    внутри «sunflower77»."""
    return span.type in (EntityType.PERSON, EntityType.ORG) and rust.model_passwords(text, [(span.start, span.end)])[0]


def visible(text: str, spans: list[Span]) -> list[Span]:
    """Перед слоем 5 оставляем значения, похожие на пароль, доступными для распознавания."""
    candidates = [(s.start, s.end) for s in spans if s.type in (EntityType.PERSON, EntityType.ORG)]
    if not candidates:
        return spans
    password = iter(rust.model_passwords(text, candidates))
    return [s for s in spans if s.type not in (EntityType.PERSON, EntityType.ORG) or not next(password)]


def _noun(value: str, inanimate: bool) -> bool:
    return common_nouns(value) and (not inanimate or not animate(value.lower()))


class NerLayer:
    """Обе модели проходят по всему тексту, находки складываются (раздел 5.5)."""

    name = name

    def __init__(self, taggers: Sequence[Tagger], progress=None):
        self.progress = progress
        self.taggers = tuple(taggers)

    def detect(self, text: str, ctx: DetectContext | None = None) -> list[Span]:
        models = []
        for tagger in self.taggers:
            results = tagger.tag(text, progress=self.progress) if self.progress else tagger.tag(text)
            models.append([(f.start, f.end, f.label, f.score) for f in results])
            continue
        lists = (_NOT_ORGANISATIONS, _TABLE_WORDS, _MONTHS)
        hits = rust.detect_ner(text, models, _CATEGORY, THRESHOLD, lists, ADDRESS_GAP_MAX, _noun)
        return [Span(start, end, EntityType(kind), name, score) for start, end, kind, score in hits]
