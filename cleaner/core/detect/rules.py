"""Слой 1: шаблоны с проверками и контекстными словами."""
from __future__ import annotations

import math
import re
from collections.abc import Callable
from datetime import date

from cleaner.core import validators
from cleaner.core.detect.base import DetectContext
from cleaner.core.entities import hostmap
from cleaner.core.entities.labels import SHAPE as _LABEL
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "rules"

_BEFORE = 40
_AFTER = 15

# Часть домена бывает меткой: части, которой пользователь дал другой тип, выдана метка (ivanov@<TERM_1>.domain-1.example,
# ivanov@host-1.<ORG_1>). Метка без точки — домен, только если это метка доменного имени (detect, labels.domain_labels).
# Адрес в регулярном выражении или правиле почты пишут через «\.» («^i\.ivanov@contoso\.ru$»), внутри строки JSON, Java,
# C# — через «\\.» (hostmap.dotted): это точка и в имени входа, и в домене. После «\» имя входа начинается только с
# буквы или цифры («CORP\ivanov@…»): иначе каждое «\.» и «\\.» цепочки «a\.a\.…» без «@» было бы началом попытки до
# конца цепочки. В строке Perl и PHP в двойных кавычках и в выражении Perl «@» пишут через «\» («ivanov\@contoso.ru»):
# одна обратная косая перед «@» — часть адреса; «\\@» — обратная косая и массив Perl, не адрес.
# В адресе и журнале веб-сервера «@» пишут как «%40», «+» — как «%2B» («?email=ivanov%40contoso.ru»); имя не начинается
# внутри «%XX»: «%2Fivanov@…» — косая и ivanov@…. Апостроф между буквами — часть имени: «ivan.o'brien@contoso.ru»; после
# него и после «%2B» имя не начинается, иначе каждая буква цепочки «a'a'a'…» или «a%2Ba%2B…» без «@» была бы началом
# попытки до её конца.
_DOMAIN_PART = rf"(?:[\w-]+|{_LABEL.pattern})"
_EMAIL = re.compile(
    rf"(?:(?<![\w.+%-])(?<!\w['’])|(?<=%[0-9A-Fa-f]{{2}})(?<!%2[Bb]))(?:(?<!\\)|(?=[\w+-]))(?:[\w.+-]|\\{{1,2}}\.|%2[Bb]|['’](?<=\w.)(?=\w))+(?:\\?@|%40)"
    rf"(?:{_DOMAIN_PART}(?:\\{{0,2}}\.{_DOMAIN_PART})+|{_LABEL.pattern})"
)
# «схема://» прямо перед «…@хост»: то, что до «@», — пользователь адреса, а не e-mail. Знаки «?#=»
# в нём значат, что это уже параметры адреса («?mail=ivanov@contoso.ru»), — тогда это e-mail.
_USERINFO_BEFORE = re.compile(r"""[a-z][a-z0-9+.-]{0,31}://(?P<user>[^\s/?#"'<>]*)$""", re.IGNORECASE)
_NOT_USERINFO = re.compile(r"""[?#="'<>]""")
_REMOTE_COMMAND = re.compile(r"(?:^|[;&|\r\n])\s*(?:sudo\s+)?(?:ssh|scp|sftp|rsync)\b[^;&|\r\n]*$", re.IGNORECASE)
# Вход в адресе: «схема://логин@хост» и «схема://логин:пароль@хост». Ищется сам, а не через шаблон
# e-mail: пароль бывает с «!$=», хост — без точки. Пароль найдёт слой секретов, хост — слой 3.
_URL_LOGIN = re.compile(
    r"""\b[a-z][a-z0-9+.-]{0,31}://(?P<login>[^\s/:@?#"'<>]*)(?::[^\s/?#"'<>]*)?@(?=[\w\[])""",
    re.IGNORECASE,
)
# Служебные входы и подстановки человека не выдают: ssh://git@…, https://login:password@…
# Список свой, не общий список стандартных учётных записей: тот правило «ДОМЕН\логин» использует
# и для доменов, и «SA\petrov» перестал бы скрываться.
_URL_SERVICE_LOGINS = frozenset({
    "git", "anonymous", "ftp", "oauth2", "postgres", "mysql", "ubuntu", "ec2-user", "app", "user", "sa",
    "x-access-token", "x-oauth-basic", "gitlab-ci-token", "login", "username", "name", "имя", "логин",
    "пользователь",
})
_IPV4_DOMAIN = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
# Пробелы и тире между группами цифр: все пробелы категории Zs — неразрывные и узкие (Word, Outlook), тонкая шпация
# (HTML «&thinsp;», копия с веб-страницы), шпации U+2000–U+200A, U+205F, U+3000, — типографские дефисы, тире и знак
# минуса. Номера ищутся в копии текста той же длины, где эти знаки заменены пробелом и «-»: позиции находок те же,
# значение берётся из оригинала. Тире становится «-», только когда по обе стороны цифры (между ними и тире — пробелы):
# «4111—1111», «4111 — 1111». Иначе это пробел: «4111 1111 1111 1111—основная», «карта—4111 …» — после «-» номер
# считался бы частью слова и уходил открытым. Дефис ASCII не меняется: «ABC-1234…» — номер внутри обозначения.
# translate на длинном тексте не из ASCII — около 0,1 с, поэтому только когда такие знаки в нём есть.
_SPACES = "\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
_DASHES = "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"
_PLAIN = str.maketrans({**dict.fromkeys(_SPACES, " "), **dict.fromkeys(_DASHES, " ")})
_TYPOGRAPHIC = re.compile(f"[{_SPACES}{_DASHES}]")
_DASH_BETWEEN_DIGITS = re.compile(f"(?<=\\d)([ {_SPACES}]*)[{_DASHES}](?=[ {_SPACES}]*\\d)")
# +7 или 8 и ровно десять цифр с любыми разделителями в одной строке: «8 (4852) 12-34-56», «+7 916 1234567», «8.916.123.45.67».
# Перевод строки телефон не переходит: «8» в конце строки и число на следующей — разные значения. «+» сам отделяет номер:
# перед ним мешают только цифра и второй «+», буква — нет («тел+7…», конец пароля «Abc+7 916 …» — иначе десять цифр после
# секрета оставались открытыми, аудит 21.10.2026); перед «8» буква мешает: «x8…» — часть обозначения.
# Точка — одна между цифрами («кв. 88. 8 812 …» — номер квартиры и телефон) и только у отдельной записи:
# «1.8.916.123.45.67» и «8.916.123.45.67.2» — версии (_decimal_part).
_PHONE_RU = re.compile(r"(?:(?<![\d+])\+7|(?<![\w+])8)(?:(?:(?:[^\S\r\n]|[()-]){0,3}|\.)\d){10}(?!\d)")
# «8 2024-10-14 12:00» — дата в журнале, а не телефон.
_DATE_INSIDE = re.compile(r"(?:19|20)\d\d-[01]\d-[0-3]\d")
_PHONE_INTL = re.compile(
    r"(?<![\d+])\+\d{1,3}(?:[^\S\r\n]|[(-]){0,2}\d{1,4}(?:[^\S\r\n]|[)-]){0,2}\d{2,4}"
    r"(?:(?:[^\S\r\n]|-)?\d{2,4}){1,3}(?!\d)"
)
_PHONE_LOCAL = re.compile(
    r"(?<![\w+])\(?\d{3}\)?(?:[^\S\r\n]|-){0,2}\d{3}(?:[^\S\r\n]|-)?\d{2}(?:[^\S\r\n]|-)?\d{2}(?!\d)"
)
# Группы цифр через одиночный пробел, дефис, « - », точку или косую черту («6271 - 8855 - 1122 - 3344»,
# «77/11/222/333/44»); номер карты ищется окнами внутри такой цепочки, потому что рядом бывают срок
# действия, CVV или чужая группа («от 2024 4111 1111 1111 1111»).
_DIGIT_RUN = re.compile(r"(?<![\w-])\d+(?:(?: - |[ ./-])\d+)*(?![\w-])")
_DIGIT_GROUP = re.compile(r"\d+")
# Точка между цифрами у слитной группы — десятичная: «3.14159265358984», «4111111111111111.5».
_POINT_AFTER_DIGIT = re.compile(r"\d\.$")
_POINT_BEFORE_DIGIT = re.compile(r"\.\d")
# Окно номера карты среди других четырёхзначных групп — список (порты, коды), а не карта: в нём каждое
# десятое окно проходит проверку Луна. Такое окно принимается только при словах о карте рядом
# или если соседние группы сами складываются в карты (_unlisted).
_CARD_WORDS = re.compile(r"карт|кредитк|card|visa|master|maestro|amex|cvv|cvc|\bмир\b", re.IGNORECASE)
# Полис ОМС или карта — по ближайшему к номеру слову (_policy). Совпадение с группой «not» — не слово своего
# вида: «медицинская карта» («медкарта») не банковская и часто стоит рядом с полисом ОМС, а номер полиса
# ОСАГО и КАСКО — не шестнадцать цифр: шестнадцать цифр рядом с ним — карта, которой его оплатили. Число без
# верной суммы Луна (_number) по-прежнему ОМС при любом слове _OMS_WORDS: картой оно не станет и иначе открылось бы.
_CARD_NEAR = re.compile(r"(?P<not>мед(?:ицинск\w*\s+|\.\s*|)карт)|" + _CARD_WORDS.pattern, re.IGNORECASE)
_OMS_NEAR = re.compile(r"(?P<not>полис\w*\s+(?:осаго|каско))|полис|омс", re.IGNORECASE)
_YEAR = re.compile(r"(?:19|20)\d\d")
# Запятая рядом с номером — разделитель CSV, а не десятичная дробь: отсеивают контрольные разряды.
_NUMBER = re.compile(r"(?<![\w.])\d{9,20}(?!\w|\.\d)")
# «112-233-445 95», «178 - 481 - 192 10», «123.456.789.01»: разделитель первых трёх групп один и тот же.
_SNILS = re.compile(r"(?<![\w.-])\d{3}(-| - |\.)\d{3}\1\d{3}(?:[ -]| - |\.)\d{2}(?!\d|\.\d)")
_BIK = re.compile(r"(?<!\d)04\d{7}(?!\d)")
_IBAN = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])",
    re.IGNORECASE | re.ASCII,
)
_PASSPORT = re.compile(r"(?<![\w-])\d{2}[ -]?\d{2}[ -]?(?:№ ?)?\d{6}(?![\w-])")
_INN_FIELD = re.compile(r"\bинн\s*[:=№]?\s*$", re.IGNORECASE)
_BIK_FIELD = re.compile(r"\b(?:бик|bik)\s*[:=№]?\s*$", re.IGNORECASE)
_TRANSLITERATED = re.compile(
    r"\b(?i:фио|fio|full[ _]name)[ \t]*[:=][ \t]*([A-Z][a-z]{1,30}(?:[ \t]+[A-Z][a-z]{1,30}){1,2})\b"
    r"|\b([A-Z][a-z]{1,30}(?:[ \t]+[A-Z][a-z]{1,25}(?:ovich|evich|ovna|evna))?"
    r"[ \t]+[A-Z][a-z]{1,25}(?:ova?|eva?|skiy|skaya|enko))\b"
)
_PASSPORT_WORDS = re.compile(
    r"сери[яи]\s*(\d{2}\s?\d{2})\s*,?\s*(?:номер|№|n)\s*(\d{6})(?!\d)", re.IGNORECASE
)
# Другие документы — тоже PASSPORT, как документы в открытых наборах и метка «document» слоя 4. Загранпаспорт — две цифры
# и семь; водительское удостоверение и СТС — как паспорт или с серией буквами («77 АА 123456»), ПТС — серия буквами,
# ЭПТС — пятнадцать цифр. Каждый — только при слове о своём документе рядом.
_FOREIGN_PASSPORT = re.compile(r"(?<![\w-])\d{2} ?(?:№ ?)?\d{7}(?![\w-])")
_DOCUMENT = re.compile(
    r"(?<![\w-])(?:(?:\d{2} ?)?[АВЕКМНОРСТУХABEKMHOPCTXY]{2} ?(?:№ ?)?\d{6}|\d{15})(?![\w-])", re.IGNORECASE,
)
_DOCUMENT_WORDS = re.compile(
    r"водительск|\bв/?у\b|\bвод\.\s*уд|\bстс\b|\bэ?птс\b|паспорт\w*\s+т/?с|регистрации\s+т/?с", re.IGNORECASE
)
# Год из двух цифр («д.р. 01.02.90») — только при двузначных дне и месяце: «1.2.10» — скорее версия.
_DATE = re.compile(
    r"(?<![\w.])(?:(\d{1,2})[./-](\d{1,2})[./-](\d{4})|(\d{4})-(\d{2})-(\d{2})|(\d{2})[./-](\d{2})[./-](\d{2}))"
    r"(?!\w|\.\d)"
)
# Месяц словом: «12 марта 1985», «1 янв. 1990», «March 12, 1985», «Sept. 3rd, 1979»; номер месяца — по первым трём буквам.
_MONTHS = {
    stem: number
    for number, stems in enumerate((
        ("янв", "jan"), ("фев", "feb"), ("мар", "mar"), ("апр", "apr"), ("мая", "may"), ("июн", "jun"),
        ("июл", "jul"), ("авг", "aug"), ("сен", "sep"), ("окт", "oct"), ("ноя", "nov"), ("дек", "dec"),
    ), 1)
    for stem in stems
}
_MONTH = (
    r"(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря"
    r"|january|february|march|april|may|june|july|august|september|october|november|december"
    r"|янв|февр?|мар|апр|июн|июл|авг|сент?|окт|нояб?|дек|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)(?!\w)\.?"
)
_DATE_WORDS = re.compile(
    rf"(?<![\w.])(?:(?P<day>\d{{1,2}})[^\S\r\n]+(?P<month>{_MONTH})"
    rf"|(?P<month_first>{_MONTH})[^\S\r\n]+(?P<day_after>\d{{1,2}})(?:st|nd|rd|th)?,?)"
    rf"[^\S\r\n]+(?P<year>(?:19|20)\d\d)(?!\d)",
    re.IGNORECASE,
)

# Слова о телефоне. «тел» и «моб» — только с начала слова и «тел» — отдельно или в «телеф…»: внутри «водитель»,
# «пользователь», «автомобиль» и в «телевизор», «тело» это не они. «звон» и «phone» — и внутри слова («позвоните»,
# «telephone»).
_PHONE_WORDS = re.compile(r"(?<!\w)(?:тел(?:еф|(?!\w))|моб|номер|tel[.:])|звон|phone", re.IGNORECASE)
_ACCOUNT_WORDS = ("счёт", "счет", "р/с", "к/с", "account")
_PASSPORT_CONTEXT = ("паспорт", "серия", "выдан")
_OMS_WORDS = ("полис", "омс")
_BIRTH_WORDS = re.compile(
    r"(?<!\w)(?:дата рождения|д\.р\.|г\.р\.|родил(?:ся|ась|ись)|born|dob|date of birth|birthday)(?!\w)",
    re.IGNORECASE,
)


def _birth_near(text: str, start: int, end: int) -> bool:
    around = text[max(0, start - _BEFORE):start] + " " + text[end:end + _AFTER]
    return bool(_BIRTH_WORDS.search(around))

Add = Callable[..., None]


def _near(text: str, start: int, end: int, words: tuple[str, ...]) -> bool:
    around = (text[max(0, start - _BEFORE):start] + " " + text[end:end + _AFTER]).lower()
    return any(word in around for word in words)


def _phone_near(text: str, start: int, end: int) -> bool:
    """Слово о телефоне в окне вокруг номера. Ищется в самом тексте: граница слова видна и на краю окна («…итель» от
    «водитель» в начале окна — не «тел»)."""
    return bool(
        _PHONE_WORDS.search(text, max(0, start - _BEFORE), start) or _PHONE_WORDS.search(text, end, end + _AFTER)
    )


def _document_near(text: str, start: int, end: int) -> bool:
    return bool(_DOCUMENT_WORDS.search(text[max(0, start - _BEFORE):start] + " " + text[end:end + _AFTER]))


def _distance(pattern: re.Pattern[str], before: str, after: str) -> float:
    """Знаков от номера до ближайшего слова pattern: до номера — от конца слова, после — до начала."""
    found = [len(before) - m.end() for m in pattern.finditer(before) if not m.group("not")]
    found += [m.start() for m in pattern.finditer(after) if not m.group("not")]
    return min(found, default=math.inf)


def _policy(text: str, start: int, end: int) -> bool:
    """Шестнадцать цифр с верной суммой Луна — полис ОМС, если в окне есть слово о нём и оно не дальше слова о
    карте. Одно наличие «полиса» в окне не годится: «оплатил полис картой 4111 …» — карта."""
    before, after = text[max(0, start - _BEFORE):start], text[end:end + _AFTER]
    oms = _distance(_OMS_NEAR, before, after)
    return oms < math.inf and oms <= _distance(_CARD_NEAR, before, after)


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _valid_date(m: re.Match[str]) -> bool:
    if m.group(1):
        day, month, year = m.group(1), m.group(2), m.group(3)
    elif m.group(4):
        day, month, year = m.group(6), m.group(5), m.group(4)
    else:                   # век неважен: високосные годы 19xx и 20xx совпадают, кроме 1900 — а 29.02.00 бывает
        day, month, year = m.group(7), m.group(8), "20" + m.group(9)
    try:
        date(int(year), int(month), int(day))
    except ValueError:
        return False
    return True


def _valid_date_words(m: re.Match[str]) -> bool:
    day, month = (m.group("day"), m.group("month")) if m.group("day") else (m.group("day_after"), m.group("month_first"))
    try:
        date(int(m.group("year")), _MONTHS[month[:3].lower()], int(day))
    except ValueError:
        return False
    return True


def _ipv4(value: str) -> bool:
    """«192.168.100.65» — адрес IPv4: его скрывает слой 3, даже если цифры проходят проверку СНИЛС или ИНН."""
    return bool(_IPV4_DOMAIN.fullmatch(value)) and all(int(part) <= 255 for part in value.split("."))


def _phone_groups(value: str) -> bool:
    """После +7/8 код от трёх цифр и группы от двух: «8 10 12 9 11 7 15» — счёт, а не телефон.

    Группа из одной цифры бывает в местном номере после пятизначного кода в скобках: «8 (34396) 5-12-34».
    """
    groups = _DIGIT_GROUP.findall(value[2:] if value.startswith("+") else value[1:])
    return len(groups[0]) >= 3 and ("(" in value or min(len(group) for group in groups) >= 2)


def _unlisted(groups: list[tuple[int, int, str]], windows: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Окна, которые не стоят среди чужих четырёхзначных групп цепочки.

    Окно принимается, если с каждой стороны от него — край цепочки, группа другой длины или год
    («от 2024 …»), либо подряд идущие окна с проверкой Луна до такого края: две карты подряд
    («4111 1111 1111 1111 5500 0000 0000 0004») — цепочка из двух окон, а в списке портов два
    соседних окна проходят проверку разом лишь в одном случае из ста. Окна идут по возрастанию начала.
    """
    edge = [len(group) != 4 or bool(_YEAR.fullmatch(group)) for _, _, group in groups]
    count = len(groups)
    open_before = [i == 0 or edge[i - 1] for i in range(count + 1)]    # окно с начала в i открыто слева
    for first, last in windows:
        if open_before[first]:
            open_before[last + 1] = True
    open_after = [i == count - 1 or edge[i + 1] for i in range(count)]  # окно с концом в i открыто справа
    for first, last in reversed(windows):
        if open_after[last] and first > 0:
            open_after[first - 1] = True
    return [
        (first, last) for first, last in windows
        if first == last or (open_before[first] and open_after[last])     # 13–19 цифр слитно — номер сам по себе
    ]


def _card_shape(parts: list[str]) -> bool:
    """Похожа ли последовательность групп на запись номера карты."""
    if len(parts) == 1:
        return True                                     # 13–19 цифр подряд
    if [len(part) for part in parts] in ([4, 6, 4], [4, 6, 5]):
        return True                                     # American Express, Diners Club
    return all(len(part) == 4 for part in parts[:-1]) and 1 <= len(parts[-1]) <= 4


def _extendable(parts: list[str]) -> bool:
    """Может ли окно стать номером карты, если дописать к нему группы: все группы по 4 цифры или 4-6."""
    return all(len(part) == 4 for part in parts) or [len(part) for part in parts] == [4, 6]


def _decimal_part(text: str, start: int, end: int) -> bool:
    """Слитные цифры — целая или дробная часть числа с точкой, а не номер карты. Карта с точками записывается
    группами по четыре цифры («4111.1111.1111.1111»), такие окна сюда не попадают."""
    return bool(_POINT_AFTER_DIGIT.match(text, max(0, start - 2), start) or _POINT_BEFORE_DIGIT.match(text, end))


def _cards(text: str, m: re.Match[str], add: Add) -> None:
    """Все окна подряд идущих групп, которые выглядят как номер карты и проходят проверку Луна.

    Окно перестаёт расти, как только номером карты стать уже не может: иначе цепочка коротких
    чисел («8 8 8 …») перебирала бы по девятнадцать окон на каждую группу.
    """
    groups = [(g.start() + m.start(), g.end() + m.start(), g.group()) for g in _DIGIT_GROUP.finditer(m.group())]
    windows: list[tuple[int, int]] = []
    for first in range(len(groups)):
        digits = ""
        for last in range(first, len(groups)):
            digits += groups[last][2]
            if len(digits) > 19:
                break
            parts = [group[2] for group in groups[first:last + 1]]
            if len(digits) >= 13 and _card_shape(parts) and validators.luhn(digits) and not (
                first == last and _decimal_part(text, groups[first][0], groups[first][1])
            ):
                windows.append((first, last))
            if not _extendable(parts):
                break
    if windows and not _CARD_WORDS.search(
        text[max(0, m.start() - _BEFORE):m.start()] + " " + text[m.end():m.end() + _AFTER]
    ):
        windows = _unlisted(groups, windows)
    for first, last in windows:
        start, end = groups[first][0], groups[last][1]
        if first == last and end - start == 15 and _near(text, start, end, ("огрнип",)) and validators.ogrn(text[start:end]):
            continue
        # Контрольный разряд полиса ОМС единого образца — Mod10 (ISO/HL7 27931), тот же алгоритм Луна. Шестнадцать
        # цифр рядом со словом о полисе — полис: иначе подтверждённая карта брала бы верх над ним при слиянии.
        oms = sum(len(group[2]) for group in groups[first:last + 1]) == 16 and _policy(text, start, end)
        add(start, end, EntityType.OMS if oms else EntityType.CARD, True)


def _grouped(text: str, m: re.Match[str], add: Add) -> None:
    """ИНН и СНИЛС группами («77 07 08 38 93», «50 - 0100732259») — только рядом со своим словом.

    Без слова сгруппированных десяти цифр с верной суммой ИНН слишком много: каждый десятый номер
    телефона без кода, версия «1.234.567.890». В реквизитах и журналах рядом с ИНН стоят и паспорт
    (группы 4-6 и 2-2-6), и адрес, и дата со временем — их цифры тоже проходят проверку.
    Слитную запись проверяет _number.
    """
    value = m.group()
    digits = _digits(value)
    if len(digits) == len(value) or _ipv4(value) or any(_valid_date(date_) for date_ in _DATE.finditer(value)):
        return
    passport = [len(group) for group in _DIGIT_GROUP.findall(value)] in ([4, 6], [2, 2, 6])
    if (
        len(digits) in (10, 12) and validators.inn(digits)
        and (not passport or _INN_FIELD.search(text, max(0, m.start() - 24), m.start()))
        and _near(text, m.start(), m.end(), ("инн",))
    ):
        add(m.start(), m.end(), EntityType.INN, True)
    elif len(digits) == 9 and re.fullmatch(r"\d{3}[ -]\d{3}[ -]\d{3}", value) and _near(text, m.start(), m.end(), ("кпп",)):
        add(m.start(), m.end(), EntityType.KPP)
    elif len(digits) == 11 and validators.snils(digits) and _near(text, m.start(), m.end(), ("снилс",)):
        add(m.start(), m.end(), EntityType.SNILS, True)


def _number(text: str, m: re.Match[str], add: Add) -> None:
    digits, start, end = m.group(), m.start(), m.end()
    if len(digits) in (10, 12) and validators.inn(digits):
        add(start, end, EntityType.INN, True)
    elif len(digits) == 11 and validators.snils(digits):
        add(start, end, EntityType.SNILS, True)
    elif len(digits) in (13, 15) and validators.ogrn(digits):
        add(start, end, EntityType.OGRN, True)
    elif len(digits) == 20:
        window = text[max(0, start - 300):end + 300]
        if any(validators.bank_account(digits, bik.group()) for bik in _BIK.finditer(window)):
            add(start, end, EntityType.BANK_ACCOUNT, True)
        elif _near(text, start, end, _ACCOUNT_WORDS):
            add(start, end, EntityType.BANK_ACCOUNT)
    elif len(digits) == 9 and _BIK_FIELD.search(text, max(0, start - 24), start):
        add(start, end, EntityType.BANK_ACCOUNT)
    elif len(digits) == 9 and _near(text, start, end, ("кпп",)):
        add(start, end, EntityType.KPP)
    elif len(digits) == 16 and _near(text, start, end, _OMS_WORDS):
        add(start, end, EntityType.OMS)


def _contacts(text: str, ctx: DetectContext, add: Add) -> None:
    skip = ctx.builtin.builtin_accounts | _URL_SERVICE_LOGINS
    if rust is not None:
        emails = [m.span() for m in _EMAIL.finditer(text)] if "@" in text or "%40" in text else []
        logins = [m.span("login") for m in _URL_LOGIN.finditer(text)] if "://" in text else []
        if emails or logins:
            for start, end, kind, validated in rust.classify_contacts(text, emails, logins, skip, ctx.issued_domains):
                add(start, end, EntityType(kind), validated)
        return
    for m in _EMAIL.finditer(text):
        local, at, domain = m.group().rpartition("@" if "@" in m.group() else "%40")
        if "." not in domain and domain.lower() not in ctx.issued_domains:
            continue        # «ivanov@<PERSON_1>»: метка не домена
        # Метка в конце имени с точкой — часть адреса, только если это метка доменного имени: «ivanov@contoso.ru.<TERM_1>» —
        # адрес и метка за ним (точка без пробела), а не имя с меткой части. Без имени с точкой перед ней адрес — как был.
        parts = domain.split(".")
        while len(parts) > 2 and _LABEL.fullmatch(parts[-1]) and parts[-1].lower() not in ctx.issued_domains:
            parts.pop()
        domain = ".".join(parts).rstrip("\\")      # «\» перед отрезанной меткой — от «\.»
        end = m.start() + len(local) + len(at) + len(domain)
        url = _USERINFO_BEFORE.search(text[max(0, m.start() - 300):m.start()])
        if url and not _NOT_USERINFO.search(url.group("user") + local):
            continue        # пользователь адреса, а не e-mail: вход — правило _URL_LOGIN ниже
        if not _IPV4_DOMAIN.fullmatch(hostmap.dotted(domain)) and _REMOTE_COMMAND.search(text[max(0, m.start() - 300):m.start()]):
            # Цель ssh/scp — учётная запись и узел. Узел регистрируется отдельно: его короткое имя дальше тоже скрывается.
            login = local.removesuffix("\\")
            if login.lower() not in skip:
                add(m.start(), m.start() + len(login), EntityType.ACCOUNT)
            add(m.start() + len(local) + len(at), end, EntityType.HOST)
            continue
        if _IPV4_DOMAIN.fullmatch(hostmap.dotted(domain)):
            # Вход вида ivanov@10.1.2.5; служебный («user@», «root@») человека не выдаёт, как и в адресе. «\» перед «@» —
            # не часть имени входа.
            login = local.removesuffix("\\")
            if login.lower() not in skip:
                add(m.start(), m.start() + len(login), EntityType.ACCOUNT)
            continue
        add(m.start(), end, EntityType.EMAIL, True)
    for m in _URL_LOGIN.finditer(text):
        # «\» перед «@» в строке Perl («https://ivanov\@git…») — не часть входа: иначе ключ входа (часть после последней
        # «\», resolve.canonical_key) пуст, и все такие входы чата — одна метка.
        login = m.group("login").rstrip("\\")
        if login and login.lower() not in skip:
            add(m.start("login"), m.start("login") + len(login), EntityType.ACCOUNT)


def _native_rules(text: str) -> list[Span]:
    if _TYPOGRAPHIC.search(text):
        text = rust.numeric_typography(text)
    matches = {
        kind: [m.span() for m in pattern.finditer(text)]
        for kind, pattern in (
            ("ru", _PHONE_RU), ("intl", _PHONE_INTL), ("local", _PHONE_LOCAL), ("snils", _SNILS),
            ("number", _NUMBER), ("iban", _IBAN), ("passport", _PASSPORT), ("foreign", _FOREIGN_PASSPORT),
            ("document", _DOCUMENT),
        )
    }
    matches["runs"] = [m.span() for m in _DIGIT_RUN.finditer(text) if m.end() - m.start() >= 9]
    matches["person"] = [m.span(m.lastindex) for m in _TRANSLITERATED.finditer(text)]
    matches["series"] = [(m.start(1), m.end(2)) for m in _PASSPORT_WORDS.finditer(text)]
    lower = text.lower()
    dates = any(word in lower for word in ("дата рождения", "д.р.", "г.р.", "родил", "born", "dob", "date of birth", "birthday"))
    matches["date"] = [m.span() for m in _DATE.finditer(text)] if dates else []
    matches["written"] = [m.span() for m in _DATE_WORDS.finditer(text)] if dates else []
    return [Span(start, end, EntityType(kind), name, validated=validated)
            for start, end, kind, validated in rust.detect_rules(text, matches)]


def detect(text: str, ctx: DetectContext) -> list[Span]:
    spans: list[Span] = []

    def add(start: int, end: int, type_: EntityType, validated: bool = False) -> None:
        spans.append(Span(start, end, type_, name, validated=validated))

    _contacts(text, ctx, add)
    if rust is not None:
        spans.extend(_native_rules(text))
        return spans
    if _TYPOGRAPHIC.search(text):
        # дальше — номера: та же длина, позиции те же (_PLAIN)
        text = _DASH_BETWEEN_DIGITS.sub(r"\1-", text).translate(_PLAIN)
    russian_starts = set()
    for pattern in (_PHONE_RU, _PHONE_INTL):
        for m in pattern.finditer(text):
            if pattern is _PHONE_RU and not _phone_groups(m.group()):
                continue
            if pattern is _PHONE_INTL and m.start() in russian_starts:
                continue
            if "." in m.group() and _decimal_part(text, m.start(), m.end()):
                continue        # звено версии или адреса через точку
            if 8 <= len(_digits(m.group())) <= 15 and not _DATE_INSIDE.search(m.group()):
                add(m.start(), m.end(), EntityType.PHONE)
                if pattern is _PHONE_RU:
                    russian_starts.add(m.start())
    for m in _PHONE_LOCAL.finditer(text):
        if _phone_near(text, m.start(), m.end()):
            add(m.start(), m.end(), EntityType.PHONE)
    for m in _DIGIT_RUN.finditer(text):
        _cards(text, m, add)
        _grouped(text, m, add)
    for m in _SNILS.finditer(text):
        if not _ipv4(m.group()) and validators.snils(_digits(m.group())):
            add(m.start(), m.end(), EntityType.SNILS, True)
    for m in _NUMBER.finditer(text):
        _number(text, m, add)
    for m in _IBAN.finditer(text):
        if validators.iban(m.group()):
            add(m.start(), m.end(), EntityType.BANK_ACCOUNT, True)
    for m in _TRANSLITERATED.finditer(text):
        add(*m.span(m.lastindex), EntityType.PERSON)
    for m in _PASSPORT.finditer(text):
        # Слитные десять цифр с верной суммой ИНН рядом с правами — ИНН из тех же реквизитов (_number).
        document = _document_near(text, m.start(), m.end()) and not (m.group().isdigit() and validators.inn(m.group()))
        if document or _near(text, m.start(), m.end(), _PASSPORT_CONTEXT):
            add(m.start(), m.end(), EntityType.PASSPORT)
    for m in _PASSPORT_WORDS.finditer(text):
        add(m.start(1), m.end(2), EntityType.PASSPORT)
    for m in _FOREIGN_PASSPORT.finditer(text):
        if _near(text, m.start(), m.end(), ("загран",)):
            add(m.start(), m.end(), EntityType.PASSPORT)
    for m in _DOCUMENT.finditer(text):
        if _document_near(text, m.start(), m.end()):
            add(m.start(), m.end(), EntityType.PASSPORT)
    lower = text.lower()
    if any(word in lower for word in ("дата рождения", "д.р.", "г.р.", "родил", "born", "dob", "date of birth", "birthday")):
        for pattern, valid in ((_DATE, _valid_date), (_DATE_WORDS, _valid_date_words)):
            for m in pattern.finditer(text):
                if valid(m) and _birth_near(text, m.start(), m.end()):
                    add(m.start(), m.end(), EntityType.BIRTHDATE)
    return spans
