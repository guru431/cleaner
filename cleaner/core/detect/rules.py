"""Слой 1: шаблоны с проверками и контекстными словами."""
from __future__ import annotations

import re
from types import SimpleNamespace

from cleaner.core.detect.base import DetectContext
from cleaner.core.entities.labels import SHAPE as _LABEL
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "rules"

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
# Типографские пробелы и тире приводятся к виду для поиска в detectors_rules.rs.
# +7 или 8 и ровно десять цифр с любыми разделителями в одной строке: «8 (4852) 12-34-56», «+7 916 1234567», «8.916.123.45.67».
# Перевод строки телефон не переходит: «8» в конце строки и число на следующей — разные значения. «+» сам отделяет номер:
# перед ним мешают только цифра и второй «+», буква — нет («тел+7…», конец пароля «Abc+7 916 …» — иначе десять цифр после
# секрета оставались открытыми, аудит 21.10.2026); перед «8» буква мешает: «x8…» — часть обозначения.
# Точка — одна между цифрами («кв. 88. 8 812 …» — номер квартиры и телефон) и только у отдельной записи:
# «1.8.916.123.45.67» и «8.916.123.45.67.2» — версии.
_PHONE_RU = re.compile(r"(?:(?<![\d+])\+7|(?<![\w+])8)(?:(?:(?:[^\S\r\n]|[()-]){0,3}|\.)\d){10}(?!\d)")
_PHONE_INTL = re.compile(
    r"(?<![\d+])\+\d{1,3}(?:[^\S\r\n]|[(-]){0,2}\d{1,4}(?:[^\S\r\n]|[)-]){0,2}\d{2,4}"
    r"(?:(?:[^\S\r\n]|-)?\d{2,4}){1,3}(?!\d)"
)
_PHONE_LOCAL = re.compile(
    r"(?<![\w+])\(?\d{3}\)?(?:[^\S\r\n]|-){0,2}\d{3}(?:[^\S\r\n]|-)?\d{2}(?:[^\S\r\n]|-)?\d{2}(?!\d)"
)
_IBAN = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])",
    re.IGNORECASE | re.ASCII,
)
_TRANSLITERATED = re.compile(
    r"\b(?i:фио|fio|full[ _]name)[ \t]*[:=][ \t]*([A-Z][a-z]{1,30}(?:[ \t]+[A-Z][a-z]{1,30}){1,2})\b"
    r"|\b([A-Z][a-z]{1,30}(?:[ \t]+[A-Z][a-z]{1,25}(?:ovich|evich|ovna|evna))?"
    r"[ \t]+[A-Z][a-z]{1,25}(?:ova?|eva?|skiy|skaya|enko))\b"
)
# Числовые даты, номера документов, СНИЛС и серии цифр разбираются в detectors_numeric.rs.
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


_PATTERNS = SimpleNamespace(
    email=_EMAIL, login=_URL_LOGIN, names=_TRANSLITERATED, written=_DATE_WORDS,
    numbers=(("ru", _PHONE_RU), ("intl", _PHONE_INTL), ("local", _PHONE_LOCAL), ("iban", _IBAN)),
)


def detect(text: str, ctx: DetectContext) -> list[Span]:
    return [Span(start, end, EntityType(kind), name, validated=validated)
            for start, end, kind, validated in rust.detect_rules(text, _PATTERNS, ctx, _URL_SERVICE_LOGINS)]
