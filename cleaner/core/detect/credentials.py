"""Слой 2: учётные записи и пары «логин / пароль» по контексту.

Учётная запись — значение ключа входа (логин, login, user, username, User Id), слово после «логин», имя в журнале
Windows («Account Name:» рядом с «Account Domain:») и в строке sshd («Failed password for … from», «Invalid user … from»).
Пара — «логин / пароль» и «логин:пароль» после слов «доступ», «учётка», «креды»; пароль скрывается, только если похож на
пароль. Имя входа — латиницей; адрес e-mail, «ДОМЕН\\логин» и путь профиля находят слои 1 и 3."""
from __future__ import annotations

import re
from types import SimpleNamespace

from cleaner.core.detect.base import DetectContext
from cleaner.core.detect.rules import _URL_SERVICE_LOGINS
from cleaner.core.detect.secrets import _CURL, _NET_USER, _NOT_SECRET, _PROSE_WORDS
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "secrets"

# Слово ключа входа в конце имени ключа: «login», «DB_USER», «dbUser», «user_name», «User Id», «логин». Имя ключа целиком
# восстанавливается в Rust по позиции слова: поиск с начала имени проверял бы каждую букву текста.
_ACCOUNT_KEY = re.compile(
    r"(?P<word>[uUlLлЛ](?:(?<=[uU])(?i:ser(?:[ _.-]?(?:name|id))?|id)|(?<=[lL])(?i:ogin)|(?<=[лЛ])(?i:огин)))"
    r"(?![\w.-])(?P<quote>[\"']?)[ \t]*+(?P<sep>[:=])[ \t]*+"
)
# Слова, которые после ключа входа стоят вместо имени: типы, ключевые слова, заглушки, приветствия и названия служб.
_NOT_LOGIN = _PROSE_WORDS | frozenset({
    "str", "string", "int", "bool", "boolean", "any", "object", "dict", "list", "none", "null", "nil", "undefined",
    "bytes", "float", "tuple", "set", "union", "sequence", "mapping", "path", "uuid", "foo", "bar", "baz",
    "true", "false", "yes", "no", "on", "off", "required", "optional", "enabled", "disabled", "user", "users",
    "username", "login", "name", "id", "uid", "me", "self", "current", "anonymous", "unknown", "example", "demo",
    "password", "pass", "secret", "text", "value", "hello", "hi", "hey", "thanks", "ok", "okay", "test",
    "email", "mail", "windows", "vpn", "ad", "ldap", "sso", "domain", "local", "na", "agent",
})
# Учётные записи дистрибутивов, служб и образов по умолчанию — не имя человека или организации, как стандартные имена
# Windows из builtin_accounts.txt: «ansible_user: ubuntu» иначе скрывал бы Ubuntu во всём чате. Список — здесь, а не в
# общем файле: тот же файл решает и пути профиля слоя 3 («/home/ubuntu/»).
_SERVICE_ACCOUNTS = frozenset({
    "sa", "ubuntu", "centos", "debian", "fedora", "ec2-user", "azureuser", "vagrant", "pi", "postgres", "mysql",
    "mariadb", "oracle", "redis", "mongodb", "nginx", "www-data", "apache", "httpd", "git", "gitlab-runner", "jenkins",
    "docker", "node", "daemon", "bin", "sys", "ftp", "sshd", "mail", "elastic", "kibana", "grafana", "prometheus",
})
# Первое имя атрибута в коде: «request.user», «self.login», «config.db_user».
_CODE_OBJECTS = frozenset({
    "self", "this", "cls", "request", "req", "ctx", "context", "config", "cfg", "settings", "os", "env", "process",
    "options", "opts", "args", "params", "session", "auth", "g", "current", "user", "data", "form", "props",
})
# «логин ivanov», «логином i.petrova», «логин — ivanov» (после «:» и «=» — правило ключа).
_LOGIN_WORD = re.compile(r"[лЛ](?<!\w[лЛ])(?i:огин(?:а|у|ом|е|ы)?)(?:[ \t]*+[—–][ \t]*+|[ \t]++(?:-[ \t]++)?)")
# Журнал безопасности Windows: «Account Name:» и «Account Domain:» одного блока (русский журнал — «Имя учетной записи:»,
# «Домен учетной записи:»). Без второго поля рядом «Account Name:» — скорее имя владельца счёта. Значение — одно слово
# до конца строки: «NT AUTHORITY», «Window Manager» — служебные.
_EVENT_LABEL = re.compile(r"A(?<!\wA)ccount (?P<en>Name|Domain):|(?P<ru>Имя|Домен) уч[её]тной записи:")
_EVENT_VALUE = re.compile(r"[ \t]*+(?P<value>\S++)[ \t]*+(?=\r?\n|$)")
# sshd: «Failed password for [invalid user] имя from», «Invalid user имя from», «Accepted publickey for имя from»,
# «session opened for user имя(uid=…)». В журнале нападений учётные записи — все подбираемые имена.
_SSHD = re.compile(
    r"(?:(?:F(?<!\wF)ailed|A(?<!\wA)ccepted) [\w/-]++ for (?:invalid user )?|I(?<!\wI)nvalid user )(?P<login>[^\s(]++) from "
    r"|s(?<!\ws)ession (?:opened|closed) for user (?P<session>[^\s(]++)"
)
# Пара после «доступ», «учётка», «креды» (существительные: «доступен по адресу» — не они): до трёх слов, «:», тире или
# пробел, имя, «/» или «:» и пароль до пробела. «:», «/», «\» в пароль не входят: «доступен по адресу cdf:742b:2e85:…»
# (IPv6), время, путь и адрес — не пары.
_PAIR = re.compile(
    r"[дДуУкКcC](?<!\w[дДуУкКcC])(?i:(?<=[дД])оступ(?:а|у|ом|е|ы|ов|ам|ами|ах)?|(?<=[уУ])ч[её]тк(?:а|и|у|ой|е)?"
    r"|(?<=[кК])ред(?:ы|ов|ами|ах|ам)?|(?<=[cC])reds)(?!\w)"
    r"(?:[ \t]++[^\s:/]++){0,3}?(?:[ \t]*+[:—–=][ \t]*+|[ \t]++)"
    r"(?P<login>[A-Za-z0-9][\w.-]{0,63}+)(?:[ \t]*+/[ \t]*+|:)(?P<password>[^\s/\\:]{1,128}+)(?=\s|$)"
)


_PATTERNS = SimpleNamespace(
    key=_ACCOUNT_KEY, word=_LOGIN_WORD, event=_EVENT_LABEL, value=_EVENT_VALUE,
    sshd=_SSHD, pair=_PAIR, curl=_CURL, net=_NET_USER,
)


def detect(text: str, ctx: DetectContext) -> list[Span]:
    lists = (_NOT_LOGIN, _SERVICE_ACCOUNTS, ctx.builtin.builtin_accounts, _CODE_OBJECTS, _URL_SERVICE_LOGINS,
             _NOT_SECRET, _PROSE_WORDS)
    return [Span(start, end, EntityType(kind), name, searchable=searchable)
            for start, end, kind, searchable in rust.detect_credentials(text, _PATTERNS, lists)]
