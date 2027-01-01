"""Слой 2: учётные записи и пары «логин / пароль» по контексту.

Учётная запись — значение ключа входа (логин, login, user, username, User Id), слово после «логин», имя в журнале
Windows («Account Name:» рядом с «Account Domain:») и в строке sshd («Failed password for … from», «Invalid user … from»).
Пара — «логин / пароль» и «логин:пароль» после слов «доступ», «учётка», «креды»; пароль скрывается, только если похож на
пароль. Имя входа — латиницей; адрес e-mail, «ДОМЕН\\логин» и путь профиля находят слои 1 и 3."""
from __future__ import annotations

from cleaner.core.detect.base import DetectContext
from cleaner.core.detect.rules import _URL_SERVICE_LOGINS
from cleaner.core.detect.secrets import _NOT_SECRET, _PROSE_WORDS
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "secrets"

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


def detect(text: str, ctx: DetectContext) -> list[Span]:
    lists = (_NOT_LOGIN, _SERVICE_ACCOUNTS, ctx.builtin.builtin_accounts, _CODE_OBJECTS, _URL_SERVICE_LOGINS,
             _NOT_SECRET, _PROSE_WORDS)
    return [Span(start, end, EntityType(kind), name, searchable=searchable)
            for start, end, kind, searchable in rust.detect_credentials(text, lists)]
