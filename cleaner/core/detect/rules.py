"""Слой 1: шаблоны с проверками и контекстными словами."""
from __future__ import annotations

from cleaner.core.detect.base import DetectContext
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "rules"

# Служебные входы и подстановки человека не выдают: ssh://git@…, https://login:password@…
# Список свой, не общий список стандартных учётных записей: тот правило «ДОМЕН\логин» использует
# и для доменов, и «SA\petrov» перестал бы скрываться.
_URL_SERVICE_LOGINS = frozenset({
    "git", "anonymous", "ftp", "oauth2", "postgres", "mysql", "ubuntu", "ec2-user", "app", "user", "sa",
    "x-access-token", "x-oauth-basic", "gitlab-ci-token", "login", "username", "name", "имя", "логин",
    "пользователь",
})


def detect(text: str, ctx: DetectContext) -> list[Span]:
    return [Span(start, end, EntityType(kind), name, validated=validated)
            for start, end, kind, validated in rust.detect_rules(text, ctx, _URL_SERVICE_LOGINS)]
