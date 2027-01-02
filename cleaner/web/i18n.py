"""Request-local labels for the web UI. Russian strings are the fallback catalog."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from jinja2 import pass_context
from jinja2.runtime import Context

from cleaner.native import rust

LANGUAGE_COOKIE = "cleaner_language"
WORKSPACE_LANGUAGE_COOKIE = "__Host-cleaner_workspace_language"
LANGUAGE_COOKIES = (LANGUAGE_COOKIE, WORKSPACE_LANGUAGE_COOKIE)

Translation = Callable[..., str]

_ENGLISH, CLIENT_MESSAGES = rust.locale_catalog(Path(__file__).with_name("locales"))
identity = rust.WebTranslation(None)
english = rust.WebTranslation(_ENGLISH)
error_text = rust.localized_error
progress_text = rust.localized_progress
switch_url = rust.switch_url
for_request = rust.translator


@pass_context
def template_translation(context: Context, message: str, /, **values: object) -> str:
    return context["translate"](message, **values)


@pass_context
def template_error_text(context: Context, message: str) -> str:
    return error_text(context["translate"], message)


@pass_context
def plural(context: Context, count: int, one: str, few: str, many: str) -> str:
    return context["translate"].plural(count, one, few, many)
