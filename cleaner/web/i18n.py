"""Request-local labels for the web UI. Russian strings are the fallback catalog."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlencode

from jinja2 import pass_context
from jinja2.runtime import Context
from starlette.requests import Request
from starlette.responses import Response

from cleaner.native import rust

LANGUAGES = ("ru", "en")
LANGUAGE_COOKIE = "cleaner_language"
WORKSPACE_LANGUAGE_COOKIE = "__Host-cleaner_workspace_language"
_COOKIE_AGE = 365 * 24 * 60 * 60

Translation = Callable[..., str]

_directory = Path(__file__).with_name("locales")


def _catalog(pairs):
    messages = {}
    for key, value in pairs:
        if key in messages:
            raise ValueError(f"Повтор перевода {key!r}")
        messages[key] = value
    return messages


_ENGLISH: dict[str, str] = {}
for _path in sorted(_directory.glob("*.json")):
    _messages = json.loads(_path.read_text(encoding="utf-8"), object_pairs_hook=_catalog)
    if _ENGLISH.keys() & _messages.keys():
        raise ValueError(f"Повтор перевода в {_path.name}")
    if _path.name == "client.json":
        CLIENT_MESSAGES = _messages
    _ENGLISH.update(_messages)


# Numeric details in older stored errors and shared service errors are already formatted in Russian.
_ERROR_DETAILS = tuple((re.compile(pattern), message) for pattern, message in (
    (r"Файл больше (?P<limit>\d+) МБ", _ENGLISH["Файл больше {limit} МБ"]),
    (r"узла (?P<host>.+) нет в списке доверенных", "{host} is not on the trusted host list"),
    (r"(?P<host>.+) — не петлевой и не частный адрес, и его нет в списке доверенных",
     "{host} is neither a loopback nor a private address and is absent from the trusted host list"),
    (r"Файл CSV не разбирается, строка (?P<index>\d+)", "Cannot parse the CSV file at line {index}"),
    (r"пароль короче (?P<limit>\d+) знаков", "Use a password of at least {limit} characters"),
    (r"Ответ длиннее (?P<limit>\d+) знаков: дальше он не читается",
     "The reply exceeds {limit} characters. The rest was discarded"),
    (r"Тип не изменён: значение найдено как (?P<kind>[A-Z_]+), и политика этого типа \(«(?P<policy>[^»]+)»\) "
     r"строже выбранного\. Открыть значение можно, сняв с него замену",
     "Type unchanged. The value was detected as {kind}, whose {policy} policy is stricter. Unmask the value to reveal it"),
    (r"текст длиннее (?P<limit>\d+) знаков", "The text exceeds the {limit}-character limit"),
    (r"Файл слишком большой для текста до (?P<limit>\d+) знаков", "The file is too large for a text of up to {limit} characters"),
    (r"Текст (?P<index>\d+) ещё обрабатывается: дождитесь очистки", "Text {index} is still being cleaned. Wait for it to finish"),
    (r"Строка (?P<index>\d+) не подходит для строгой очистки \.env", "Line {index} has unsupported .env syntax"),
    (r"Документ слишком большой: его текст заведомо длиннее (?P<limit>\d+) знаков\. Разделите его на части",
     "The document exceeds the {limit}-character limit. Split it into smaller files"),
    (r"Документ слишком большой для разбора: без сжатия больше (?P<limit>\d+) МБ",
     "The document exceeds the {limit} MB uncompressed size limit"),
    (r"Документ слишком большой для разбора: его разметка без сжатия больше (?P<limit>\d+) МБ\. Разделите его на части",
     "The document markup exceeds the {limit} MB uncompressed limit. Split the document into smaller files"),
    (r"Таблица слишком большая: её текст заведомо длиннее (?P<limit>\d+) знаков\. Загрузите нужную часть таблицы отдельным файлом",
     "The spreadsheet exceeds the {limit}-character limit. Upload the required portion as a separate file"),
    (r"Таблица слишком большая для разбора: в областях данных листов больше (?P<limit>\d+) клеток\. Загрузите нужную часть таблицы отдельным файлом",
     "The spreadsheet has more than {limit} cells in its data ranges. Upload the required portion as a separate file"),
    (r"Подключение «(?P<name>[^\r\n]*)» выключено администратором", "An administrator disabled the {name} connection"),
    (r"шлюз отклонил ключ \((?P<status>\d+)\)", "The gateway rejected the key ({status})"),
    (r"шлюз ответил (?P<status>\d+)", "The gateway returned HTTP {status}"),
    (r"локальная модель ответила (?P<status>\d+)", "The local model returned HTTP {status}"),
    (r"Локальная модель недоступна: в окружении службы не задан ключ шлюза (?P<variable>[A-Z_]+)",
     "The local model is unavailable. Set the gateway key in the service environment variable {variable}"),
    (r"Слой 4 недоступен: модели не загружены \((?P<models>[^\r\n]+)\); выполните models download",
     "Layer 4 is unavailable. Run models download to install {models}"),
    (r"шаблон «(?P<name>[^\r\n]*)» выполняется слишком долго", "Pattern {name} took too long to run"),
))
_ERROR_PREFIXES = {
    "Распознавание текста не выполнено: ": "Text recognition failed",
    "Адрес локальной модели отклонён: ": "Local model address rejected",
    "Проверка остаточного риска: ": "Residual risk check",
    "Слой 5: ": "Layer 5",
}
_NATIVE_ERRORS = (rust.ErrorMessages([(pattern.pattern, text) for pattern, text in _ERROR_DETAILS], _ERROR_PREFIXES)
                  if rust is not None else None)


def identity(message: str, /, **values: object) -> str:
    return message.format(**values) if values else message


def english(message: str, /, **values: object) -> str:
    return identity(_ENGLISH.get(message, message), **values)


def error_text(translate: Translation, message: str) -> str:
    if translate is not english:
        return message
    if rust is not None:
        return _NATIVE_ERRORS.translate(message, _ENGLISH)
    translated = english(message)
    if translated != message:
        return translated
    for pattern, text in _ERROR_DETAILS:
        if match := pattern.fullmatch(message):
            return text.format(**{name: english(value) for name, value in match.groupdict().items()})
    for prefix, label in _ERROR_PREFIXES.items():
        if message.startswith(prefix):
            return f"{label}: {error_text(translate, message.removeprefix(prefix))}"
    return message


def progress_text(translate: Translation, meta: dict) -> str:
    progress = meta.get("progress", "")
    estimate = meta.get("estimate")
    if translate is english and estimate and "pages" in estimate and progress.startswith("страниц "):
        if estimate.get("ocr_pages") and "minutes" in estimate:
            return translate("страниц {pages}, из них сканов {ocr_pages}, ≈{minutes} мин распознавания", **estimate)
        return translate("страниц {pages}", pages=estimate["pages"])
    return progress


def requested_language(request: Request) -> str | None:
    values = request.query_params.getlist("lang")
    return values[0] if request.method == "GET" and len(values) == 1 and values[0] in LANGUAGES else None


def language_cookie(request: Request, workspace: bool) -> str:
    name = WORKSPACE_LANGUAGE_COOKIE if workspace else LANGUAGE_COOKIE
    return request.cookies.get(name, "ru")


def language_for(request: Request, workspace: bool = False) -> str:
    language = requested_language(request) or language_cookie(request, workspace)
    return language if language in LANGUAGES else "ru"


def translator(language: str) -> Translation:
    return english if language == "en" else identity


def for_request(request: Request) -> Translation:
    from cleaner.web.deps import is_workspace

    path = request.scope.get("path")
    if path is None or path.startswith(("/api/", "/agent/")):
        return identity
    return translator(language_for(request, is_workspace(request)))


@pass_context
def template_translation(context: Context, message: str, /, **values: object) -> str:
    return context["translate"](message, **values)


@pass_context
def template_error_text(context: Context, message: str) -> str:
    return error_text(context["translate"], message)


@pass_context
def plural(context: Context, count: int, one: str, few: str, many: str) -> str:
    tr = context["translate"]
    if rust is not None:
        form = (one, few, many)[rust.plural_form(count, tr is english)]
        return tr(form) if tr is english else form
    if tr is english:
        return tr(one if count == 1 else many)
    if 11 <= count % 100 <= 14:
        return many
    tail = count % 10
    return one if tail == 1 else few if 2 <= tail <= 4 else many


def switch_url(request: Request, template: str, language: str, back: object) -> str:
    if rust is not None:
        return rust.language_link(request.method, request.url.path, template, language, request.query_params.multi_items(),
                                  str(back[0]) if isinstance(back, tuple) and back else None)
    target = "en" if language == "ru" else "ru"
    if template == "login.html":
        # A failed Studio login can render this page at the callback URL with one-time parameters.
        return f"/login?lang={target}"
    if template in {"studio_workspace.html", "studio_redirect.html"}:
        return ""
    if request.url.path == "/chats/search":
        filters = [(key, value) for key, value in request.query_params.multi_items() if key in ("kind", "need")]
        return "/chats?" + urlencode([*filters, ("lang", target)])
    if request.method != "GET":
        return f"{back[0]}?lang={target}" if template == "error.html" and isinstance(back, tuple) else ""
    query = [(key, value) for key, value in request.query_params.multi_items()
             if key != "lang" and not (key == "q" and request.url.path.startswith("/chats"))]
    return "?" + urlencode([*query, ("lang", target)])


def remember_language(request: Request, response: Response, language: str, workspace: bool) -> None:
    if requested_language(request) is None or language_cookie(request, workspace) == language:
        return
    if workspace:
        # The service also runs on Python 3.12, where SimpleCookie cannot emit Partitioned.
        response.headers.append(
            "Set-Cookie",
            f"{WORKSPACE_LANGUAGE_COOKIE}={language}; HttpOnly; Max-Age={_COOKIE_AGE}; Path=/; SameSite=None; Secure; Partitioned",
        )
    else:
        response.set_cookie(LANGUAGE_COOKIE, language, max_age=_COOKIE_AGE, httponly=True, samesite="lax",
                            secure=request.app.state.secure_cookies)
