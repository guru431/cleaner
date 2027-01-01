"""Общее для маршрутов: вошедший пользователь, токен формы, страница по шаблону."""
import io
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo
from pathlib import Path

from jinja2 import pass_context
from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from starlette.formparsers import MultiPartException, MultiPartParser

from cleaner import version
from cleaner.egress import studio_oidc
from cleaner.native import rust
from cleaner.queueing import Reservation
from cleaner.service import ChatService
from cleaner.storage.repo import ApiKey, Chat, Repository, Session, User
from cleaner.web import auth, i18n

SESSION_COOKIE = "cleaner_session"
WORKSPACE_COOKIE = "__Host-cleaner_workspace"
IDLE = timedelta(hours=8)
# Абсолютный срок сессии от входа. Опрос открытой страницы (задания, ответ облака) обновляет простой, и без предела
# сессия, как и украденная cookie, жила бы вечно. 12 часов — рабочий день с запасом: днём сессию это не обрывает,
# а до следующего утра она не доживёт и с открытой вкладкой.
MAX_AGE = timedelta(hours=12)
SESSION_LIMITS = (IDLE, MAX_AGE)
# Предел тела запроса (app.BodyLimit) и одного поля формы: 500 000 знаков даже четырёхбайтных —
# около 6 МБ в закодированной форме. У Starlette поле формы по умолчанию не больше 1 МБ.
MAX_BODY_BYTES = 8 * 1024 * 1024
# Тело запроса агента (спецификация 2026-10-28, 8.2): вся история разговора с прочитанными файлами — и до, и после
# распаковки. Постоянная, а не настройка agent_max_body_mb: менять её пока некому.
AGENT_BODY_BYTES = 32 * 1024 * 1024

templates = Jinja2Templates(directory=Path(__file__).with_name("templates"))


def _local(iso: str, tz: tzinfo, language: str = "ru") -> str:
    fmt = "%Y-%m-%d %H:%M" if language == "en" else "%d.%m.%Y %H:%M"
    return datetime.fromisoformat(iso).astimezone(tz).strftime(fmt)


@pass_context
def _local_filter(context, iso, tz):
    return _local(iso, tz, context.get("language", "ru"))


templates.env.filters["local"] = _local_filter
templates.env.globals["build"] = version.current          # подвал страниц: отпечаток кода службы
templates.env.globals["_"] = i18n.template_translation
templates.env.globals["error_text"] = i18n.template_error_text
templates.env.globals["plural"] = i18n.plural


class LoginRequired(Exception):
    """Нет действующей сессии — на страницу входа."""


def is_workspace(request: Request) -> bool:
    """Keep framed authentication separate from the ordinary Cleaner login and API."""
    return rust.workspace_request(request)


def session_hash(token: str, *, workspace: bool) -> str:
    return rust.token_hash(token, workspace)


@dataclass(frozen=True)
class Viewer:
    user: User
    session: Session

    @property
    def is_admin(self) -> bool:
        return self.user.role == "admin"


def repo_of(request: Request) -> Repository:
    return request.app.state.repo


def service_of(request: Request) -> ChatService:
    return request.app.state.service


def display_chat(request: Request, chat: Chat) -> Chat:
    """Прежнее стандартное название показываем в новом виде без записи в базу."""
    translate = i18n.for_request(request)
    return rust.display_chat(chat, request.app.state.tz, translate, translate is i18n.english)


def own_chat(request: Request, chat_id: str, viewer: Viewer, allow_client: bool = False) -> Chat:
    """Чат вошедшего пользователя. Чужой и несуществующий неотличимы — 404 (FR-1.5). Контекст Studio (чат client) —
    тоже 404 для любого входа, и администратора: его текст, таблицу замен и журнал интерфейс не показывает (спецификация
    Studio 6.2 п. 11). allow_client — только страница сведений (даты и числа) и удаление."""
    return display_chat(request, rust.authorized_chat(repo_of(request), chat_id, viewer, True, allow_client, False))


def writable_chat(request: Request, chat_id: str, viewer: Viewer) -> Chat:
    """Чат вошедшего пользователя, в который пишет он сам. Чат шлюза пишет только шлюз (спецификация 2026-10-28, 16):
    ввод, ответ, отправка, слои и подключение в нём — отказ 400."""
    return display_chat(request, rust.authorized_chat(repo_of(request), chat_id, viewer, True, False, True))


def get_viewer(request: Request) -> Viewer:
    return _viewer(request, check_studio=True)


def cached_viewer(request: Request) -> Viewer:
    """Шапка страницы ошибки использует уже проверенный доступ и не ждёт внешней службы."""
    return _viewer(request, check_studio=False)


def _viewer(request: Request, *, check_studio: bool) -> Viewer:
    framed = is_workspace(request)
    token = request.cookies.get(WORKSPACE_COOKIE if framed else SESSION_COOKIE, "")
    recheck = timedelta(seconds=15) if framed else studio_oidc.RECHECK
    grant = rust.viewer_session(request.app.state, token, framed, check_studio, (IDLE, MAX_AGE, recheck))
    if grant is None:
        raise LoginRequired()
    return Viewer(*grant)


@dataclass(frozen=True)
class ApiCaller:
    """Программа с действующим ключом доступа (FR-13.1) и его владелец."""

    user: User
    key: ApiKey


def bearer_token(request: Request) -> str:
    values = request.headers.getlist("authorization")
    return rust.bearer_token(values)


def _presented_key(request: Request) -> str:
    """X-Cleaner-Key, иначе Authorization: Bearer, иначе x-api-key (так ключ передаёт Claude Code и SDK Anthropic, 6.1).
    Из нескольких — первый вида ck_…: у агента с подпиской в Authorization — его собственный токен."""
    return rust.presented_key(auth.API_KEY_PREFIX, request.headers.get("authorization", ""),
                              request.headers.get("x-cleaner-key"), request.headers.get("x-api-key"))


def get_api_caller(request: Request) -> ApiCaller:
    """Ключ из X-Cleaner-Key или Authorization: Bearer; cookie сессии /api/v1 не открывает. После пяти неверных
    ключей с одного адреса — нарастающая пауза для неверных ключей. Ключ отозван или его
    владелец отключён — тот же отказ, что у неизвестного (спецификация 2026-10-28, раздел 6.1)."""
    return ApiCaller(*rust.api_caller(request, _presented_key(request), auth.API_KEY_PREFIX,
                                      request.headers.get("x-cleaner-key", "")))


def api_chat(request: Request, chat_id: str, caller: ApiCaller, *, allow_manual: bool = False) -> Chat:
    """Чат владельца ключа. Чужой и несуществующий неотличимы — 404 (FR-1.5). Контекст Studio (чат client) — только
    ключу client, и ключу client — только контексты: прочие ключи владельца его не видят."""
    return rust.authorized_chat(repo_of(request), chat_id, caller, False, allow_manual, False)


def api_writable_chat(request: Request, chat_id: str, caller: ApiCaller) -> Chat:
    """Чат владельца ключа для текстов, ответов и правил; в чат шлюза их не добавить — 409."""
    return rust.authorized_chat(repo_of(request), chat_id, caller, False, False, True)


def get_admin(viewer: Viewer = Depends(get_viewer)) -> Viewer:
    if not viewer.is_admin:
        raise HTTPException(403, "Раздел доступен только администратору")
    return viewer


async def get_form(request: Request, viewer: Viewer = Depends(get_viewer)) -> dict[str, str]:
    """Поля формы POST. Без верного токена формы — отказ: запрос пришёл не с нашей страницы.
    Размер тела ограничивает app.BodyLimit."""
    return await session_form(request, viewer.session.csrf)


async def session_form(request: Request, csrf: str) -> dict[str, str]:
    async with request.form(max_part_size=MAX_BODY_BYTES, max_files=0) as form:
        return rust.form_strings(form, csrf)


_UPLOAD_OVERHEAD = 64 * 1024        # поля формы и заголовки частей multipart
MAX_BATCH_FILES = 10


class MemoryBuffer(io.BytesIO):
    _rolled = False                    # UploadFile читает/пишет BytesIO без пула дисковых операций


class MemoryMultipart(MultiPartParser):
    """Starlette хранит файлы в SpooledTemporaryFile. Здесь их содержимое существует только в BytesIO."""
    def on_headers_finished(self) -> None:
        super().on_headers_finished()
        upload = self._current_part.file
        if upload is not None:
            self.reserve_file(self._current_files)
            empty_spool = upload.file
            empty_spool.close()              # ещё ни одного байта файла не принято
            memory = MemoryBuffer()
            upload.file = memory
            self._files_to_close_on_error.remove(empty_spool)
            self._files_to_close_on_error.append(memory)


@dataclass(frozen=True)
class Upload:
    filename: str        # только для расширения: нигде не сохраняется
    data: bytes
    ocr_all: bool = False       # отметка «Распознать текст на всех страницах PDF»
    reservation: Reservation | None = None
    strict_config: bool = False
    encoding: str = ""
    csv_raw: bool = False


async def _read_upload(request: Request, csrf: str | None, user_id: str = "", multiple: bool = False) -> list[Upload]:
    """Файл из формы multipart. Предел — max_file_mb (FR-2.2); Cleaner файл на диск не пишет (FR-2.7).
    csrf — токен формы страницы; у программы его нет (None), её открывает ключ доступа."""
    limit = request.app.state.max_file_bytes
    translate = i18n.for_request(request) if csrf is not None else i18n.identity
    too_large = translate("Файл больше {limit} МБ", limit=limit // (1024 * 1024))
    length = request.headers.get("content-length", "0")
    count = MAX_BATCH_FILES if multiple else 1
    # Предел на весь пакет. На разборе одновременно живут буфер multipart и извлечённые bytes, плюс текст очистки.
    text_memory = request.app.state.service.max_text_chars * 8
    budget = request.app.state.jobs.budget
    capacity = min(budget.user_bytes, budget.max_bytes)
    try:
        plan = rust.UploadBudget(length, limit, _UPLOAD_OVERHEAD, text_memory, capacity)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None

    def cost(received, parts):
        exceeded, size = plan.cost(received, parts)
        if exceeded:
            raise HTTPException(413, too_large)
        if size is None or size > capacity:
            raise HTTPException(413, translate("Размер загрузки превышает бюджет памяти обработки"))
        return size

    reserve = budget.reserve(user_id, cost(0, 1))
    parser = None
    form = None
    try:
        received = 0

        def reserve_file(parts):
            reserve.grow(cost(received, parts), parts)

        async def bounded_stream():
            nonlocal received
            async for chunk in request.stream():
                received += len(chunk)
                reserve_file(reserve.count)
                yield chunk

        if not request.headers.get("content-type", "").lower().startswith("multipart/form-data"):
            raise HTTPException(400, "Выберите файл")
        parser = MemoryMultipart(request.headers, bounded_stream(), max_files=count, max_fields=4 + 3 * count,
                                 max_part_size=_UPLOAD_OVERHEAD)
        parser.reserve_file = reserve_file
        form = await parser.parse()
        return plan.unpack(form, csrf, reserve, too_large, Upload, MemoryBuffer)
    except MultiPartException:
        raise HTTPException(400, translate("Неверная форма загрузки (не больше {count} файлов)", count=count)) from None
    finally:
        try:
            if form is not None:
                await form.close()
        finally:
            if parser is not None:
                # parse() закрывает файлы лишь для MultiPartException: disconnect/CancelledError/413 также требуют cleanup.
                for file in parser._files_to_close_on_error:
                    file.close()
            reserve.release()


async def get_upload(request: Request, viewer: Viewer = Depends(get_viewer)):
    """Файл из формы страницы — с токеном формы."""
    writable_chat(request, request.path_params["chat_id"], viewer)
    uploads = await _read_upload(request, viewer.session.csrf, viewer.user.id, multiple=True)
    try:
        yield uploads
    finally:
        for upload in uploads:
            upload.reservation.release_unused()


async def get_api_upload(request: Request, caller: ApiCaller = Depends(get_api_caller)):
    """Файл программы: поле file и необязательное ocr=all. Ключ проверяется раньше, чем читается тело."""
    api_writable_chat(request, request.path_params["chat_id"], caller)
    uploads = await _read_upload(request, None, caller.user.id)
    try:
        yield uploads[0]
    finally:
        for upload in uploads:
            upload.reservation.release_unused()


def page(request: Request, name: str, viewer: Viewer | None, status_code: int = 200, **context: object) -> HTMLResponse:
    workspace = is_workspace(request)
    language = i18n.language_for(request, workspace)
    response = templates.TemplateResponse(
        request, name,
        {"viewer": viewer, "csrf": viewer.session.csrf if viewer else "", "tz": request.app.state.tz,
         "workspace_origin": request.app.state.studio_oidc.issuer if viewer and workspace else "",
         "language": language, "translate": i18n.translator(language),
         "language_url": i18n.switch_url(request, name, language, context.get("back")),
         "client_messages": i18n.CLIENT_MESSAGES if language == "en" else {}, **context},
        status_code=status_code,
    )
    response.headers["Content-Language"] = language
    i18n.remember_language(request, response, language, workspace)
    return response
