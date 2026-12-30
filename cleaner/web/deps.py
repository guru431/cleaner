"""Общее для маршрутов: вошедший пользователь, токен формы, страница по шаблону."""
import hmac
import io
import math
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, tzinfo
from pathlib import Path

from jinja2 import pass_context
from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from cleaner import version
from cleaner.agent_service import CLIENT, AgentRefused
from cleaner.egress import studio_oidc
from cleaner.native import rust
from cleaner.queueing import Reservation
from cleaner.service import STUDIO_MANUAL, ChatService
from cleaner.storage.repo import ApiKey, Chat, Repository, Session, User
from cleaner.web import auth, i18n

SESSION_COOKIE = "cleaner_session"
WORKSPACE_COOKIE = "__Host-cleaner_workspace"
IDLE = timedelta(hours=8)
# Абсолютный срок сессии от входа. Опрос открытой страницы (задания, ответ облака) обновляет простой, и без предела
# сессия, как и украденная cookie, жила бы вечно. 12 часов — рабочий день с запасом: днём сессию это не обрывает,
# а до следующего утра она не доживёт и с открытой вкладкой.
MAX_AGE = timedelta(hours=12)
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
    if request.app.state.studio_oidc is None:
        return False
    dest = request.headers.get("sec-fetch-dest")
    return dest == "iframe" or (
        dest == "empty" and request.headers.get("sec-fetch-site") == "same-origin"
        and (request.headers.get("x-cleaner-workspace") == "1"
             or request.query_params.get("workspace_stream") == "1"
             or (request.method == "GET" and request.url.path.endswith("/download")
                 and request.query_params.get("workspace_download") == "1"))
    )


def session_hash(token: str, *, workspace: bool) -> str:
    return auth.token_hash(f"workspace:{token}" if workspace else token)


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
    if chat.kind == STUDIO_MANUAL:
        title = chat.title
        if title == "Studio":
            title = translate("Чат от {date}", date=_local(chat.created_at, request.app.state.tz, "en" if translate is i18n.english else "ru"))
        return replace(chat, kind="chat", title=title)
    if chat.kind == "chat" and chat.created_at and chat.title.startswith(("Консультация от ", "Чат от ")):
        created = _local(chat.created_at, request.app.state.tz)
        if chat.title in {f"Консультация от {created}", f"Чат от {created}"}:
            if translate is i18n.english:
                created = _local(chat.created_at, request.app.state.tz, "en")
            return replace(chat, title=translate("Чат от {date}", date=created))
    if translate is i18n.english and chat.kind == "agent" and chat.created_at and chat.title.startswith("Агент: "):
        key, separator, date = chat.title.removeprefix("Агент: ").rpartition(", ")
        if separator and date == datetime.fromisoformat(chat.created_at).strftime("%d.%m.%Y"):
            return replace(chat, title=translate("Агент: {name}, {date}", name=key, date=datetime.fromisoformat(chat.created_at).strftime("%Y-%m-%d")))
    return chat


def own_chat(request: Request, chat_id: str, viewer: Viewer, allow_client: bool = False) -> Chat:
    """Чат вошедшего пользователя. Чужой и несуществующий неотличимы — 404 (FR-1.5). Контекст Studio (чат client) —
    тоже 404 для любого входа, и администратора: его текст, таблицу замен и журнал интерфейс не показывает (спецификация
    Studio 6.2 п. 11). allow_client — только страница сведений (даты и числа) и удаление."""
    chat = repo_of(request).chat(chat_id)
    if chat is None or chat.user_id != viewer.user.id or (chat.kind == CLIENT and not allow_client):
        raise HTTPException(404, "Чат не найден")
    return display_chat(request, chat)


AGENT_READ_ONLY = "Чат агента только для просмотра: в него пишет шлюз, правки распознавания — в таблице соответствий"


def writable_chat(request: Request, chat_id: str, viewer: Viewer) -> Chat:
    """Чат вошедшего пользователя, в который пишет он сам. Чат шлюза пишет только шлюз (спецификация 2026-10-28, 16):
    ввод, ответ, отправка, слои и подключение в нём — отказ 400."""
    chat = own_chat(request, chat_id, viewer)
    if chat.kind == "agent":
        raise HTTPException(400, AGENT_READ_ONLY)
    return chat


def get_viewer(request: Request) -> Viewer:
    return _viewer(request, check_studio=True)


def cached_viewer(request: Request) -> Viewer:
    """Шапка страницы ошибки использует уже проверенный доступ и не ждёт внешней службы."""
    return _viewer(request, check_studio=False)


def _viewer(request: Request, *, check_studio: bool) -> Viewer:
    repo = repo_of(request)
    framed = is_workspace(request)
    token = request.cookies.get(WORKSPACE_COOKIE if framed else SESSION_COOKIE, "")
    session = repo.session(session_hash(token, workspace=framed)) if token else None
    if session is None:
        raise LoginRequired()
    user = repo.user(session.user_id)
    now = request.app.state.clock.now()
    idle = now - datetime.fromisoformat(session.last_seen_at)
    if user is None or user.disabled or idle > IDLE or now - datetime.fromisoformat(session.created_at) > MAX_AGE:
        repo.delete_session(session.token_hash)
        raise LoginRequired()
    studio = repo.studio_session(session.token_hash)
    if framed and studio is None:
        raise LoginRequired()
    if studio is not None:
        provider = request.app.state.studio_oidc
        if provider is None or provider.issuer != studio.issuer:
            repo.delete_session(session.token_hash)
            raise LoginRequired()
        recheck = timedelta(seconds=15) if framed else studio_oidc.RECHECK
        if now - datetime.fromisoformat(studio.checked_at) >= recheck:
            if not check_studio:
                raise LoginRequired()
            try:
                provider.check(studio.subject, repo.studio_session_token(session.token_hash, studio))
            except studio_oidc.Refused:
                repo.delete_session(session.token_hash)
                raise LoginRequired() from None
            except studio_oidc.Unavailable:
                raise HTTPException(503, "Студия пока недоступна для проверки входа. Попробуйте ещё раз.") from None
            if not repo.checked_studio_session(session.token_hash):
                raise LoginRequired()
    repo.touch_session(session.token_hash)
    return Viewer(user, session)


@dataclass(frozen=True)
class ApiCaller:
    """Программа с действующим ключом доступа (FR-13.1) и его владелец."""

    user: User
    key: ApiKey


def bearer_token(request: Request) -> str:
    values = request.headers.getlist("authorization")
    if rust is not None:
        return rust.bearer_token(values)
    scheme, _, value = values[0].partition(" ") if len(values) == 1 else ("", "", "")
    return value if scheme.lower() == "bearer" else ""


def _presented_key(request: Request) -> str:
    """X-Cleaner-Key, иначе Authorization: Bearer, иначе x-api-key (так ключ передаёт Claude Code и SDK Anthropic, 6.1).
    Из нескольких — первый вида ck_…: у агента с подпиской в Authorization — его собственный токен."""
    if rust is not None:
        return rust.presented_key(auth.API_KEY_PREFIX, request.headers.get("authorization", ""),
                                  request.headers.get("x-cleaner-key"), request.headers.get("x-api-key"))
    scheme, _, bearer = request.headers.get("authorization", "").strip().partition(" ")
    presented = [
        value.strip() for value in (
            request.headers.get("x-cleaner-key"), bearer if scheme.lower() == "bearer" else None,
            request.headers.get("x-api-key"),
        ) if value is not None
    ]
    return next((value for value in presented if value.startswith(auth.API_KEY_PREFIX)), presented[0] if presented else "")


def _client_refused(request: Request, status: int, code: str, message: str) -> Exception:
    """Отказ ключу client: на маршрутах шлюза — в форме OpenAI с code (контракт Studio), на /api/v1 — как у прочих."""
    if request.url.path.startswith("/agent/"):
        kind = "authentication_error" if status == 401 else "permission_error"
        return AgentRefused(status, kind, f"Cleaner: {message}", reason=code)
    return HTTPException(status, message[:1].upper() + message[1:])


def failed_key_attempt(request: Request) -> None:
    throttle: auth.Throttle = request.app.state.key_throttle
    host = request.client.host if request.client else ""
    wait = throttle.attempt(host)
    if wait > 0:
        raise HTTPException(429, "Слишком много неверных ключей", headers={"Retry-After": str(math.ceil(wait))})
    repo_of(request).audit("api_auth_failed")


def get_api_caller(request: Request) -> ApiCaller:
    """Ключ из X-Cleaner-Key или Authorization: Bearer; cookie сессии /api/v1 не открывает. После пяти неверных
    ключей с одного адреса — нарастающая пауза для неверных ключей. Ключ отозван или его
    владелец отключён — тот же отказ, что у неизвестного (спецификация 2026-10-28, раздел 6.1)."""
    repo = repo_of(request)
    presented = _presented_key(request)
    key = repo.api_key_by_hash(auth.token_hash(presented)) if presented.startswith(auth.API_KEY_PREFIX) else None
    user = repo.user(key.user_id) if key is not None and not key.disabled else None
    studio = request.app.state.studio_oidc
    if key is None or user is None or user.disabled or (
        user.auth_source == "studio" and (studio is None or not repo.studio_key_enabled(user.id, studio.issuer))
    ):
        failed_key_attempt(request)
        raise HTTPException(401, "Нужен действующий ключ доступа")
    if key.upstream == CLIENT:
        # Ключ Studio — только в X-Cleaner-Key: Authorization и x-api-key принадлежат провайдеру (спецификация Studio
        # 6.2 п. 1). Роль администратора — на момент запроса, как у подписки (SEC-20): учётка без роли ключ теряет.
        if request.headers.get("x-cleaner-key", "").strip() != presented:
            raise _client_refused(request, 401, "client_login",
                                  "ключ Cleaner — в X-Cleaner-Key, ключ провайдера — в Authorization: Bearer")
        if user.role != "admin":
            repo.audit("agent_refused", user.id, key=key.id, reason="client_role")
            raise _client_refused(request, 403, "client_role", "ключ Studio действует только у администратора")
    repo.touch_api_key(key.id)
    return ApiCaller(user, key)


def api_chat(request: Request, chat_id: str, caller: ApiCaller, *, allow_manual: bool = False) -> Chat:
    """Чат владельца ключа. Чужой и несуществующий неотличимы — 404 (FR-1.5). Контекст Studio (чат client) — только
    ключу client, и ключу client — только контексты: прочие ключи владельца его не видят."""
    chat = repo_of(request).chat(chat_id)
    if (chat is None or chat.user_id != caller.user.id or (chat.kind == CLIENT) != (caller.key.upstream == CLIENT)
            or (caller.key.upstream == "isolated" and chat.kind != f"isolated:{caller.key.id}")
            or (chat.kind.startswith("isolated:") and caller.key.upstream != "isolated")
            or (chat.kind == STUDIO_MANUAL and not allow_manual)):
        raise HTTPException(404, "Чат не найден")
    return chat


def api_writable_chat(request: Request, chat_id: str, caller: ApiCaller) -> Chat:
    """Чат владельца ключа для текстов, ответов и правил; в чат шлюза их не добавить — 409."""
    chat = api_chat(request, chat_id, caller)
    if chat.kind == "agent":
        raise HTTPException(409, AGENT_READ_ONLY)
    return chat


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
        # Байты, а не строки: compare_digest не сравнивает строки с не-ASCII знаками (TypeError).
        if not hmac.compare_digest(str(form.get("csrf", "")).encode("utf-8"), csrf.encode("utf-8")):
            raise HTTPException(403, "Форма устарела — обновите страницу")
        return {key: value for key, value in form.items() if isinstance(value, str)}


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
    if rust is not None:
        try:
            plan = rust.UploadBudget(length, limit, _UPLOAD_OVERHEAD, text_memory, capacity)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
    elif not length.isascii() or not length.isdigit():
        raise HTTPException(400, "Неверный размер запроса")

    def cost(received, parts):
        if rust is not None:
            exceeded, size = plan.cost(received, parts)
        else:
            exceeded = len(length) > 12 or max(received, int(length)) > limit + _UPLOAD_OVERHEAD
            size = None if exceeded else max(received, int(length)) * 2 + parts * text_memory
        if exceeded:
            raise HTTPException(413, too_large)
        if size is None or size > capacity:
            raise HTTPException(413, translate("Размер загрузки превышает бюджет памяти обработки"))
        return size

    reserve = budget.reserve(user_id, cost(0, 1))
    parser = None
    form = None
    uploads = []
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
        if csrf is not None and not hmac.compare_digest(str(form.get("csrf", "")).encode("utf-8"), csrf.encode("utf-8")):
            raise HTTPException(403, "Форма устарела — обновите страницу")
        files = form.getlist("file")
        if not files or any(not isinstance(f, UploadFile) or not f.filename for f in files):
            raise HTTPException(400, "Выберите файл")
        if any(isinstance(value, UploadFile) and key != "file" for key, value in form.multi_items()):
            raise HTTPException(400, "Неверное поле файла")
        if rust is not None:
            options = rust.upload_options({k: v for k, v in form.items() if isinstance(v, str)}, len(files))
        total = 0
        for number, upload in enumerate(files):
            data = await upload.read(limit + 1)
            total += len(data)
            if total > limit:
                raise HTTPException(413, too_large)
            if rust is not None:
                ocr, strict, encoding, raw = options[number]
            else:
                ocr = form.get(f"ocr-{number}", form.get("ocr")) == "all"
                strict = form.get(f"strict-{number}", form.get("strict_config")) == "yes"
                encoding = str(form.get(f"encoding-{number}", ""))
                raw = form.get(f"csv-raw-{number}") == "yes"
            uploads.append(Upload(upload.filename, data, ocr, strict_config=strict, encoding=encoding, csv_raw=raw))
        sizes = [len(upload.data) for upload in uploads]
        reservations = reserve.split(plan.allocations(sizes) if rust is not None else [size * 2 + text_memory for size in sizes])
        return [Upload(upload.filename, upload.data, upload.ocr_all, ticket, upload.strict_config, upload.encoding, upload.csv_raw)
                for upload, ticket in zip(uploads, reservations)]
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
