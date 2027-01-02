"""Общее для маршрутов: вошедший пользователь, токен формы, страница по шаблону."""
import io
from datetime import timedelta
from pathlib import Path

from jinja2 import pass_context
from fastapi import Depends, HTTPException, Request
from fastapi.templating import Jinja2Templates
from starlette.formparsers import MultiPartException, MultiPartParser

from cleaner import version
from cleaner.native import rust
from cleaner.service import ChatService
from cleaner.storage.repo import Chat, Repository
from cleaner.web import auth, i18n

SESSION_COOKIE = rust.SESSION_COOKIE
WORKSPACE_COOKIE = rust.WORKSPACE_COOKIE
SESSION_COOKIES = (SESSION_COOKIE, WORKSPACE_COOKIE)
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


_local = rust.local_date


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


is_workspace = rust.workspace_request


def session_hash(token: str, *, workspace: bool) -> str:
    return rust.token_hash(token, workspace)


Viewer = rust.Viewer
ApiCaller = rust.ApiCaller
Upload = rust.Upload


def repo_of(request: Request) -> Repository:
    return request.app.state.repo


def service_of(request: Request) -> ChatService:
    return request.app.state.service


def own_chat(request: Request, chat_id: str, viewer: Viewer, allow_client: bool = False) -> Chat:
    """Чат вошедшего пользователя. Чужой и несуществующий неотличимы — 404 (FR-1.5). Контекст Studio (чат client) —
    тоже 404 для любого входа, и администратора: его текст, таблицу замен и журнал интерфейс не показывает (спецификация
    Studio 6.2 п. 11). allow_client — только страница сведений (даты и числа) и удаление."""
    return rust.browser_chat(request, chat_id, viewer, allow_client, False)


def writable_chat(request: Request, chat_id: str, viewer: Viewer) -> Chat:
    """Чат вошедшего пользователя, в который пишет он сам. Чат шлюза пишет только шлюз (спецификация 2026-10-28, 16):
    ввод, ответ, отправка, слои и подключение в нём — отказ 400."""
    return rust.browser_chat(request, chat_id, viewer, False, True)


def get_viewer(request: Request) -> Viewer:
    return rust.browser_viewer(request, True)


bearer_token = rust.request_bearer


def _presented_key(request: Request) -> str:
    """X-Cleaner-Key, иначе Authorization: Bearer, иначе x-api-key (так ключ передаёт Claude Code и SDK Anthropic, 6.1).
    Из нескольких — первый вида ck_…: у агента с подпиской в Authorization — его собственный токен."""
    return rust.request_key(request, auth.API_KEY_PREFIX)


def get_api_caller(request: Request) -> ApiCaller:
    """Ключ из X-Cleaner-Key или Authorization: Bearer; cookie сессии /api/v1 не открывает. После пяти неверных
    ключей с одного адреса — нарастающая пауза для неверных ключей. Ключ отозван или его
    владелец отключён — тот же отказ, что у неизвестного (спецификация 2026-10-28, раздел 6.1)."""
    return rust.authenticate_api(request)


def api_chat(request: Request, chat_id: str, caller: ApiCaller, *, allow_manual: bool = False) -> Chat:
    """Чат владельца ключа. Чужой и несуществующий неотличимы — 404 (FR-1.5). Контекст Studio (чат client) — только
    ключу client, и ключу client — только контексты: прочие ключи владельца его не видят."""
    return rust.authorized_chat(repo_of(request), chat_id, caller, False, allow_manual, False)


def api_writable_chat(request: Request, chat_id: str, caller: ApiCaller) -> Chat:
    """Чат владельца ключа для текстов, ответов и правил; в чат шлюза их не добавить — 409."""
    return rust.authorized_chat(repo_of(request), chat_id, caller, False, False, True)


def get_admin(viewer: Viewer = Depends(get_viewer)) -> Viewer:
    return viewer.require_admin()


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
        self.incoming.start_part(self, MemoryBuffer)


async def _read_upload(request: Request, csrf: str | None, user_id: str = "", multiple: bool = False) -> list[Upload]:
    """Файл из формы multipart. Предел — max_file_mb (FR-2.2); Cleaner файл на диск не пишет (FR-2.7).
    csrf — токен формы страницы; у программы его нет (None), её открывает ключ доступа."""
    translate = i18n.for_request(request) if csrf is not None else i18n.identity
    count = MAX_BATCH_FILES if multiple else 1
    incoming = rust.IncomingUpload(request, user_id, _UPLOAD_OVERHEAD, translate)
    parser = None
    form = None
    try:
        async def bounded_stream():
            async for chunk in request.stream():
                incoming.receive(chunk)
                yield chunk

        parser = incoming.parser(request.headers, bounded_stream(), MemoryMultipart, count)
        form = await parser.parse()
        return incoming.unpack(form, csrf, MemoryBuffer)
    except MultiPartException:
        raise HTTPException(400, translate("Неверная форма загрузки (не больше {count} файлов)", count=count)) from None
    finally:
        try:
            if form is not None:
                await form.close()
        finally:
            incoming.close(parser)


async def get_upload(request: Request, viewer: Viewer = Depends(get_viewer)):
    """Файл из формы страницы — с токеном формы."""
    writable_chat(request, request.path_params["chat_id"], viewer)
    uploads = await _read_upload(request, viewer.session.csrf, viewer.user.id, multiple=True)
    try:
        yield uploads
    finally:
        rust.release_uploads(uploads)


async def get_api_upload(request: Request, caller: ApiCaller = Depends(get_api_caller)):
    """Файл программы: поле file и необязательное ocr=all. Ключ проверяется раньше, чем читается тело."""
    api_writable_chat(request, request.path_params["chat_id"], caller)
    uploads = await _read_upload(request, None, caller.user.id)
    try:
        yield uploads[0]
    finally:
        rust.release_uploads(uploads)


page = rust.web_page
