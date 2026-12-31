"""Страница «Ключи» (FR-13.1; спецификация 2026-10-28, разделы 6.1 и 16): ключи доступа программ к /api/v1 и ключи
шлюза агентов с доступом к модели подключения. Ключ показывается один раз — на странице сразу после выпуска; в базе —
его хэш и последние четыре знака."""
import threading

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from cleaner.agent_service import CLIENT, GATEWAY_PROTOCOLS, gateway_access
from cleaner.native import rust
from cleaner.storage.db import transaction
from cleaner.storage.repo import ApiKey
from cleaner.web import auth
from cleaner.web.deps import Viewer, get_form, get_viewer, page, repo_of
from cleaner.web.i18n import for_request

router = APIRouter()
RIGHTS = {
    "api": "Личный API. Читает оригиналы и историю обычных чатов, меняет их и удаляет без подтверждения. Разрешены запросы локальной модели. Облачная отправка выключена.",
    "isolated": "Изолированная очистка. До отзыва. Только свои контексты, текст, текстовые файлы без OCR, восстановление и удаление. Без списка чатов и отправки запросов моделям.",
    "connection": "Личный API с облачным подключением. Доступны прошлые чаты, оригиналы, правка и удаление без подтверждения, локальные и облачные запросы.",
    "subscription": "Подписка. Доступ к обычному API владельца, таблицам и удалению чатов без подтверждения, локальным запросам и облачной отправке через шлюз. Без ручной истории.",
    "client": "Studio. Создание и удаление контекстов Studio, отправка модели клиента. Личная история и локальные запросы недоступны. Защита секретов обязательна.",
}
SUBSCRIPTION_NAMES = {"claude-subscription": "Подписка Claude", "chatgpt-subscription": "Подписка ChatGPT"}
SUBSCRIPTION_OPTIONS = {"claude-subscription": "Подписка Claude (Claude Code)", "chatgpt-subscription": "Подписка ChatGPT (Codex)"}
CLIENT_NAME = "Studio: адрес провайдера в запросе"
PROTOCOL_LABELS = {"anthropic": "Anthropic", "openai": "OpenAI Chat Completions", "responses": "OpenAI Responses"}
CERT = "<путь к файлу сертификата Cleaner на этой машине>"


class IssuedKeys:
    """Однократный показ после POST/Redirect/GET. В памяти — шифротекст, связанный с сессией; в URL — случайный билет."""

    def __init__(self, clock, secret: bytes):
        self.clock, self.secret = clock, secret
        self.pending = rust.IssuedKeys()
        self.lock = threading.Lock()

    def put(self, session: str, key_id: str, key: str, *, user_id: str) -> str:
        with self.lock:
            ticket = self.pending.issue(self.clock.now().timestamp(), self.secret, session, user_id, key_id, key)
            if ticket is None:
                raise HTTPException(429, "Слишком много ключей ожидают показа. Покажите выпущенные ключи или повторите позже.")
        return ticket

    def take(self, session: str, ticket: str) -> tuple[str, str] | None:
        with self.lock:
            return self.pending.reveal(self.clock.now().timestamp(), self.secret, session, ticket)

    def _prune(self) -> None:
        with self.lock:
            self.pending.prune(self.clock.now().timestamp())


def _page(request: Request, viewer: Viewer, issued: str = "", issued_key: ApiKey | None = None) -> Response:
    """Пользователь видит свои ключи, администратор — все, с владельцем (без значений: их нет и в базе)."""
    context = rust.web_keys_page(
        repo_of(request), viewer, request.query_params, str(request.base_url), bool(request.app.state.cert_file),
        for_request(request), issued, issued_key, GATEWAY_PROTOCOLS,
    )
    return page(request, "keys.html", viewer, **context)


@router.get("/keys")
def keys(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    issued = request.app.state.issued_keys.take(viewer.session.token_hash, request.query_params.get("issued", ""))
    response = _page(request, viewer, issued[1], repo_of(request).api_key(issued[0])) if issued else _page(request, viewer)
    response.headers["cache-control"] = "no-store"
    response.headers["referrer-policy"] = "no-referrer"
    return response


@router.post("/keys")
def create_key(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    try:
        name = auth.api_key_name(form.get("name", ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    repo = repo_of(request)
    try:
        options = rust.web_key_form(repo, form, viewer.is_admin, set(SUBSCRIPTION_NAMES), CLIENT, gateway_access)
    except ValueError as exc:
        translate = for_request(request)
        raise HTTPException(400, translate("Доступ к модели: {reason}", reason=translate(str(exc)))) from None
    if options is None:
        raise HTTPException(400, "Режим ключа не соответствует выбранному доступу к модели")
    # Отказ выдачи билета должен откатить и ключ, и событие журнала.
    with repo.lock, transaction(repo.conn):
        ticket = rust.web_key_issue(repo, viewer, name, options, request.app.state.issued_keys, auth)
    return RedirectResponse(f"/keys?issued={ticket}", status_code=303, headers={"cache-control": "no-store"})


@router.post("/keys/revoke-all")
def revoke_all_keys(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Все свои действующие ключи — насовсем (кнопка страниц сессий и пароля): смена пароля и «Выйти везде» их
    не отзывают (раздел 6.1), а выпустить ключ мог и тот, кто завладел открытой сессией. Ключи других — нет и
    у администратора."""
    repo = repo_of(request)
    with repo.lock, transaction(repo.conn):
        if not rust.web_key_revoke_all(repo, viewer.user.id, form.get("key_set")):
            raise HTTPException(409, "Список ключей изменился: откройте подтверждение заново")
    return RedirectResponse("/keys", status_code=303)


@router.post("/keys/{key_id}/disable")
def disable_key(request: Request, key_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Отзыв насовсем — владельцем или администратором."""
    if not rust.web_key_action(repo_of(request), viewer, key_id, False):
        raise HTTPException(404, "Ключ не найден")
    return RedirectResponse("/keys", status_code=303)


@router.post("/keys/{key_id}/restart")
def restart_key(request: Request, key_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """«Начать заново» (6.3, FR-5.2): новые разговоры ключа — в новом чате шлюза; идущие доживают в своём."""
    if not rust.web_key_action(repo_of(request), viewer, key_id, True):
        raise HTTPException(404, "Ключ не найден")
    return RedirectResponse("/keys", status_code=303)
