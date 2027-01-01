"""Страница «Ключи» (FR-13.1; спецификация 2026-10-28, разделы 6.1 и 16): ключи доступа программ к /api/v1 и ключи
шлюза агентов с доступом к модели подключения. Ключ показывается один раз — на странице сразу после выпуска; в базе —
его хэш и последние четыре знака."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response

from cleaner.agent_service import CLIENT, GATEWAY_PROTOCOLS, gateway_access
from cleaner.native import rust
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


# Однократный показ после POST/Redirect/GET. В URL — только случайный билет.
IssuedKeys = rust.IssuedKeys


@router.get("/keys")
def keys(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    """Пользователь видит свои ключи, администратор — все, с владельцем."""
    context = rust.web_keys_page(request, viewer, for_request(request), GATEWAY_PROTOCOLS)
    response = page(request, "keys.html", viewer, **context)
    response.headers["cache-control"] = "no-store"
    response.headers["referrer-policy"] = "no-referrer"
    return response


@router.post("/keys")
def create_key(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    ticket = rust.issue_key(request.app.state, viewer, form, set(SUBSCRIPTION_NAMES), CLIENT,
                            gateway_access, for_request(request))
    return RedirectResponse(f"/keys?issued={ticket}", status_code=303, headers={"cache-control": "no-store"})


@router.post("/keys/revoke-all")
def revoke_all_keys(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Все свои действующие ключи — насовсем (кнопка страниц сессий и пароля): смена пароля и «Выйти везде» их
    не отзывают (раздел 6.1), а выпустить ключ мог и тот, кто завладел открытой сессией. Ключи других — нет и
    у администратора."""
    rust.revoke_keys(repo_of(request), viewer.user.id, form.get("key_set"))
    return RedirectResponse("/keys", status_code=303)


@router.post("/keys/{key_id}/disable")
def disable_key(request: Request, key_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Отзыв насовсем — владельцем или администратором."""
    rust.web_key_action(repo_of(request), viewer, key_id, False)
    return RedirectResponse("/keys", status_code=303)


@router.post("/keys/{key_id}/restart")
def restart_key(request: Request, key_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """«Начать заново» (6.3, FR-5.2): новые разговоры ключа — в новом чате шлюза; идущие доживают в своём."""
    rust.web_key_action(repo_of(request), viewer, key_id, True)
    return RedirectResponse("/keys", status_code=303)
