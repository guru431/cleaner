"""Настройки администратора: политики, словарь и импорт, шаблоны, встроенные списки, пользователи, журнал."""
import ipaddress
import threading
from contextlib import ExitStack

import regex
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.concurrency import iterate_in_threadpool
from starlette.types import Receive, Scope, Send

from cleaner.core import cache
from cleaner.core.detect.base import DetectorError, load_builtin
from cleaner.core.entities import hostmap
from cleaner.core.pipeline import sanitize
from cleaner.core.types import EntityType, Policy, default_policies
from cleaner.engines import GATEWAY_KEY_ENV
from cleaner.eval import coverage, runner
from cleaner.eval.metrics import CLASSES
from cleaner.native import rust
from cleaner.storage.repo import SUFFIXES_KEY
from cleaner.web import auth, render
from cleaner.web.deps import templates, Viewer, get_admin, get_form, page, repo_of
from cleaner.web.i18n import Translation, for_request, identity
from cleaner.web.network_access import SETTING as NETWORKS_KEY
from cleaner.web.routes_chats import LAYER_LABELS, LAYER_NAMES, gateway_ready

router = APIRouter(prefix="/settings")

SECTIONS = (
  ("Модели и подключения", (
    ("/settings/providers", "Облачные подключения", "Отправка очищенного чата облачной модели из чата; соединение проверяется запросом без данных пользователя"),
    ("/settings/local-llm", "Локальная модель", "Допроверка локальной моделью, проверка остаточного риска и сканы через шлюз сервера; проверки чатов по умолчанию"),
  )),
  ("Правила очистки", (
    ("/settings/policies", "Политики типов", "Каждый найденный тип скрывается, остаётся открытым или блокирует выдачу — во всех чатах"),
    ("/settings/dictionary", "Словарь и импорт", "Свои значения скрываются или остаются открытыми во всех чатах; CSV — после предпросмотра"),
    ("/settings/patterns", "Шаблоны", "Свои виды данных скрываются по регулярному выражению; шаблон сохраняется после проверки на примере"),
    ("/settings/builtin", "Встроенные списки", "Общеизвестные домены и учётные записи остаются открытыми, имена с внутренними суффиксами доменов скрываются; свои исключения и суффиксы — здесь"),
  )),
  ("Качество", (
    ("/settings/gold", "Эталонный набор", "Полнота по слоям на проверенных примерах; замер — кнопкой, когда в наборе есть примеры"),
    ("/settings/labels", "Сохранность меток", "Как облачные модели возвращают метки: восстановлено, искажено, неизвестно — по модели и виду метки за период"),
  )),
  ("Доступ и аудит", (
    ("/settings/users", "Пользователи", "Кто входит и с какой ролью; смена пароля и отключение закрывают сессии пользователя"),
    ("/settings/networks", "Сетевой доступ", "Разрешить или отозвать доступ к Cleaner для адреса или подсети"),
    ("/settings/audit", "Журнал", "Кто и что делал в службе — с отбором по событию, пользователю и дням"),
  )),
)
PAGES = {href.split("/")[-1]: href for _, links in SECTIONS for href, _, _ in links}
PAGES.update({"layers": PAGES["local-llm"], "label-style": PAGES["labels"]})


def _sections(tr):
    return [(tr(group), [(url, tr(label), tr(hint)) for url, label, hint in links]) for group, links in SECTIONS]


templates.env.globals["settings_sections"] = _sections


POLICY_NAMES = {
    Policy.MASK: "скрывать и восстанавливать",
    Policy.HIDE: "скрывать без восстановления",
    Policy.BLOCK: "блокировать",
    Policy.OFF: "не искать",
}
DELIMITERS = {"comma": ",", "semicolon": ";", "tab": "\t"}
EVENTS = (
    "login", "login_failed", "logout", "chat_created", "chat_deleted", "sanitize", "restore", "edit", "edit_undo", "leak",
    "dictionary_changed", "dictionary_import", "pattern_changed", "policy_changed",
    "user_created", "user_disabled", "user_enabled", "password_changed", "error", "jobs_interrupted", "job_cancelled",
    "settings_changed", "gold_added", "gold_deleted", "risk_check", "layer_changed",
    "provider_changed", "cloud_send", "local_answer", "eval_run", "reviewed", "api_auth_failed",
    "key_created", "key_disabled", "agent_send", "agent_refused", "agent_withheld", "agent_chat_created", "agent_pruned",
    "key_restarted", "request_prepared",
    "user_deleted", "master_key_rotated", "master_key_checkpoint", "logout_all", "audit_export", "egress_refused", "service_started",
    "studio_access_granted", "studio_access_revoked", "studio_linked",
    "settings_previewed", "api_keys_revoked_all", "user_role_changed", "audit_purged",
)
PROTOCOL_NAMES = {"openai": "OpenAI-совместимый", "anthropic": "Anthropic-совместимый", "responses": "OpenAI Responses"}
AUTH_NAMES = {"bearer": "Authorization: Bearer", "x-api-key": "x-api-key"}
_SHOWN = 50


def _redirect(path: str) -> Response:
    return RedirectResponse(path, status_code=303)


def _change(request: Request, viewer: Viewer, form: dict[str, str], action: str, entry_id: str = "") -> Response:
    target, context = rust.settings_action(repo_of(request), viewer.user.id, form, action, entry_id)
    if context is None:
        return _redirect(target)
    return page(request, target, viewer, **context)


@router.post("/impact/apply")
def apply_impact(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    return _change(request, viewer, form, "apply")


@router.post("/impact/undo")
def preview_undo(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    return _change(request, viewer, form, "undo")


# Пулы app.state.job_pools по порядку (app.create_app) — подписи для панели «Служба».
POOL_NAMES = ("Очистка, слои 4–5, локальная модель", "Разбор файлов и сканов", "Отправки облаку", "Замер эталона")
CHECKPOINT_DAYS = 30


@router.get("")
def index(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return page(request, "settings.html", viewer, **rust.settings_overview(request.app.state, for_request(request), True))


@router.get("/service")
def service_state(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    """Блок «Служба» для опроса главной настроек (app.js, data-refresh): тот же кусок разметки, без страницы."""
    context = rust.settings_overview(request.app.state, for_request(request), False)
    return page(request, "_settings_service.html", viewer, **context)


# --- политики (FR-4.2, FR-10.6) -----------------------------------------------

# Группы типов на странице политик. Каждый тип — ровно в одной группе (тест): новый тип не пропадёт со страницы молча.
POLICY_GROUPS = (
    ("Люди и организации", (EntityType.PERSON, EntityType.ORG, EntityType.ADDRESS, EntityType.EMAIL, EntityType.PHONE,
                            EntityType.BIRTHDATE, EntityType.TERM)),
    ("Документы и реквизиты", (EntityType.PASSPORT, EntityType.INN, EntityType.SNILS, EntityType.OGRN, EntityType.KPP,
                               EntityType.OMS)),
    ("Финансы", (EntityType.CARD, EntityType.BANK_ACCOUNT)),
    ("Инфраструктура", (EntityType.IP, EntityType.MAC, EntityType.HOST, EntityType.DOMAIN, EntityType.SID, EntityType.DN,
                        EntityType.ACCOUNT)),
    ("Секреты", (EntityType.SECRET,)),
)
# Уточнение подписи только здесь: паспортом находятся и ВУ, СТС, ПТС, загранпаспорт; общая подпись типа не меняется.
_POLICY_LABELS = {EntityType.PASSPORT: "Паспорт и документы (ВУ, СТС, ПТС, загранпаспорт)"}


@router.get("/policies")
def policies(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    groups = [(title, [(type_, _POLICY_LABELS.get(type_, render.TYPE_NAMES[type_])) for type_ in types])
              for title, types in POLICY_GROUPS]
    return page(
        request, "policies.html", viewer, current=repo_of(request).policies(), groups=groups, names=POLICY_NAMES,
        defaults=default_policies(),
    )


@router.post("/policies")
def save_policies(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    return _change(request, viewer, form, "policies")


# --- словарь и импорт (FR-10.1–10.3) ------------------------------------------

DICTIONARY_PAGE = 100
LIST_NAMES = {"always": "всегда скрывать", "never": "никогда не скрывать"}


def _dictionary_page(request: Request, viewer: Viewer, list_: str, type_: str, raw_page: str, wanted: str = "") -> Response:
    """Словарь страницами по DICTIONARY_PAGE строк (выгрузка AD — тысячи строк): отбор по списку, типу и поиск по значению
    и вариантам без учёта регистра и «ё». Неизвестные список и тип — отказ, номер страницы — в пределах."""
    filters = (list_, type_, raw_page, wanted, "")
    return page(request, "dictionary.html", viewer, **rust.dictionary_view(repo_of(request), filters))


@router.get("/dictionary")
def dictionary(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    params = request.query_params
    return _dictionary_page(request, viewer, params.get("list", ""), params.get("type", ""), params.get("page", "1"))


@router.post("/dictionary/search")
def search_dictionary(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Поиск — формой POST: значение не попадает ни в адрес, ни в журнал запросов. Без искомого — переход к адресу с
    отбором, как у ссылок страниц."""
    target = rust.dictionary_search_target(form)
    if target:
        return _redirect(target)
    return _dictionary_page(request, viewer, form.get("list", ""), form.get("type", ""), form.get("page", "1"), form["q"])


@router.post("/dictionary")
def add_entry(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    return _change(request, viewer, form, "add")


@router.post("/dictionary/{entry_id}/delete")
def delete_entry(request: Request, entry_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    return _change(request, viewer, form, "delete", entry_id)


@router.post("/dictionary/{entry_id}/edit")
def edit_entry(request: Request, entry_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Правка записи — варианты, комментарий и отметка падежей — только через оценку влияния; значение, список и тип
    не меняются (другое значение — новая запись). Отметка падежей — по тем же правилам, что при добавлении."""
    return _change(request, viewer, form, "edit", entry_id)


@router.post("/dictionary/import")
def import_csv(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    return _change(request, viewer, form, "import")


# --- шаблоны (FR-10.4) -----------------------------------------------------------

@router.get("/patterns")
def patterns(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return page(request, "patterns.html", viewer, rows=repo_of(request).patterns(), types=render.TYPE_NAMES, form={}, matches=None)


@router.post("/patterns")
def save_pattern(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    try:
        shown = rust.pattern_change(request, viewer.user.id, form, for_request(request), sanitize)
    except DetectorError as exc:
        raise HTTPException(400, str(exc)) from None
    if shown is None:
        return _redirect("/settings/patterns")
    return page(request, "patterns.html", viewer, rows=repo_of(request).patterns(), types=render.TYPE_NAMES, form=form, **shown)


@router.post("/patterns/{pattern_id}/delete")
def delete_pattern(request: Request, pattern_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.admin_delete(repo_of(request), viewer.user.id, "pattern", pattern_id)
    return _redirect("/settings/patterns")


# --- встроенные списки (FR-10.5) -------------------------------------------------

_SUFFIX =regex.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")


def stored_suffixes(repo) -> tuple[str, ...]:
    """Внутренние суффиксы, которые добавил администратор."""
    return repo.internal_suffixes()


def apply_suffixes(repo) -> None:
    """Дополнения внутренних суффиксов действуют на всю службу: при старте и после изменения на странице."""
    hostmap.set_extra_suffixes(stored_suffixes(repo))
    cache.clear_strings()           # ответы о доменных именах меток (labels) зависят от суффиксов


@router.get("/builtin")
def builtin(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    context = rust.builtin_page(repo_of(request), load_builtin(), hostmap.INTERNAL_SUFFIXES)
    return page(request, "builtin.html", viewer, **context)


@router.post("/builtin/suffixes")
def add_suffix(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.change_suffix(repo_of(request), viewer.user.id, form.get("value", ""), True, SUFFIXES_KEY, apply_suffixes)
    return _redirect("/settings/builtin")


@router.post("/builtin/suffixes/{value}/delete")
def delete_suffix(
    request: Request, value: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin),
) -> Response:
    rust.change_suffix(repo_of(request), viewer.user.id, value, False, SUFFIXES_KEY, apply_suffixes)
    return _redirect("/settings/builtin")


# --- локальная модель (FR-9.1, SEC-12) -------------------------------------------------

def _local_page(request: Request, viewer: Viewer, *, probe: bool = False) -> Response:
    context = rust.local_page(request.app.state, for_request(request), probe)
    return page(request, "local_llm.html", viewer, key_env=GATEWAY_KEY_ENV,
                layer_names=LAYER_NAMES, layer_labels=LAYER_LABELS, **context)


@router.get("/local-llm")
def local_llm(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return _local_page(request, viewer)


@router.post("/local-llm")
def save_local_llm(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.store_local(repo_of(request), viewer.user.id, form, for_request(request))
    return _redirect("/settings/local-llm")


@router.post("/local-llm/check")
def check_local_llm(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Тестовый запрос без пользовательских данных (по образцу FR-8.2)."""
    return _local_page(request, viewer, probe=True)


@router.post("/layers")
def save_layers(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Умолчания слоёв 4 и 5 для чатов, где пользователь не выбирал сам (FR-3.8)."""
    rust.default_layers(repo_of(request), viewer.user.id, form, gateway_ready(request))
    return _redirect("/settings/local-llm")


# --- подключения к облачным моделям (FR-8.1, FR-8.2, FR-8.10, SEC-13) ----------------------

def _providers_page(request: Request, viewer: Viewer, probe: tuple[str, str] | None = None) -> Response:
    context = rust.provider_page(request.app.state, for_request(request), probe)
    return page(request, "providers.html", viewer, protocols=PROTOCOL_NAMES, auth_styles=AUTH_NAMES, **context)


@router.get("/providers")
def providers(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return _providers_page(request, viewer)


@router.post("/providers")
def add_provider(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.store_provider(repo_of(request), viewer.user.id, "", form, for_request(request))
    return _redirect("/settings/providers")


@router.post("/providers/{provider_id}")
def update_provider(request: Request, provider_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.store_provider(repo_of(request), viewer.user.id, provider_id, form, for_request(request))
    return _redirect("/settings/providers")


@router.post("/providers/{provider_id}/delete")
def delete_provider(request: Request, provider_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.admin_delete(repo_of(request), viewer.user.id, "provider", provider_id)
    return _redirect("/settings/providers")


@router.post("/providers/{provider_id}/check")
def check_provider(request: Request, provider_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """FR-8.2: проверочный запрос без пользовательских данных; показывается и сообщение провайдера."""
    return _providers_page(request, viewer, (provider_id, form.get("model", "")))


# --- сетевой доступ ---------------------------------------------------------------

@router.get("/networks")
def networks(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    access = request.app.state.network_access
    peer = ipaddress.IPv4Address(request.client.host) if access else None
    return page(request, "networks.html", viewer, access=access, peer=peer)


@router.post("/networks")
def change_networks(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.change_networks(request.app.state, viewer.user.id, form, request.client.host if request.client else "", NETWORKS_KEY)
    return _redirect("/settings/networks")


# --- пользователи (FR-12.1) -------------------------------------------------------

@router.get("/users")
def users(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return page(request, "users.html", viewer, min_password=auth.MIN_PASSWORD, **rust.users_page(request.app.state))


@router.post("/users")
def create_user(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.admin_create(repo_of(request), viewer.user.id, form)
    return _redirect("/settings/users")


@router.post("/users/{user_id}/password")
def change_password(request: Request, user_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.admin_account(request.app.state, viewer.user.id, user_id, "password", form)
    return _redirect("/settings/users")


@router.post("/users/{user_id}/role")
def change_role(request: Request, user_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Роль на месте — без отключения и потери чатов. С себя роль не снимается; последнего активного администратора
    защищает и repo.set_role (два администратора, снимающие роль друг с друга разом)."""
    rust.admin_account(request.app.state, viewer.user.id, user_id, "role", form)
    return _redirect("/settings/users")


@router.post("/users/{user_id}/disable")
def disable_user(request: Request, user_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.admin_account(request.app.state, viewer.user.id, user_id, "disable", form)
    return _redirect("/settings/users")


@router.post("/users/{user_id}/delete")
def delete_user(request: Request, user_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Учётная запись и все её чаты — только у отключённой записи (она не входит, ключи её не принимаются) и после
    ввода её логина. Чаты — через ChatService.delete_chat, как кнопкой пользователя (FR-1.4)."""
    rust.admin_account(request.app.state, viewer.user.id, user_id, "delete", form)
    return _redirect("/settings/users")


# --- журнал (FR-11.3) -----------------------------------------------------------

AUDIT_PAGE = 500


@router.get("/audit")
def audit(
    request: Request, event: str = "", user: str = "", since: str = "", until: str = "",
    viewer: Viewer = Depends(get_admin),
) -> Response:
    """Страница — AUDIT_PAGE событий отбора, свежие первыми; число всех событий отбора и кнопки «Новее/Старше»:
    шлюз пишет события на каждый ход, и отбор за день не помещается на одну страницу."""
    filters = (event, user, since, until)
    context = rust.audit_page(request.app.state, filters, request.query_params.get("offset", "0"), AUDIT_PAGE)
    return page(request, "audit.html", viewer, events=EVENTS, **context)


_FORMULA = ("=", "+", "-", "@", "\t", "\r")


class _AuditExportResponse(StreamingResponse):
    def __init__(self, prepare) -> None:
        super().__init__((), media_type="text/csv; charset=utf-8",
                         headers={"Content-Disposition": 'attachment; filename="cleaner-audit.csv"'})
        self._prepare = prepare

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        with ExitStack() as resources:
            content = await run_in_threadpool(self._prepare, resources)
            self.body_iterator = iterate_in_threadpool(content)
            await super().__call__(scope, receive, send)


@router.get("/audit/export")
def export_audit(
    request: Request, event: str = "", user: str = "", since: str = "", until: str = "",
    viewer: Viewer = Depends(get_admin),
) -> Response:
    """Журнал с отбором страницы, без её предела в 500 строк, — файлом CSV (UTF-8 с BOM: его открывает Excel).
    Время — UTC, как хранится. Сама выгрузка — событие журнала с отбором и числом строк."""
    def stream(batches, logins):
        yield "\ufefftime_utc,login,user_id,chat_id,event,details\r\n"
        for rows in batches:
            yield rust.audit_chunk(rows, logins)

    def prepare(resources):
        filters = (event, user, since, until)
        return stream(*rust.audit_snapshot(request.app.state, viewer.user.id, filters, resources))

    return _AuditExportResponse(prepare)


# --- сохранность меток (FR-7.3, FR-7.5, FR-5.10; открытый вопрос ТЗ, раздел 14) ---------------------------------

# Сигнал наблюдения вычисляется только по распознанным меткам известной модели.
LABEL_DISTORTION_SHARE = 0.05
LABEL_MIN_LABELS = 50
LABEL_DAYS = 30            # период отчёта и карточки на главной настроек по умолчанию
LABEL_STYLES = {"angle": "<ТИП_N>", "square": "[[ТИП_N]]"}
LABEL_SOURCES = {"chat": "чаты", "agent": "агенты"}    # источник события restore; у событий чатов поля source нет


def _label_report(repo, since: str | None, before: str | None, source: str = "", *,
                  translate: Translation = identity) -> list[dict]:
    """Сводка событий restore за период по подключению, модели и виду метки (FR-5.10) — только числа журнала.
    Событие без подключения и модели (вставленный ответ или записанное до 09.11.2026) — в строке «модель не указана».
    Замены в ответе — восстановленные, из искажённой записи, выведенные и неизвестные; оставленные по политике (kept)
    в долю не входят: это решение политики, а не модели. Сначала помеченные, затем по числу замен.
    Ответы чатов и шлюза агентов (source="agent") одной модели — в одной строке: порог пометки — о модели; sources —
    откуда ответы строки, source — отбор одного источника ("chat" | "agent", "" — все)."""
    return rust.label_totals(repo, since, before, source, translate)


@router.get("/labels")
def labels(
    request: Request, since: str | None = None, until: str = "", source: str = "", viewer: Viewer = Depends(get_admin),
) -> Response:
    """Отчёт «Сохранность меток»: как облачные модели возвращают метки, по счётчикам событий restore за период.
    Без отбора — последние LABEL_DAYS дней; пустое поле «с» — весь журнал; source — чаты или агенты."""
    context = rust.label_page(request.app.state, since, until, source, for_request(request))
    return page(request, "labels.html", viewer, **context)


@router.post("/label-style")
def save_label_style(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Вид метки в новых чатах (FR-5.10): обычные чаты, чаты шлюза агентов и чаты API без явного label_style.
    Созданные чаты сохраняют свой вид."""
    rust.save_label_style(repo_of(request), viewer.user.id, form, LABEL_STYLES)
    return _redirect("/settings/labels")


# --- эталонный набор (FR-6.10, QA-1) ----------------------------------------------------

GOLD_TARGET = 200          # QA-1: не меньше 200 примеров
_MEASURING = threading.Lock()     # проверка «замер уже идёт» и постановка нового — одним шагом


_QUALITY_LABELS = (
    "Точность по пересечению (задели эталон / найдено)",
    "Точность типа (тот же тип / задели эталон)",
    "Скрыто знаков вне эталона — от скрытых",
    "Скрыто знаков вне эталона — от текста вне эталона",
    "Лишние замены среди версий, кодов ошибок и общеизвестных доменов",
    "Ложные срабатывания вне эталона",
)


def _quality_tables(layers, translate):
    columns, by_type = rust.quality_tables(
        list(layers.values()), translate("{entities}; по упоминаниям {mentions}; точность {precision}"),
    )
    return list(zip(_QUALITY_LABELS, columns, strict=True)), by_type


def _passport_view(request: Request, dataset: str, entry: dict, current: str | None) -> dict:
    """Паспорт замера для страницы: только счётчики, знаменатели и отпечатки (тексты в паспорт не входят)."""
    _ = for_request(request)
    return rust.passport_page(dataset, entry, current, _, _ is not identity,
                              (runner, CLASSES, dict(coverage.SCENARIOS)), _quality_tables)


@router.get("/gold")
def gold(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    """Число примеров и разметка по типам — без текстов: чужие тексты администратор не видит (раздел 4 ТЗ).
    Паспорт качества — последний замер собственного набора и открытых наборов, раздельно."""
    context = rust.gold_page(request, runner, coverage, _passport_view, dict(coverage.SCENARIOS))
    return page(request, "gold.html", viewer, target=GOLD_TARGET, **context)


@router.post("/gold/measure")
def measure_gold(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Замер собственного набора фоновым заданием; повторное нажатие, пока он идёт, второго не запускает."""
    rust.queue_gold(request.app, viewer.user.id, runner, _MEASURING)
    return _redirect("/settings/gold")


@router.get("/gold/measure/status")
def measure_status(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    """Для опроса из app.js: только состояние."""
    return JSONResponse({"status": request.app.state.measure["status"]})


@router.post("/gold/{gold_id}/delete")
def delete_gold(request: Request, gold_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    rust.admin_delete(repo_of(request), viewer.user.id, "gold", gold_id)
    return _redirect("/settings/gold")
