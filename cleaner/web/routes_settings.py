"""Настройки администратора: политики, словарь и импорт, шаблоны, встроенные списки, пользователи, журнал."""
import csv
import ipaddress
import threading
from collections import Counter
from contextlib import ExitStack
from cleaner.core.pipeline import sanitize
from datetime import date, datetime, time, timedelta, timezone
from urllib.parse import urlencode

import regex
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.concurrency import iterate_in_threadpool
from starlette.types import Receive, Scope, Send

from cleaner.core.detect.base import DetectorError, load_builtin
from cleaner import settings_impact
from cleaner.core import cache
from cleaner.core.detect.dictionary import INFLECTED_TYPES, PATTERN_TIMEOUT
from cleaner.core.detect.llm import CompletionError
from cleaner.core.entities import hostmap
from cleaner.core.types import EntityType, Policy, default_policies
from cleaner.egress import ProviderError, cloud
from cleaner.engines import GATEWAY_KEY_ENV, LocalSettings, local_settings, save_local_settings
from cleaner.eval import coverage, runner
from cleaner.eval.metrics import CLASSES
from cleaner.native import rust
from cleaner.storage.repo import SUFFIXES_KEY
from cleaner.web import auth, render
from cleaner.web.deps import templates, Viewer, get_admin, get_form, page, repo_of, service_of
from cleaner.web.deps import _local as local_time
from cleaner.web.i18n import Translation, english, error_text, for_request, identity
from cleaner.web.network_access import SETTING as NETWORKS_KEY
from cleaner.web.routes_chats import LAYER_LABELS, LAYER_NAMES, gateway_ready
from cleaner.web.routes_keys import SUBSCRIPTION_NAMES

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


def _type(value: str) -> EntityType:
    try:
        return EntityType(value)
    except ValueError:
        raise HTTPException(400, "Неизвестный тип") from None


def _list(value: str) -> str:
    if value not in ("always", "never"):
        raise HTTPException(400, "Неизвестный список")
    return value


def _impact(request, viewer, operation, **shown):
    try:
        result = settings_impact.preview(repo_of(request), viewer.user.id, operation)
    except DetectorError:
        raise HTTPException(409, "Не удалось выполнить оценку. Проверьте шаблоны.") from None
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    section = "policies" if operation["kind"] in ("policies", "undo") else "dictionary"
    if (operation.get("return") or {}).get("builtin"):
        section = "builtin"
    return page(request, "settings_impact.html", viewer, **result, **shown, cancel_url=PAGES[section],
                lists=LIST_NAMES, shown_rows=_SHOWN,
                type_names={t.value: name for t, name in render.TYPE_NAMES.items()},
                policy_names={p.value: name for p, name in POLICY_NAMES.items()})


@router.post("/impact/apply")
def apply_impact(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    try:
        destination = settings_impact.apply(repo_of(request), viewer.user.id, form.get("receipt", ""))
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    if destination:
        if destination.get("builtin"):
            return _redirect("/settings/builtin")
        return _dictionary_page(request, viewer, destination["list"], destination["type"], destination["page"],
                                destination["q"], focus=destination["focus"])
    return _redirect("/settings/policies")


@router.post("/impact/undo")
def preview_undo(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    return _impact(request, viewer, {"kind": "undo"})


def _cards(request: Request, gold: dict) -> dict[str, tuple[str, str, str]]:
    """Главная настроек (идея аудита 09.11.2026): по разделу — состояние good / warn / bad, одно число словами и строка
    подробностей. Только из базы и памяти службы, без сетевых запросов."""
    since = (request.app.state.clock.now() - timedelta(days=1)).isoformat(timespec="seconds")
    return rust.settings_cards(request.app.state, default_policies(), since, GATEWAY_KEY_ENV,
                               gold, _labels_card(request), for_request(request))


def _gold_state(request: Request) -> dict:
    """Собственный эталон для главной настроек (идея «Сбор собственного эталона»): сколько примеров из GOLD_TARGET и
    какие классы QA-3 пусты — напоминание администратору (warn), пока набор не полон. Без текстов примеров."""
    _ = for_request(request)
    repo = repo_of(request)
    stored = runner.passport(repo).get(runner.GOLD)
    measured = local_time(stored["measured_at"], request.app.state.tz, "en" if _ is english else "ru") if stored else None
    return rust.gold_card(repo.gold_overview(), GOLD_TARGET, measured, _)


# Пулы app.state.job_pools по порядку (app.create_app) — подписи для панели «Служба».
POOL_NAMES = ("Очистка, слои 4–5, локальная модель", "Разбор файлов и сканов", "Отправки облаку", "Замер эталона")
CHECKPOINT_DAYS = 30


def _service(request: Request, gold: dict | None = None) -> dict:
    """Блок «Служба» на главной настроек (идея аудита 09.11.2026): занятость входного бюджета, пулов и шлюза агентов,
    очередь со сроками, отказы контрольной точки, размер базы, модели и внешние службы. Внешние службы здесь не
    опрашиваются (страница обновляется опросом): итога их проверки служба не хранит — «не проверялось».
    Только счётчики и время: ни владельцев, ни чатов, ни текстов."""
    state, repo = request.app.state, repo_of(request)
    since = (state.clock.now() - timedelta(days=CHECKPOINT_DAYS)).isoformat(timespec="seconds")
    count = repo.audit_count("error", since=since, kind="CheckpointBusy")
    last = repo.audit_events("error", since=since, limit=1, kind="CheckpointBusy") if count else []
    with repo.lock:
        sizes = rust.database_size(repo.conn)
    return rust.service_panel(state, sizes, _gold_state(request) if gold is None else gold, local_settings(repo),
                              for_request(request), POOL_NAMES, (count, last[0].ts if last else "", CHECKPOINT_DAYS))


@router.get("")
def index(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    gold = _gold_state(request)
    return page(request, "settings.html", viewer, cards=_cards(request, gold), service=_service(request, gold))


@router.get("/service")
def service_state(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    """Блок «Служба» для опроса главной настроек (app.js, data-refresh): тот же кусок разметки, без страницы."""
    return page(request, "_settings_service.html", viewer, service=_service(request))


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
    repo = repo_of(request)
    preview = rust.policy_form(repo, viewer.user.id, form, default_policies(), Policy)
    if preview is not None:
        return _impact(request, viewer, {"kind": "policies", "policies": preview})
    return _redirect("/settings/policies")


# --- словарь и импорт (FR-10.1–10.3) ------------------------------------------

DICTIONARY_PAGE = 100
LIST_NAMES = {"always": "всегда скрывать", "never": "никогда не скрывать"}


def _dictionary_query(list_: str, type_: str, number: int) -> str:
    """Отбор и страница словаря в адресе — только коды списка и типа и номер; искомое значение в адрес не попадает."""
    pairs = (("list", list_), ("type", type_), ("page", number if number > 1 else ""))
    query = urlencode({key: value for key, value in pairs if value})
    return f"?{query}" if query else ""


def _dictionary_page(request: Request, viewer: Viewer, list_: str, type_: str, raw_page: str, wanted: str = "",
                     *, focus: str = "") -> Response:
    """Словарь страницами по DICTIONARY_PAGE строк (выгрузка AD — тысячи строк): отбор по списку, типу и поиск по значению
    и вариантам без учёта регистра и «ё». Неизвестные список и тип — отказ, номер страницы — в пределах."""
    if list_:
        _list(list_)
    shown_type = _type(type_) if type_ else None
    rows = repo_of(request).dictionary()
    shown, by_list, by_type, selected, number, pages = rust.dictionary_page(
        rows, list_, type_, wanted, focus, raw_page, DICTIONARY_PAGE,
    )
    by_list = Counter(by_list)
    by_type = Counter(by_type)
    return page(
        request, "dictionary.html", viewer, types=render.TYPE_NAMES, lists=LIST_NAMES,
        rows=shown, total=len(rows), chosen=selected,
        by_list=by_list, present=[(t, render.TYPE_NAMES[t], by_type[t]) for t in EntityType if by_type[t]],
        shown_list=list_, shown_type=shown_type, q=wanted.strip(), first=(number - 1) * DICTIONARY_PAGE + 1,
        number=number, pages=pages, query=lambda target: _dictionary_query(list_, type_, target),
        inflected=INFLECTED_TYPES, focus=focus,
    )


@router.get("/dictionary")
def dictionary(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    params = request.query_params
    return _dictionary_page(request, viewer, params.get("list", ""), params.get("type", ""), params.get("page", "1"))


@router.post("/dictionary/search")
def search_dictionary(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Поиск — формой POST: значение не попадает ни в адрес, ни в журнал запросов. Без искомого — переход к адресу с
    отбором, как у ссылок страниц."""
    list_, type_, number = form.get("list", ""), form.get("type", ""), form.get("page", "1")
    if not form.get("q", "").strip():
        if list_:
            _list(list_)
        if type_:
            _type(type_)
        page_number = int(number) if number.isascii() and number.isdigit() and len(number) < 7 else 1
        return _redirect("/settings/dictionary" + _dictionary_query(list_, type_, page_number))
    return _dictionary_page(request, viewer, list_, type_, number, form["q"])


@router.post("/dictionary")
def add_entry(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    preview = rust.dictionary_change(repo_of(request), viewer.user.id, form, "add", "", None)
    if preview is not None:
        operation, forms = preview
        return _impact(request, viewer, operation, inflected_forms=forms)
    return _redirect("/settings/builtin" if form.get("back") == "builtin" else "/settings/dictionary")


@router.post("/dictionary/{entry_id}/delete")
def delete_entry(request: Request, entry_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    preview = rust.dictionary_change(repo_of(request), viewer.user.id, form, "delete", entry_id, None)
    if preview is not None:
        return _impact(request, viewer, preview[0])
    return _redirect("/settings/dictionary")


@router.post("/dictionary/{entry_id}/edit")
def edit_entry(request: Request, entry_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Правка записи — варианты, комментарий и отметка падежей — только через оценку влияния; значение, список и тип
    не меняются (другое значение — новая запись). Отметка падежей — по тем же правилам, что при добавлении."""
    operation, forms = rust.dictionary_change(repo_of(request), viewer.user.id, form, "edit", entry_id, None)
    return _impact(request, viewer, operation, inflected_forms=forms)


@router.post("/dictionary/import")
def import_csv(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    result = rust.dictionary_import(repo_of(request), viewer.user.id, form, DELIMITERS, csv.field_size_limit(), _SHOWN)
    if result is None:
        return _redirect("/settings/dictionary")
    if result.get("import"):
        return _impact(request, viewer, result)
    return page(request, "import_preview.html", viewer, **result)


# --- шаблоны (FR-10.4) -----------------------------------------------------------

def _try_pattern(request: Request, expression: str, sample: str) -> tuple[list[str], int]:
    """Совпадения на тестовой строке. Не разбирается, находит пустую строку, ищет слишком долго — отказ."""
    try:
        compiled = regex.compile(expression)
    except regex.error as exc:
        raise HTTPException(400, for_request(request)("Выражение не разбирается: {detail}", detail=str(exc))) from None
    if compiled.match("") is not None:
        raise HTTPException(400, "Шаблон находит пустую строку")
    try:
        matches = list(compiled.finditer(sample, timeout=PATTERN_TIMEOUT))
        nonempty = [m.group() for m in matches if m.start() != m.end()]
        return nonempty, len(matches) - len(nonempty)
    except TimeoutError:
        raise HTTPException(400, "Шаблон ищет слишком долго") from None


@router.get("/patterns")
def patterns(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return page(request, "patterns.html", viewer, rows=repo_of(request).patterns(), types=render.TYPE_NAMES, form={}, matches=None)


@router.post("/patterns")
def save_pattern(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    try:
        shown = rust.pattern_change(request, viewer.user.id, form, _try_pattern, sanitize)
    except DetectorError as exc:
        raise HTTPException(400, str(exc)) from None
    if shown is None:
        return _redirect("/settings/patterns")
    return page(request, "patterns.html", viewer, rows=repo_of(request).patterns(), types=render.TYPE_NAMES, form=form, **shown)


@router.post("/patterns/{pattern_id}/delete")
def delete_pattern(request: Request, pattern_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    repo = repo_of(request)
    if not repo.delete_pattern(pattern_id):
        raise HTTPException(404, "Шаблон не найден")
    repo.audit("pattern_changed", viewer.user.id, action="delete")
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
    lists = load_builtin()
    return page(
        request, "builtin.html", viewer,
        lists=[
            ("Общеизвестные домены", sorted(lists.well_known_domains)),
            ("Суффиксы арендатора под общеизвестными доменами", sorted(lists.tenant_suffixes)),
            ("Служебные имена узлов", sorted(lists.generic_labels)),
            ("Стандартные учётные записи", sorted(lists.builtin_accounts)),
            ("Внутренние суффиксы", sorted(hostmap.INTERNAL_SUFFIXES)),
        ],
        never=[row for row in repo_of(request).dictionary() if row.list == "never"],
        suffixes=stored_suffixes(repo_of(request)),
    )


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

def _local_page(request: Request, viewer: Viewer, result: str = "", failed: bool = False) -> Response:
    engines = request.app.state.engines
    status = engines.status() if engines is not None else {"key": False, "models": {}}
    return page(
        request, "local_llm.html", viewer, current=local_settings(repo_of(request)), status=status,
        key_env=GATEWAY_KEY_ENV, result=result, failed=failed, defaults=repo_of(request).layer_defaults(),
        layer_names=LAYER_NAMES, layer_labels=LAYER_LABELS,
    )


@router.get("/local-llm")
def local_llm(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return _local_page(request, viewer)


@router.post("/local-llm")
def save_local_llm(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    settings = rust.local_fields(form, LocalSettings)
    try:
        save_local_settings(repo_of(request), settings)
    except ValueError as exc:
        _ = for_request(request)
        raise HTTPException(400, _("Адрес отклонён: {detail}", detail=error_text(_, str(exc)))) from None
    repo_of(request).audit("settings_changed", viewer.user.id, section="local_llm")
    return _redirect("/settings/local-llm")


@router.post("/local-llm/check")
def check_local_llm(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Тестовый запрос без пользовательских данных (по образцу FR-8.2)."""
    _ = for_request(request)
    engines = request.app.state.engines
    try:
        if engines is None:
            raise DetectorError("локальная модель не подключена к приложению")
        engines.client().complete([{"role": "user", "content": "Ответь одним словом: готово"}], max_tokens=16)
    except (DetectorError, CompletionError) as exc:
        return _local_page(request, viewer, _("Проверка не прошла: {detail}", detail=error_text(_, str(exc))), failed=True)
    return _local_page(request, viewer, _("Локальная модель ответила."))


@router.post("/layers")
def save_layers(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Умолчания слоёв 4 и 5 для чатов, где пользователь не выбирал сам (FR-3.8)."""
    rust.default_layers(repo_of(request), viewer.user.id, form, gateway_ready(request))
    return _redirect("/settings/local-llm")


# --- подключения к облачным моделям (FR-8.1, FR-8.2, FR-8.10, SEC-13) ----------------------

def _providers_page(request: Request, viewer: Viewer, result: str = "", failed: bool = False, detail: str = "") -> Response:
    repo = repo_of(request)
    providers = repo.providers()
    return page(
        request, "providers.html", viewer, providers=providers, protocols=PROTOCOL_NAMES,
        usage={p.id: repo.provider_usage(p) for p in providers},
        auth_styles=AUTH_NAMES, result=result, failed=failed, detail=detail,
    )


def _save_provider(request: Request, viewer: Viewer, form: dict[str, str], provider_id: str = "") -> None:
    try:
        rust.save_provider(repo_of(request), viewer.user.id, provider_id, form, set(PROTOCOL_NAMES), set(AUTH_NAMES), cloud)
    except ValueError as exc:
        _ = for_request(request)
        raise HTTPException(400, _("Подключение не сохранено: {detail}", detail=error_text(_, str(exc)))) from None


@router.get("/providers")
def providers(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    return _providers_page(request, viewer)


@router.post("/providers")
def add_provider(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    _save_provider(request, viewer, form)
    return _redirect("/settings/providers")


@router.post("/providers/{provider_id}")
def update_provider(request: Request, provider_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    _save_provider(request, viewer, form, provider_id)
    return _redirect("/settings/providers")


@router.post("/providers/{provider_id}/delete")
def delete_provider(request: Request, provider_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    if not repo_of(request).delete_provider(provider_id):
        raise HTTPException(404, "Подключение не найдено")
    repo_of(request).audit("provider_changed", viewer.user.id, action="delete", id=provider_id)
    return _redirect("/settings/providers")


@router.post("/providers/{provider_id}/check")
def check_provider(request: Request, provider_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """FR-8.2: проверочный запрос без пользовательских данных; показывается и сообщение провайдера."""
    provider = repo_of(request).provider(provider_id)
    if provider is None:
        raise HTTPException(404, "Подключение не найдено")
    model = form.get("model", "")
    if model not in provider.models:
        raise HTTPException(400, "Выберите модель из списка подключения")
    _ = for_request(request)
    try:
        answer = service_of(request).check_provider(provider, model)
    except ProviderError as exc:
        return _providers_page(request, viewer, f"«{provider.name}», {model}: {error_text(_, str(exc))}",
                               failed=True, detail=exc.detail)
    except ValueError as exc:
        return _providers_page(request, viewer, f"«{provider.name}»: {error_text(_, str(exc))}", failed=True)
    return _providers_page(request, viewer, _("«{provider}», {model} ответил: {answer}", provider=provider.name,
                                             model=model, answer=answer or _("(пустой ответ)")))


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
    repo = repo_of(request)
    studio = request.app.state.studio_oidc
    rows = repo.users()
    return page(request, "users.html", viewer, rows=rows, min_password=auth.MIN_PASSWORD,
                studio_access=repo.studio_access(studio.issuer) if studio else None,
                studio_logins={user.id: user.login for user in rows})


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

def _day_start(request: Request, value: str, shift: int = 0) -> str | None:
    """Начало дня в поясе интерфейса — строкой ISO в UTC, как хранится время в журнале."""
    if not value:
        return None
    try:
        day = date.fromisoformat(value) + timedelta(days=shift)
        start = datetime.combine(day, time(), tzinfo=request.app.state.tz)
        return start.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OverflowError):
        raise HTTPException(400, "Дата — в виде ГГГГ-ММ-ДД") from None


AUDIT_PAGE = 500


@router.get("/audit")
def audit(
    request: Request, event: str = "", user: str = "", since: str = "", until: str = "",
    viewer: Viewer = Depends(get_admin),
) -> Response:
    """Страница — AUDIT_PAGE событий отбора, свежие первыми; число всех событий отбора и кнопки «Новее/Старше»:
    шлюз пишет события на каждый ход, и отбор за день не помещается на одну страницу."""
    repo = repo_of(request)
    raw = request.query_params.get("offset", "0")
    offset = int(raw) if raw.isascii() and raw.isdigit() and len(raw) < 9 else 0
    selection = (event or None, user or None, _day_start(request, since), _day_start(request, until, 1))
    rows = repo.audit_events(*selection, limit=AUDIT_PAGE, offset=offset)
    total = repo.audit_count(*selection)
    filters = {key: value for key, value in (("event", event), ("user", user), ("since", since), ("until", until)) if value}

    newer, older = rust.audit_links(filters, offset, AUDIT_PAGE, len(rows), total)

    accounts = repo.users()
    return page(
        request, "audit.html", viewer, rows=rows, logins={u.id: u.login for u in accounts}, users=accounts,
        events=EVENTS, event=event, user=user, since=since, until=until, total=total, offset=offset,
        newer=newer, older=older,
    )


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
    repo = repo_of(request)

    def stream(batches, logins):
        yield "\ufefftime_utc,login,user_id,chat_id,event,details\r\n"
        for rows in batches:
            yield rust.audit_chunk(rows, logins)

    def prepare(resources):
        count, batches = resources.enter_context(repo.audit_export(
            event or None, user or None, _day_start(request, since), _day_start(request, until, 1),
        ))
        logins = {u.id: u.login for u in repo.users()}
        repo.audit(
            "audit_export", viewer.user.id, rows=count, filter={"event": event, "user": user, "since": since, "until": until},
        )
        return stream(batches, logins)

    return _AuditExportResponse(prepare)


# --- сохранность меток (FR-7.3, FR-7.5, FR-5.10; открытый вопрос ТЗ, раздел 14) ---------------------------------

# Сигнал наблюдения вычисляется только по распознанным меткам известной модели.
LABEL_DISTORTION_SHARE = 0.05
LABEL_MIN_LABELS = 50
LABEL_DAYS = 30            # период отчёта и карточки на главной настроек по умолчанию
LABEL_STYLES = {"angle": "<ТИП_N>", "square": "[[ТИП_N]]"}
LABEL_SOURCES = {"chat": "чаты", "agent": "агенты"}    # источник события restore; у событий чатов поля source нет
_LABEL_COUNTERS = ("restored", "altered", "derived", "unknown", "kept")


def _label_report(repo, since: str | None, before: str | None, source: str = "", *,
                  translate: Translation = identity) -> list[dict]:
    """Сводка событий restore за период по подключению, модели и виду метки (FR-5.10) — только числа журнала.
    Событие без подключения и модели (вставленный ответ или записанное до 09.11.2026) — в строке «модель не указана».
    Замены в ответе — восстановленные, из искажённой записи, выведенные и неизвестные; оставленные по политике (kept)
    в долю не входят: это решение политики, а не модели. Сначала помеченные, затем по числу замен.
    Ответы чатов и шлюза агентов (source="agent") одной модели — в одной строке: порог пометки — о модели; sources —
    откуда ответы строки, source — отбор одного источника ("chat" | "agent", "" — все)."""
    names = {provider.id: provider.name for provider in repo.providers()}
    names.update({provider: translate(label) for provider, label in SUBSCRIPTION_NAMES.items()})
    rows = repo.audit_sums("restore", ("source", "provider", "model", "label_style"), _LABEL_COUNTERS, since, before)
    return rust.label_report(rows, source, names, {k: translate(v) for k, v in LABEL_STYLES.items()},
                             {k: translate(v) for k, v in LABEL_SOURCES.items()}, LABEL_MIN_LABELS, LABEL_DISTORTION_SHARE)


def _label_dates(request):
    today = request.app.state.clock.now().astimezone(request.app.state.tz).date()
    return (today - timedelta(days=LABEL_DAYS - 1)).isoformat(), today.isoformat()


def _labels_card(request: Request) -> tuple[str, str, str]:
    _ = for_request(request)
    since, until = _label_dates(request)
    rows = _label_report(repo_of(request), _day_start(request, since), _day_start(request, until, 1))
    return rust.labels_card(rows, since, until, LABEL_DAYS, _)


@router.get("/labels")
def labels(
    request: Request, since: str | None = None, until: str = "", source: str = "", viewer: Viewer = Depends(get_admin),
) -> Response:
    """Отчёт «Сохранность меток»: как облачные модели возвращают метки, по счётчикам событий restore за период.
    Без отбора — последние LABEL_DAYS дней; пустое поле «с» — весь журнал; source — чаты или агенты."""
    if since is None:
        since, today = _label_dates(request)
        until = until or today
    if source and source not in LABEL_SOURCES:
        raise HTTPException(400, "Неизвестный источник ответов")
    rows = _label_report(repo_of(request), _day_start(request, since), _day_start(request, until, 1), source,
                         translate=for_request(request))
    return page(
        request, "labels.html", viewer, rows=rows, since=since, until=until, source=source, sources=LABEL_SOURCES,
        share=LABEL_DISTORTION_SHARE, minimum=LABEL_MIN_LABELS, styles=LABEL_STYLES, style=repo_of(request).label_style(),
    )


@router.post("/label-style")
def save_label_style(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Вид метки в новых чатах (FR-5.10): обычные чаты, чаты шлюза агентов и чаты API без явного label_style.
    Созданные чаты сохраняют свой вид."""
    style = form.get("style", "")
    if style not in LABEL_STYLES:
        raise HTTPException(400, "Неизвестный вид метки")
    repo = repo_of(request)
    repo.set_label_style(style)
    repo.audit("settings_changed", viewer.user.id, section="label_style", style=style)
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


def _measure(app, user_id: str, layers: list[str]) -> None:
    """Замер на общем снимке всех частей эталона. В журнал идут только счётчики."""
    rust.measure_gold(app, user_id, layers, runner, DetectorError)


@router.get("/gold")
def gold(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    """Число примеров и разметка по типам — без текстов: чужие тексты администратор не видит (раздел 4 ТЗ).
    Паспорт качества — последний замер собственного набора и открытых наборов, раздельно."""
    context = rust.gold_page(request, runner, coverage, _passport_view, dict(coverage.SCENARIOS))
    return page(request, "gold.html", viewer, target=GOLD_TARGET, **context)


@router.post("/gold/measure")
def measure_gold(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    """Замер собственного набора фоновым заданием; повторное нажатие, пока он идёт, второго не запускает."""
    app = request.app
    layers = rust.check_gold(app.state, runner)
    with _MEASURING:
        if app.state.measure["status"] in ("queued", "running"):
            return _redirect("/settings/gold")
        app.state.measure = {"status": "queued", "layers": layers}
        state = app.state.measure
        reservation = None
        try:
            reservation = app.state.measures.budget.reserve(viewer.user.id)
            app.state.measures.submit_reserved(
                _measure, (app, viewer.user.id, layers), reservation, user=viewer.user.id, kind="measure",
                cancelled=lambda reason: state.update(status="failed", error=reason),
            )
        except Exception:
            if reservation is not None:
                reservation.release()
            app.state.measure = {"status": "failed", "layers": layers, "error": "Замер не поставлен в очередь: повторите позже"}
            raise
    return _redirect("/settings/gold")


@router.get("/gold/measure/status")
def measure_status(request: Request, viewer: Viewer = Depends(get_admin)) -> Response:
    """Для опроса из app.js: только состояние."""
    return JSONResponse({"status": request.app.state.measure["status"]})


@router.post("/gold/{gold_id}/delete")
def delete_gold(request: Request, gold_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    repo = repo_of(request)
    if not repo.delete_gold(gold_id):
        raise HTTPException(404, "Пример не найден")
    repo.audit("gold_deleted", viewer.user.id)
    return _redirect("/settings/gold")
