//! Mutating administrative forms. The router has already checked CSRF
//! and the administrator role; resolve all references against current data.
use super::{
    Dict, Obj,
    admin::{field, http_error, provider_moved},
    dashboard::internal_suffix,
    dictionary::entity,
    requests::provider_fields,
    response::{redirect, state, web_page},
};
use crate::{service::fields, storage, text::space};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};
use std::collections::HashSet;

fn checked<T>(py: Python<'_>, value: PyResult<T>) -> PyResult<T> {
    match value {
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            Err(http_error(py, 400, &err.value(py).to_string())?)
        }
        result => result,
    }
}

pub(super) fn password<'py>(form: &Dict<'py>) -> PyResult<Obj<'py>> {
    let py = form.py();
    let auth = py.import("cleaner.web.auth")?;
    checked(
        py,
        auth.call_method1(
            "hash_password",
            (form.call_method1("get", ("password", ""))?,),
        ),
    )
}

#[pyfunction]
fn admin_create(repo: &Obj<'_>, actor: &str, form: &Dict<'_>) -> PyResult<()> {
    let py = repo.py();
    let role = field(form, "role")?;
    if !matches!(role.as_str(), "user" | "admin") {
        return Err(http_error(py, 400, "Укажите логин и роль")?);
    }
    let login = checked(
        py,
        py.import("cleaner.web.auth")?
            .call_method1("local_login", (field(form, "login")?,)),
    )?;
    let result = repo.call_method1("create_local_user", (login, password(form)?, &role));
    let user = match result {
        Err(err)
            if err
                .value(py)
                .is_instance(&py.import("sqlite3")?.getattr("IntegrityError")?)? =>
        {
            return Err(http_error(py, 400, "Такой логин уже есть")?);
        }
        result => checked(py, result)?,
    };
    repo.call_method(
        "audit",
        ("user_created", actor),
        Some(&fields!(py, "target"=>user, "role"=>role)),
    )?;
    Ok(())
}

fn change_networks(
    state: &Obj<'_>,
    actor: &str,
    form: &Dict<'_>,
    peer: &str,
    key: &str,
) -> PyResult<()> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let _lock = storage::lock(&repo)?;
    let access = state.getattr("network_access")?;
    if access.is_none() {
        return Err(http_error(py, 400, "Профиль клиентских сетей не задан")?);
    }
    if !form
        .call_method1("get", ("revision",))?
        .eq(access.getattr("revision")?)?
    {
        return Err(http_error(
            py,
            409,
            "Правила изменились. Обновите страницу",
        )?);
    }
    let action = field(form, "action")?;
    let next = checked(
        py,
        access.call_method1("change", (&action, field(form, "network")?, peer)),
    )?;
    let allowed = next
        .getattr("allowed")?
        .try_iter()?
        .map(|n| Ok(n?.to_string()))
        .collect::<PyResult<Vec<_>>>()?;
    storage::write(&repo, || {
        repo.call_method1("set_setting", (key, allowed.join(" ")))?;
        repo.call_method(
            "audit",
            ("settings_changed", actor),
            Some(&fields!(py,
            "section"=>"networks","action"=>action,"count"=>allowed.len())),
        )?;
        Ok(())
    })?;
    state.setattr("network_access", next)
}

#[pyfunction]
fn network_response<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    form: Option<&Dict<'py>>,
    key: &str,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let state = state(request)?;
    let client = request.getattr("client")?;
    if let Some(fields) = form {
        let host = if client.is_none() {
            String::new()
        } else {
            client.getattr("host")?.extract()?
        };
        let actor = viewer.getattr("user")?.getattr("id")?;
        change_networks(&state, actor.extract()?, fields, &host, key)?;
        return redirect(py, "/settings/networks");
    }
    let access = state.getattr("network_access")?;
    let peer = if access.is_none() {
        None
    } else {
        Some(
            py.import("ipaddress")?
                .call_method1("IPv4Address", (client.getattr("host")?,))?,
        )
    };
    let fields = fields!(py, "access" => access, "peer" => peer);
    web_page(request, "networks.html", viewer, 200, Some(&fields))
}

#[pyfunction]
fn default_layers(state: &Obj<'_>, actor: &str, form: &Dict<'_>) -> PyResult<()> {
    let repo = state.getattr("repo")?;
    let py = repo.py();
    let ner = field(form, "ner")? == "yes";
    let llm = field(form, "llm")? == "yes";
    if llm
        && !super::actions::gateway_ready(state)?
        && !repo
            .call_method0("layer_defaults")?
            .get_item("llm")?
            .is_truthy()?
    {
        return Err(http_error(
            py,
            400,
            "Укажите CLEANER_GATEWAY_KEY в окружении службы",
        )?);
    }
    repo.call_method1("set_layer_defaults", (fields!(py,"ner"=>ner,"llm"=>llm),))?;
    repo.call_method(
        "audit",
        ("settings_changed", actor),
        Some(&fields!(py,
        "section"=>"layers","ner"=>ner,"llm"=>llm)),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn apply_suffixes(repo: &Obj<'_>) -> PyResult<()> {
    let py = repo.py();
    py.import("cleaner.core.entities.hostmap")?.call_method1(
        "set_extra_suffixes",
        (repo.call_method0("internal_suffixes")?,),
    )?;
    // Cached domain decisions depend on the administrator's suffixes.
    crate::pipeline::clear_strings(py)
}

#[pyfunction]
fn change_suffix(repo: &Obj<'_>, actor: &str, raw: &str, add: bool, key: &str) -> PyResult<()> {
    let py = repo.py();
    {
        let _lock = storage::lock(repo)?;
        let mut current: Vec<String> = repo.call_method0("internal_suffixes")?.extract()?;
        if add {
            let Some(value) = internal_suffix(raw) else {
                return Err(http_error(
                    py,
                    400,
                    "Суффикс — части из латинских букв, цифр и дефиса через точку: «loc», «corp.example»",
                )?);
            };
            let hostmap = py.import("cleaner.core.entities.hostmap")?;
            if current.contains(&value)
                || hostmap.getattr("INTERNAL_SUFFIXES")?.contains(&value)?
                || hostmap
                    .call_method1("has_known_suffix", (format!("name.{value}"),))?
                    .is_truthy()?
            {
                return Err(http_error(py, 400, "Этот суффикс уже известен")?);
            }
            current.push(value);
        } else {
            let before = current.len();
            current.retain(|v| v != raw);
            if current.len() == before {
                return Err(http_error(py, 404, "Суффикс не найден")?);
            }
        }
        repo.call_method1(
            "set_setting",
            (key, py.import("json")?.call_method1("dumps", (current,))?),
        )?;
        apply_suffixes(repo)?;
    }
    repo.call_method(
        "audit",
        ("settings_changed", actor),
        Some(&fields!(py,
        "section"=>"internal_suffixes","action"=>if add {"add"} else {"delete"})),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn save_provider(
    repo: &Obj<'_>,
    actor: &str,
    id: &str,
    form: &Dict<'_>,
    protocols: HashSet<String>,
    auth: HashSet<String>,
    cloud: &Obj<'_>,
) -> PyResult<()> {
    let py = repo.py();
    let editing = !id.is_empty();
    if editing && repo.call_method1("provider", (id,))?.is_none() {
        return Err(http_error(py, 404, "Подключение не найдено")?);
    }
    let (name, url, protocol, style, models, key) = checked(
        py,
        provider_fields(form.extract()?, protocols, auth, editing),
    )?;
    cloud.call_method1("check_url", (&url,))?;
    let raw = field(form, "max_tokens")?;
    let limit = py
        .import("builtins")?
        .getattr("int")?
        .call1((if raw.is_empty() { "4096" } else { &raw },))?;
    let raw = field(form, "extra_body")?;
    let raw = raw.trim_matches(space);
    let extra = py
        .import("json")?
        .call_method1("loads", (if raw.is_empty() { "{}" } else { raw },))?;
    cloud.call_method1("check_extra_body", (&extra, &protocol))?;
    if limit.lt(1)? || limit.gt(1_000_000)? {
        return Err(http_error(
            py,
            400,
            "Предел длины ответа — от 1 до 1 000 000 токенов",
        )?);
    }
    let enabled = field(form, "enabled")? == "yes";
    let provider = py
        .import("cleaner.storage.repo")?
        .getattr("Provider")?
        .call1((
            id,
            name,
            protocol,
            url,
            style,
            key.as_deref().unwrap_or_default(),
            PyTuple::new(py, models)?,
            limit,
            extra,
            enabled,
        ))?;
    // Check FR-8.10 against the same connection that will be updated. A
    // concurrent administrator must not change the key destination between
    // the comparison and the write.
    let _lock = storage::lock(repo)?;
    let details = if editing {
        let old = repo.call_method1("provider", (id,))?;
        if old.is_none() {
            return Err(http_error(py, 404, "Подключение не найдено")?);
        }
        if key.is_none() && provider_moved(&old, &provider)? {
            return Err(http_error(
                py,
                400,
                "Адрес или способ передачи ключа изменился: укажите ключ заново",
            )?);
        }
        repo.call_method1("update_provider", (provider, &key))?;
        fields!(py,"action"=>"update","id"=>id,"key_changed"=>key.is_some())
    } else {
        let id = repo.call_method1("add_provider", (provider,))?;
        fields!(py,"action"=>"add","id"=>id)
    };
    repo.call_method("audit", ("provider_changed", actor), Some(&details))?;
    Ok(())
}

// Use the very same regex dialect and timeout as the detector. A timeout
// may come from the first call or from any step of the lazy iterator.
fn trial_matches<'py>(
    expression: &str,
    sample: &Obj<'py>,
    tr: &Obj<'py>,
) -> PyResult<(Bound<'py, PyList>, usize)> {
    let py = sample.py();
    let regex = py.import("regex")?;
    let compiled = match regex.call_method1("compile", (expression,)) {
        Err(e) if e.is_instance(py, &regex.getattr("error")?) => {
            let reason = super::message(
                tr,
                "Выражение не разбирается: {detail}",
                [("detail", e.value(py).str()?)],
            )?;
            return Err(http_error(py, 400, &reason)?);
        }
        other => other?,
    };
    if !compiled.call_method1("match", ("",))?.is_none() {
        return Err(http_error(py, 400, "Шаблон находит пустую строку")?);
    }
    let timeout = py
        .import("cleaner.core.detect.dictionary")?
        .getattr("PATTERN_TIMEOUT")?;
    let scan = || {
        let hits =
            compiled.call_method("finditer", (sample,), Some(&fields!(py,"timeout"=>timeout)))?;
        let matches = PyList::empty(py);
        let mut empty = 0;
        for hit in hits.try_iter()? {
            let hit = hit?;
            if hit.call_method0("start")?.eq(hit.call_method0("end")?)? {
                empty += 1;
            } else {
                matches.append(hit.call_method0("group")?)?;
            }
        }
        Ok::<_, PyErr>((matches, empty))
    };
    match scan() {
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyTimeoutError>(py) => {
            Err(http_error(py, 400, "Шаблон ищет слишком долго")?)
        }
        result => result,
    }
}

fn pattern_change<'py>(
    request: &Obj<'py>,
    actor: &str,
    form: &Dict<'py>,
    tr: &Obj<'py>,
    sanitize: &Obj<'py>,
) -> PyResult<Option<Dict<'py>>> {
    let py = form.py();
    let name = field(form, "name")?;
    let name = name.trim_matches(space);
    let expression = field(form, "regex")?;
    if name.is_empty() || expression.is_empty() {
        return Err(http_error(py, 400, "Укажите название и выражение")?);
    }
    let kind = entity(py, &field(form, "type")?)?;
    let sample = form.call_method1("get", ("sample", ""))?;
    let (matches, empty) = trial_matches(&expression, &sample, tr)?;
    let repo = request.getattr("app")?.getattr("state")?.getattr("repo")?;
    if field(form, "action")? == "save" {
        if empty > 0 && matches.is_empty() {
            return Err(http_error(
                py,
                400,
                "На образце шаблон находит только пустые совпадения: скрывать нечего",
            )?);
        }
        repo.call_method1("add_pattern", (name, expression, kind))?;
        repo.call_method(
            "audit",
            ("pattern_changed", actor),
            Some(&fields!(py,"action"=>"add")),
        )?;
        return Ok(None);
    }
    let types = py.import("cleaner.core.types")?;
    let settings = repo.call_method0("settings")?;
    let mut patterns: Vec<Obj> = settings.getattr("patterns")?.extract()?;
    patterns.push(
        types
            .getattr("CustomPattern")?
            .call1((name, expression, kind))?,
    );
    let mut named = patterns
        .into_iter()
        .map(|p| Ok((p.getattr("name")?.extract::<String>()?, p)))
        .collect::<PyResult<Vec<_>>>()?;
    named.sort_by(|a, b| a.0.cmp(&b.0));
    let patterns = PyTuple::new(py, named.into_iter().map(|(_, pattern)| pattern))?;
    let trial = py.import("dataclasses")?.call_method(
        "replace",
        (&settings,),
        Some(&fields!(py,"patterns"=>patterns)),
    )?;
    let mut results = vec![];
    for options in [settings, trial] {
        let state = types
            .getattr("ChatState")?
            .call1(("sample", PyBytes::new(py, &[0; 32])))?;
        let result = sanitize.call1((&state, &sample, options))?;
        let blocked =
            result.getattr("blocked")?.len()? + result.getattr("blocked_surrogates")?.len()?;
        let entities = state.getattr("entities")?;
        let mut spans = vec![];
        for span in result.getattr("spans")?.try_iter()? {
            let span = span?;
            let kind = entities
                .get_item(span.getattr("entity_id")?)?
                .getattr("type")?
                .getattr("value")?;
            spans.push((
                span.getattr("start")?,
                span.getattr("end")?,
                kind,
                span.getattr("sources")?,
            ));
        }
        results.push((result.getattr("sanitized")?, blocked, spans));
    }
    Ok(Some(
        fields!(py,"matches"=>matches,"empty_matches"=>empty,"results"=>results),
    ))
}

#[pyfunction]
fn builtin_page<'py>(
    repo: &Obj<'py>,
    builtin: &Obj<'py>,
    internal: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let mut groups = Vec::new();
    for (name, values) in [
        (
            "Общеизвестные домены",
            builtin.getattr("well_known_domains")?,
        ),
        (
            "Суффиксы арендатора под общеизвестными доменами",
            builtin.getattr("tenant_suffixes")?,
        ),
        ("Служебные имена узлов", builtin.getattr("generic_labels")?),
        (
            "Стандартные учётные записи",
            builtin.getattr("builtin_accounts")?,
        ),
        ("Внутренние суффиксы", internal.clone()),
    ] {
        let mut rows = values
            .try_iter()?
            .map(|v| v?.extract::<String>())
            .collect::<PyResult<Vec<_>>>()?;
        rows.sort_unstable();
        groups.push((name, rows));
    }
    let mut never = Vec::new();
    for row in repo.call_method0("dictionary")?.try_iter()? {
        let row = row?;
        if row.getattr("list")?.eq("never")? {
            never.push(row);
        }
    }
    Ok(
        fields!(py,"lists"=>groups,"never"=>never,"suffixes"=>repo.call_method0("internal_suffixes")?),
    )
}

#[pyfunction]
fn patterns_page<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    form: Option<&Dict<'py>>,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let context = if let Some(form) = form {
        let tr = super::protocol::locale::translator(request)?;
        let sanitize = py.import("cleaner.core.pipeline")?.getattr("sanitize")?;
        let actor = viewer.getattr("user")?.getattr("id")?;
        let result = pattern_change(request, actor.extract()?, form, &tr, &sanitize);
        match result {
            Ok(Some(fields)) => {
                fields.set_item("form", form)?;
                fields
            }
            Ok(None) => return redirect(py, "/settings/patterns"),
            Err(error)
                if error.is_instance(
                    py,
                    &py.import("cleaner.core.detect.base")?
                        .getattr("DetectorError")?,
                ) =>
            {
                return Err(http_error(py, 400, error.value(py).str()?.extract()?)?);
            }
            Err(error) => return Err(error),
        }
    } else {
        fields!(py, "form" => PyDict::new(py), "matches" => py.None())
    };
    context.set_item(
        "types",
        py.import("cleaner.web.render")?.getattr("TYPE_NAMES")?,
    )?;
    context.set_item(
        "rows",
        state(request)?.getattr("repo")?.call_method0("patterns")?,
    )?;
    web_page(request, "patterns.html", viewer, 200, Some(&context))
}

#[pyfunction]
fn policies_page<'py>(repo: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let ui = py.import("cleaner.web.routes_settings")?;
    let labels = ui.getattr("_POLICY_LABELS")?;
    let names = py.import("cleaner.web.render")?.getattr("TYPE_NAMES")?;
    let groups = PyList::empty(py);
    for group in ui.getattr("POLICY_GROUPS")?.try_iter()? {
        let group = group?;
        let mut entries = vec![];
        for kind in group.get_item(1)?.try_iter()? {
            let kind = kind?;
            let label = labels.call_method1("get", (&kind, names.get_item(&kind)?))?;
            entries.push((kind, label));
        }
        groups.append((group.get_item(0)?, entries))?;
    }
    Ok(
        fields!(py, "current" => repo.call_method0("policies")?, "groups" => groups,
        "names" => ui.getattr("POLICY_NAMES")?, "defaults" => py.import("cleaner.core.types")?.call_method0("default_policies")?),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(patterns_page, m)?)?;
    m.add_function(wrap_pyfunction!(policies_page, m)?)?;
    m.add_function(wrap_pyfunction!(builtin_page, m)?)?;
    m.add_function(wrap_pyfunction!(admin_create, m)?)?;
    m.add_function(wrap_pyfunction!(network_response, m)?)?;
    m.add_function(wrap_pyfunction!(default_layers, m)?)?;
    m.add_function(wrap_pyfunction!(change_suffix, m)?)?;
    m.add_function(wrap_pyfunction!(apply_suffixes, m)?)?;
    m.add_function(wrap_pyfunction!(save_provider, m)?)?;
    Ok(())
}
