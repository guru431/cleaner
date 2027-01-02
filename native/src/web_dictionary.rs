//! Administrative writes and impact previews. Only the authenticated
//! endpoint chooses the action. A review form cannot supply aliases,
//! comments or a different chat's identifier.
use super::{
    Dict, Obj,
    admin::{field, http_error},
    casefold, index,
    response::{redirect, state, web_page},
    settings::{dictionary_csv, dictionary_page},
};
use crate::{
    service::{callback, fields},
    text::space,
};
use indexmap::IndexMap;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyTuple},
};
use std::collections::HashSet;

const DUPLICATE: &str = "Такое значение уже есть в этом списке словаря";

fn list(py: Python<'_>, value: &str) -> PyResult<()> {
    if !matches!(value, "always" | "never") {
        return Err(http_error(py, 400, "Неизвестный список")?);
    }
    Ok(())
}

pub(super) fn entity<'py>(py: Python<'py>, value: &str) -> PyResult<Obj<'py>> {
    let kind = py.import("cleaner.core.types")?.getattr("EntityType")?;
    match kind.call1((value,)) {
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            Err(http_error(py, 400, "Неизвестный тип")?)
        }
        result => result,
    }
}

fn checked_filter<'py>(py: Python<'py>, group: &str, code: &str) -> PyResult<Option<Obj<'py>>> {
    if !group.is_empty() {
        list(py, group)?;
    }
    if code.is_empty() {
        Ok(None)
    } else {
        entity(py, code).map(Some)
    }
}

// Only validated filter codes and a page number are safe for the URL.
// The search text and row focus are carried only by the submitted form.
#[pyfunction]
fn dictionary_query(group: &str, code: &str, page: usize) -> String {
    use super::http::parameter;
    let mut query = String::from("?");
    if !group.is_empty() {
        parameter(&mut query, "list", group);
    }
    if !code.is_empty() {
        parameter(&mut query, "type", code);
    }
    if page > 1 {
        parameter(&mut query, "page", &page.to_string());
    }
    if query.len() == 1 {
        query.clear();
    }
    query
}

#[pyfunction]
fn dictionary_search_target(form: &Dict<'_>) -> PyResult<Option<String>> {
    if !field(form, "q")?.trim_matches(space).is_empty() {
        return Ok(None);
    }
    let group = field(form, "list")?;
    let kind = field(form, "type")?;
    checked_filter(form.py(), &group, &kind)?;
    let page = index(&field(form, "page")?).unwrap_or(1);
    Ok(Some(format!(
        "/settings/dictionary{}",
        dictionary_query(&group, &kind, page)
    )))
}

#[pyfunction]
fn dictionary_view<'py>(
    repo: &Obj<'py>,
    filters: (&str, &str, &str, &str, &str),
) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let (group, code, raw, search, focus) = filters;
    let kind = checked_filter(py, group, code)?;
    let ui = py.import("cleaner.web.routes_settings")?;
    let size = ui.getattr("DICTIONARY_PAGE")?.extract()?;
    let names = py.import("cleaner.web.render")?.getattr("TYPE_NAMES")?;
    let inflected = py
        .import("cleaner.core.detect.dictionary")?
        .getattr("INFLECTED_TYPES")?;
    let rows = repo.call_method0("dictionary")?;
    let (shown, mut lists, counts, chosen, number, pages) =
        dictionary_page(rows.cast()?, group, code, search, focus, raw, size)?;
    for name in ["always", "never"] {
        lists.entry(name.to_owned()).or_default();
    }
    let mut present = vec![];
    for t in py
        .import("cleaner.core.types")?
        .getattr("EntityType")?
        .try_iter()?
    {
        let t = t?;
        if let Some(&count) = counts.get(t.extract::<&str>()?) {
            let label = names.get_item(&t)?;
            present.push((t, label, count));
        }
    }
    Ok(
        fields!(py,"rows"=>shown,"total"=>rows.len()?,"chosen"=>chosen,
        "types"=>names,"lists"=>ui.getattr("LIST_NAMES")?,"inflected"=>inflected,
        "by_list"=>lists,"present"=>present,"shown_list"=>group,"shown_type"=>kind,
        "q"=>search.trim_matches(space),"first"=>(number-1)*size+1,
        "number"=>number,"pages"=>pages,"query"=>callback!(py,dictionary_query,group,code),"focus"=>focus),
    )
}

#[pyfunction]
fn dictionary_response<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    form: Option<&Dict<'py>>,
) -> PyResult<Obj<'py>> {
    let (params, search) = if let Some(fields) = form {
        if let Some(target) = dictionary_search_target(fields)? {
            return redirect(request.py(), &target);
        }
        (fields.as_any().clone(), field(fields, "q")?)
    } else {
        // Never allow a URL to carry a query with private dictionary values.
        (request.getattr("query_params")?, String::new())
    };
    let filters = (
        params.call_method1("get", ("list", ""))?,
        params.call_method1("get", ("type", ""))?,
        params.call_method1("get", ("page", "1"))?,
    );
    let fields = dictionary_view(
        &state(request)?.getattr("repo")?,
        (
            filters.0.extract()?,
            filters.1.extract()?,
            filters.2.extract()?,
            &search,
            "",
        ),
    )?;
    web_page(request, "dictionary.html", viewer, 200, Some(&fields))
}

fn return_to<'py>(form: &Dict<'py>, id: &str) -> PyResult<Option<Dict<'py>>> {
    let py = form.py();
    if field(form, "return_to")? == "builtin" || field(form, "back")? == "builtin" {
        return Ok(Some(fields!(py,"builtin"=>true)));
    }
    if !form.contains("return_to")? {
        return Ok(None);
    }
    let group = field(form, "return_list")?;
    let kind = field(form, "return_type")?;
    checked_filter(py, &group, &kind)?;
    let focus = if id.is_empty() {
        field(form, "return_nearby")?
    } else {
        id.to_owned()
    };
    Ok(Some(
        fields!(py, "list" => group, "type" => kind, "focus" => focus,
        "page" => form.call_method1("get", ("return_page", "1"))?, "q" => field(form,"return_q")?),
    ))
}

fn kind<'py>(form: &Dict<'py>, group: &str) -> PyResult<Option<Obj<'py>>> {
    if group == "always" {
        Ok(Some(entity(form.py(), &field(form, "type")?)?))
    } else {
        Ok(None)
    }
}

fn inflect(form: &Dict<'_>, group: &str, kind: &Option<Obj<'_>>) -> PyResult<bool> {
    if group != "always" || field(form, "inflect")? != "1" {
        return Ok(false);
    }
    form.py()
        .import("cleaner.core.detect.dictionary")?
        .getattr("INFLECTED_TYPES")?
        .contains(kind)
}

type Preview<'py> = Option<(Dict<'py>, Vec<String>)>;

#[pyfunction]
fn dictionary_change<'py>(
    repo: &Obj<'py>,
    actor: &str,
    form: &Dict<'py>,
    action: &str,
    id: &str,
    chat: Option<&str>,
) -> PyResult<Preview<'py>> {
    let py = repo.py();
    let (group, value, kind) = match action {
        "add" => {
            let group = field(form, "list")?;
            let value = field(form, "value")?.trim_matches(space).to_owned();
            if chat.is_some() && (!matches!(group.as_str(), "always" | "never") || value.is_empty())
            {
                return Err(http_error(py, 400, "Укажите значение и список")?);
            }
            list(py, &group)?;
            if value.is_empty() {
                return Err(http_error(py, 400, "Укажите значение")?);
            }
            if chat.is_some()
                && repo
                    .call_method1("in_dictionary", (&group, &value))?
                    .is_truthy()?
            {
                return Err(http_error(py, 400, DUPLICATE)?);
            }
            let t = kind(form, &group)?;
            (group, value, t)
        }
        "delete" | "edit" => {
            let mut selected = None;
            for row in repo.call_method0("dictionary")?.try_iter()? {
                let row = row?;
                if row.getattr("id")?.eq(id)? {
                    selected = Some(row);
                    break;
                }
            }
            let Some(row) = selected else {
                return Err(http_error(py, 404, "Запись не найдена")?);
            };
            let group: String = row.getattr("list")?.extract()?;
            if action == "delete" {
                if field(form, "action")? == "impact" {
                    let op = fields!(py, "kind"=>"delete","id"=>id,"return"=>return_to(form, "")?);
                    return Ok(Some((op, vec![])));
                }
                repo.call_method1("delete_dictionary", (id,))?;
                repo.call_method(
                    "audit",
                    ("dictionary_changed", actor),
                    Some(&fields!(py, "action"=>action, "list"=>group)),
                )?;
                return Ok(None);
            }
            (
                group,
                row.getattr("value")?.extract()?,
                row.getattr("type")?.extract()?,
            )
        }
        _ => return Err(PyValueError::new_err("invalid dictionary action")),
    };
    let inflect = inflect(form, &group, &kind)?;
    let mut aliases = vec![];
    let mut comment = String::new();
    if chat.is_none() {
        if let Some(raw) = form.get_item("aliases")? {
            for alias in raw.call_method0("splitlines")?.try_iter()? {
                let alias = alias?;
                let alias = alias.extract::<&str>()?.trim_matches(space);
                if !alias.is_empty() {
                    aliases.push(alias.to_owned());
                }
            }
        }
        comment = field(form, "comment")?.trim_matches(space).to_owned();
        if !aliases.is_empty() {
            let validate = py
                .import("cleaner.core.entities.resolve")?
                .getattr("validate_structured_aliases")?;
            if let Err(err) = validate.call1((&kind, &value, PyTuple::new(py, &aliases)?)) {
                if err.is_instance_of::<PyValueError>(py) {
                    return Err(http_error(py, 400, &err.value(py).to_string())?);
                }
                return Err(err);
            }
        }
        if action == "add"
            && repo
                .call_method1("in_dictionary", (&group, &value))?
                .is_truthy()?
        {
            return Err(http_error(py, 400, DUPLICATE)?);
        }
        if action == "edit" || field(form, "action")? == "impact" {
            let mut forms = vec![];
            if inflect {
                let entry = py
                    .import("cleaner.core.detect.dictionary")?
                    .call_method1("entry", (&kind, &value, PyTuple::new(py, &aliases)?, true))?;
                let seen: HashSet<_> = aliases.iter().collect();
                for form in entry.getattr("aliases")?.try_iter()? {
                    let form: String = form?.extract()?;
                    if !seen.contains(&form) {
                        forms.push(form);
                    }
                }
            }
            let kind = kind.as_ref().map(|t| t.getattr("value")).transpose()?;
            let row = fields!(py,"id"=>id,"list"=>group,"value"=>value,"type"=>kind,
                "aliases"=>aliases,"comment"=>comment,"inflect"=>inflect);
            let operation = fields!(py, "kind"=>action,"return"=>return_to(form,id)?);
            if action == "add" {
                operation.set_item("rows", vec![row])?;
            } else {
                operation.set_item("row", row)?;
            }
            return Ok(Some((operation, forms)));
        }
    }
    if let Err(err) = repo.call_method1(
        "add_dictionary",
        (
            &group,
            value,
            kind,
            PyTuple::new(py, aliases)?,
            comment,
            inflect,
        ),
    ) {
        if err.is_instance_of::<PyValueError>(py) {
            return Err(http_error(py, 400, DUPLICATE)?);
        }
        return Err(err);
    }
    let details = fields!(py,"action"=>action,"list"=>group);
    if let Some(chat) = chat {
        repo.call_method("audit", ("dictionary_changed", actor, chat), Some(&details))?;
    } else {
        repo.call_method("audit", ("dictionary_changed", actor), Some(&details))?;
    }
    Ok(None)
}

#[pyfunction]
fn dictionary_import<'py>(
    repo: &Obj<'py>,
    actor: &str,
    form: &Dict<'py>,
    delimiters: &Dict<'py>,
    limit: isize,
    shown: usize,
) -> PyResult<Option<Dict<'py>>> {
    let py = repo.py();
    let group = field(form, "list")?;
    list(py, &group)?;
    let delimiter = field(form, "delimiter")?;
    let Some(separator) = delimiters.get_item(&delimiter)? else {
        return Err(http_error(py, 400, "Выберите разделитель")?);
    };
    let kind = kind(form, &group)?;
    let inflect = inflect(form, &group, &kind)?;
    let destination = return_to(form, "")?;
    let alias = index(&field(form, "alias_index")?);
    let include_alias = alias.filter(|_| group == "always");
    let (mut existing, mut known) = (HashSet::new(), HashSet::new());
    for row in repo.call_method0("dictionary")?.try_iter()? {
        let row = row?;
        let value = row.getattr("value")?;
        if row.getattr("list")?.eq(&group)? {
            known.insert(value.extract::<&str>()?.to_lowercase());
        }
        if include_alias.is_some() {
            existing.insert(casefold(py, value.extract()?)?);
            for name in row.getattr("aliases")?.try_iter()? {
                existing.insert(casefold(py, name?.extract()?)?);
            }
        }
    }
    let text = form.call_method1("get", ("csv", ""))?;
    let column = field(form, "column")?;
    let choice = field(form, "column_index")?;
    let parsed = dictionary_csv(
        py,
        text.extract()?,
        separator.extract()?,
        (&choice, column.trim_matches(space)),
        known,
        limit,
        include_alias.map(|i| (i, existing)),
    );
    let ((headers, column, new, values, skipped, count), aliases, conflicts) = match parsed {
        Ok(data) => data,
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            return Err(http_error(py, 400, &err.value(py).to_string())?);
        }
        Err(err) => return Err(err),
    };
    let action = field(form, "action")?;
    if matches!(action.as_str(), "save" | "impact") {
        if !conflicts.is_empty() && field(form, "skip_conflicts")? != "yes" {
            return Err(http_error(
                py,
                400,
                "Исправьте спорные варианты или подтвердите их пропуск в предпросмотре",
            )?);
        }
        if column.is_none() {
            return Err(http_error(
                py,
                400,
                "Выберите колонку из первой строки файла",
            )?);
        }
        if action == "impact" {
            let mut rows = vec![];
            let kind = kind.as_ref().map(|t| t.getattr("value")).transpose()?;
            for value in new {
                let forms = aliases.get(&value).map(Vec::as_slice).unwrap_or_default();
                rows.push(
                    fields!(py, "id"=>"", "list"=>&group, "value"=>value, "type"=>&kind,
                    "aliases"=>forms,"comment"=>"", "inflect"=>inflect),
                );
            }
            return Ok(Some(
                fields!(py,"kind"=>"add","import"=>true,"rows"=>rows,"return"=>destination),
            ));
        }
        let added =
            repo.call_method1("add_dictionary_many", (&group, new, kind, inflect, aliases))?;
        if added.is_truthy()? {
            repo.call_method(
                "audit",
                ("dictionary_import", actor),
                Some(&fields!(py, "list"=>group, "count"=>added)),
            )?;
        }
        return Ok(None);
    }
    let mut counts = IndexMap::new();
    for &(_, reason) in &skipped {
        *counts.entry(reason).or_insert(0usize) += 1;
    }
    Ok(Some(
        fields!(py, "csv_text"=>text, "headers"=>headers, "column"=>column, "aliases"=>aliases,
        "conflicts"=>conflicts, "alias_index"=>alias, "delimiter"=>delimiter, "list_"=>group, "type_"=>kind,
        "shown"=>&new[..new.len().min(shown)], "new"=>new, "total"=>values.len(), "inflect"=>inflect,
        "records"=>count, "skipped"=>skipped, "counts"=>counts, "destination"=>destination),
    ))
}

// A global dictionary write can succeed before reprocessing this chat
// fails. Offer to retry only the refresh, without replaying the write or
// reflecting the submitted dictionary contents in the recovery form.
fn review_dictionary<'py>(
    state: &Obj<'py>,
    chat: &str,
    actor: &str,
    form: &Dict<'py>,
    tr: &Obj<'py>,
) -> PyResult<Option<Dict<'py>>> {
    let py = state.py();
    dictionary_change(&state.getattr("repo")?, actor, form, "add", "", Some(chat))?;
    let result = state
        .getattr("service")?
        .call_method1("refresh", (chat, actor));
    match result {
        Err(err) if err.is_instance(py, &py.import("cleaner.service")?.getattr("EditRefused")?) => {
            let detail = super::errors::localized_error(tr, err.value(py).str()?.as_any())?;
            let message = super::message(
                tr,
                "Запись добавлена в общий словарь. Чат не обновлён. {detail}",
                [("detail", detail)],
            )?;
            let retry = PyDict::new(py);
            for key in ["item_id", "back"] {
                if let Some(value) = form.get_item(key)? {
                    retry.set_item(key, value)?;
                }
            }
            let back = super::review::review_destination(chat, form)?;
            Ok(Some(
                fields!(py,"code"=>409,"message"=>message,"back"=>(back,"К чату"),
                "action"=>format!("/chats/{chat}/refresh"),"action_title"=>"Повторить обновление чата","action_fields"=>retry),
            ))
        }
        Err(err) if err.is_instance_of::<pyo3::exceptions::PyKeyError>(py) => {
            Err(http_error(py, 404, super::actions::MISSING_CHAT)?)
        }
        Err(err) => Err(err),
        Ok(_) => Ok(None),
    }
}

#[pyfunction]
fn review_dictionary_response<'py>(
    request: &Obj<'py>,
    chat: &str,
    viewer: &Obj<'py>,
    form: &Dict<'py>,
    tr: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let user = viewer.getattr("user")?.getattr("id")?;
    match review_dictionary(&state(request)?, chat, user.extract()?, form, tr)? {
        Some(failure) => web_page(request, "error.html", viewer, 409, Some(&failure)),
        None => redirect(
            request.py(),
            &super::review::review_destination(chat, form)?,
        ),
    }
}

type Action<'py> = (&'static str, Option<Dict<'py>>);

fn enum_titles<'py>(names: &Dict<'py>) -> PyResult<Dict<'py>> {
    let pairs = PyDict::new(names.py());
    for (kind, name) in names.iter() {
        pairs.set_item(kind.getattr("value")?, name)?;
    }
    Ok(pairs)
}

fn impact_page<'py>(
    repo: &Obj<'py>,
    actor: &str,
    operation: &Dict<'py>,
    forms: Option<Vec<String>>,
) -> PyResult<Action<'py>> {
    let py = repo.py();
    let ui = py.import("cleaner.web.routes_settings")?;
    let preview = py
        .import("cleaner.settings_impact")?
        .call_method1("preview", (repo, actor, operation));
    let page = match preview {
        Err(e)
            if e.is_instance(
                py,
                &py.import("cleaner.core.detect.base")?
                    .getattr("DetectorError")?,
            ) =>
        {
            return Err(http_error(
                py,
                409,
                "Не удалось выполнить оценку. Проверьте шаблоны.",
            )?);
        }
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            return Err(http_error(py, 409, e.value(py).str()?.extract()?)?);
        }
        other => other?.cast_into::<PyDict>()?,
    };
    let section = if let Some(target) = operation.get_item("return")?
        && target.is_truthy()?
        && target.call_method1("get", ("builtin",))?.is_truthy()?
    {
        "builtin"
    } else if matches!(field(operation, "kind")?.as_str(), "policies" | "undo") {
        "policies"
    } else {
        "dictionary"
    };
    if let Some(forms) = forms {
        page.set_item("inflected_forms", forms)?;
    }
    page.set_item("cancel_url", ui.getattr("PAGES")?.get_item(section)?)?;
    page.set_item("lists", ui.getattr("LIST_NAMES")?)?;
    page.set_item("shown_rows", ui.getattr("_SHOWN")?)?;
    page.set_item(
        "type_names",
        enum_titles(
            py.import("cleaner.web.render")?
                .getattr("TYPE_NAMES")?
                .cast()?,
        )?,
    )?;
    page.set_item(
        "policy_names",
        enum_titles(ui.getattr("POLICY_NAMES")?.cast()?)?,
    )?;
    Ok(("settings_impact.html", Some(page)))
}

// Keep the receipt and all dictionary rows in the POST response. Redirects
// contain only fixed paths, never the entered value or the search term.
fn settings_action<'py>(
    repo: &Obj<'py>,
    actor: &str,
    form: &Dict<'py>,
    action: &str,
    id: &str,
) -> PyResult<Action<'py>> {
    let py = repo.py();
    let ui = py.import("cleaner.web.routes_settings")?;
    match action {
        "undo" => impact_page(repo, actor, &fields!(py,"kind"=>"undo"), None),
        "apply" => {
            let result = py
                .import("cleaner.settings_impact")?
                .call_method1("apply", (repo, actor, field(form, "receipt")?));
            let target = match result {
                Err(e) if e.is_instance_of::<PyValueError>(py) => {
                    return Err(http_error(py, 409, e.value(py).str()?.extract()?)?);
                }
                other => other?,
            };
            if !target.is_truthy()? {
                return Ok(("/settings/policies", None));
            }
            if target.call_method1("get", ("builtin",))?.is_truthy()? {
                return Ok(("/settings/builtin", None));
            }
            let page = dictionary_view(
                repo,
                (
                    target.get_item("list")?.extract()?,
                    target.get_item("type")?.extract()?,
                    target.get_item("page")?.extract()?,
                    target.get_item("q")?.extract()?,
                    target.get_item("focus")?.extract()?,
                ),
            )?;
            Ok(("dictionary.html", Some(page)))
        }
        "policies" => {
            let types = py.import("cleaner.core.types")?;
            let defaults = types.call_method0("default_policies")?;
            let changes = super::admin::policy_form(
                repo,
                actor,
                form,
                defaults.cast()?,
                &types.getattr("Policy")?,
            )?;
            match changes {
                None => Ok(("/settings/policies", None)),
                Some(rules) => impact_page(
                    repo,
                    actor,
                    &fields!(py,"kind"=>"policies","policies"=>rules),
                    None,
                ),
            }
        }
        "add" | "edit" | "delete" => {
            match dictionary_change(repo, actor, form, action, id, None)? {
                Some((op, forms)) => {
                    impact_page(repo, actor, &op, (action != "delete").then_some(forms))
                }
                None if action == "add" && field(form, "back")? == "builtin" => {
                    Ok(("/settings/builtin", None))
                }
                None => Ok(("/settings/dictionary", None)),
            }
        }
        "import" => {
            let limit = py
                .import("csv")?
                .call_method0("field_size_limit")?
                .extract()?;
            let result = dictionary_import(
                repo,
                actor,
                form,
                ui.getattr("DELIMITERS")?.cast()?,
                limit,
                ui.getattr("_SHOWN")?.extract()?,
            )?;
            match result {
                None => Ok(("/settings/dictionary", None)),
                Some(op) if op.call_method1("get", ("import",))?.is_truthy()? => {
                    impact_page(repo, actor, &op, None)
                }
                Some(page) => Ok(("import_preview.html", Some(page))),
            }
        }
        _ => Err(PyValueError::new_err("unknown settings action")),
    }
}

#[pyfunction]
#[pyo3(signature=(request, viewer, form, action, entry_id=""))]
fn settings_response<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    form: &Dict<'py>,
    action: &str,
    entry_id: &str,
) -> PyResult<Obj<'py>> {
    let repo = state(request)?.getattr("repo")?;
    let actor = viewer.getattr("user")?.getattr("id")?;
    match settings_action(&repo, actor.extract()?, form, action, entry_id)? {
        (name, Some(fields)) => web_page(request, name, viewer, 200, Some(&fields)),
        (target, None) => redirect(request.py(), target),
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(settings_response, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_response, m)?)?;
    m.add_function(wrap_pyfunction!(review_dictionary_response, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_view, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_search_target, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_change, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_import, m)?)
}
