//! Browser edit actions are selected by the endpoint. Nothing from a
//! submitted form chooses a method, a redirect or an entity from another
//! chat. Preview and commit use the same service operation and version.
use super::{
    Dict, Obj,
    admin::{field, http_error},
    dictionary::entity,
    message,
    response::{redirect, state, web_page},
    review::{edit_details, edit_version, review_destination, surrogate_names},
};
use crate::{service::fields, text::space};
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::PyDict,
};
use std::collections::HashSet;

fn labels(state: &Obj<'_>, id: &str, tr: &Obj<'_>) -> PyResult<String> {
    let names = surrogate_names(state.getattr("surrogates")?.cast::<PyDict>()?)?;
    if let Some(labels) = names.get(id) {
        return Ok(labels.join(", "));
    }
    tr.call1(("сущность",))?.extract()
}

fn review_edit<'py>(
    app: &Obj<'py>,
    chat: &str,
    actor: &str,
    form: &Dict<'py>,
    action: (&str, &str, &str),
    tr: &Obj<'py>,
    names: &Dict<'py>,
) -> PyResult<Option<Dict<'py>>> {
    let result = edit(app, chat, actor, form, action, tr, names);
    super::actions::service_result(app.py(), result, 400, "Сущность не найдена")
}

#[pyfunction]
fn edit_response<'py>(
    request: &Obj<'py>,
    chat: &Obj<'py>,
    viewer: &Obj<'py>,
    form: &Dict<'py>,
    action: &str,
    entity_id: &str,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let id = chat.getattr("id")?;
    let id = id.extract::<&str>()?;
    let user = viewer.getattr("user")?.getattr("id")?;
    let path = request.getattr("url")?.getattr("path")?;
    let tr = super::protocol::locale::translator(request)?;
    let names = py.import("cleaner.web.render")?.getattr("TYPE_NAMES")?;
    let details = review_edit(
        &state(request)?,
        id,
        user.extract()?,
        form,
        (action, entity_id, path.extract()?),
        &tr,
        names.cast()?,
    )?;
    let back = review_destination(id, form)?;
    let Some(fields) = details else {
        return redirect(py, &back);
    };
    fields.set_item("chat", chat)?;
    fields.set_item("back", back)?;
    web_page(request, "edit_preview.html", viewer, 200, Some(&fields))
}

fn edit<'py>(
    app: &Obj<'py>,
    chat: &str,
    actor: &str,
    form: &Dict<'py>,
    action: (&str, &str, &str),
    tr: &Obj<'py>,
    names: &Dict<'py>,
) -> PyResult<Option<Dict<'py>>> {
    let py = app.py();
    let service = app.getattr("service")?;
    let repo = app.getattr("repo")?;
    let current = || repo.call_method1("load_state", (chat,))?.get_item(0);
    let meta = py.import("cleaner.service")?;
    let (operation, id, path) = action;
    let target = path.strip_suffix("/preview");
    let version = edit_version(py, &field(form, "version")?)?;
    let args = fields!(py, "version"=>version,"dry"=>target.is_some());
    let item = field(form, "item_id")?;
    let value = field(form, "value")?;
    let cleaned = value.trim_matches(space);
    let selected = field(form, "surrogate")?;
    let surrogate = selected.trim_matches(space);
    let keep = field(form, "keep")?;
    let kind = || entity(py, &field(form, "type")?);
    let preview = match operation {
        "undo" => service.call_method("undo", (chat, actor), Some(&args))?,
        "refresh" => service.call_method1("refresh", (chat, actor))?,
        "mask" => service.call_method(
            "mask_value",
            (chat, actor, &item, &value, kind()?),
            Some(&args),
        )?,
        "unmask" => service.call_method("unmask", (chat, actor, vec![&value]), Some(&args))?,
        "restore-value" => {
            service.call_method("set_restore_value", (chat, actor, id, &value), Some(&args))?
        }
        "retype" => service.call_method("retype", (chat, actor, id, kind()?), Some(&args))?,
        "split" => {
            let mut selected = HashSet::new();
            for (key, _) in form.iter() {
                if let Some(at) = key.extract::<&str>()?.strip_prefix("at:") {
                    selected.insert(at.to_owned());
                }
            }
            service.call_method(
                "split_person",
                (chat, actor, &item, selected, cleaned),
                Some(&args),
            )?
        }
        "merge" => {
            let found = current()?
                .getattr("surrogates")?
                .call_method1("get", (surrogate,))?;
            if found.is_none() {
                return Err(http_error(py, 400, "такой замены в таблице чата нет")?);
            }
            service.call_method(
                "merge",
                (chat, actor, &keep, found.getattr("entity_id")?),
                Some(&args),
            )?
        }
        "unmask_entity" => {
            let entity = current()?.getattr("entities")?.get_item(id)?;
            if entity
                .getattr("key")?
                .extract::<&str>()?
                .starts_with("occurrence:")
            {
                return Err(http_error(
                    py,
                    400,
                    "Для отдельного вхождения снятие замены недоступно. Сначала отмените разделение или объедините его.",
                )?);
            }
            let forms = entity.getattr("forms")?;
            if forms.is_truthy()? {
                service.call_method("unmask", (chat, actor, forms), Some(&args))?
            } else {
                service.call_method(
                    "unmask",
                    (chat, actor, vec![entity.getattr("restore_value")?]),
                    Some(&args),
                )?
            }
        }
        _ => return Err(PyValueError::new_err("unknown edit operation")),
    };
    let Some(target) = target else {
        if operation == "mask" && field(form, "repeat_risk")? == "yes" {
            match service.call_method1("check_risk", (chat, actor, &item)) {
                Err(err) if err.is_instance_of::<PyKeyError>(py) => {
                    return Err(http_error(py, 404, "Текст не найден")?);
                }
                Err(err) if err.is_instance(py, &meta.getattr("EditRefused")?) => {
                    return Err(http_error(py, 409, &err.value(py).to_string())?);
                }
                Err(err) => return Err(err),
                Ok(_) => {}
            }
        }
        return Ok(None);
    };
    if preview.is_none() {
        return Ok(None);
    }
    let type_name = || {
        tr.call1((names.as_any().get_item(kind()?)?,))?
            .extract::<String>()
    };
    let mut example = None;
    let title = match operation {
        "undo" => {
            let last = repo.call_method1("undo_action", (chat,))?;
            let label = if last.is_truthy()? {
                tr.call1((meta
                    .getattr("UNDOABLE")?
                    .call_method1("get", (last.get_item(0)?, ""))?,))?
                    .extract::<String>()?
            } else {
                String::new()
            };
            message(
                tr,
                "Отменить последнюю правку: {action}",
                [("action", label)],
            )?
        }
        "split" => message(tr, "Отдельная замена: {name}", [("name", cleaned)])?,
        "mask" => message(
            tr,
            "Скрывать во всём чате «{value}» как «{type_name}»",
            [("value", cleaned.to_owned()), ("type_name", type_name()?)],
        )?,
        "unmask" => message(
            tr,
            "Снять замену во всём чате с «{value}»",
            [("value", cleaned)],
        )?,
        "retype" => message(
            tr,
            "Сменить тип {labels} на «{type_name}»",
            [
                ("labels", labels(&current()?, id, tr)?),
                ("type_name", type_name()?),
            ],
        )?,
        "merge" => message(
            tr,
            "Присоединить {surrogate} к {labels}",
            [
                ("surrogate", surrogate.to_owned()),
                ("labels", labels(&current()?, &keep, tr)?),
            ],
        )?,
        "unmask_entity" => message(
            tr,
            "Снять замену {labels} во всём чате",
            [("labels", labels(&current()?, id, tr)?)],
        )?,
        "restore-value" => {
            let state = current()?;
            let old = state
                .getattr("entities")?
                .get_item(id)?
                .getattr("restore_value")?;
            example = Some((labels(&state, id, tr)?, old, cleaned));
            String::new()
        }
        _ => String::new(),
    };
    let page = edit_details(form, &preview.getattr("texts")?, target)?;
    page.set_item("target", target)?;
    page.set_item("what", title)?;
    page.set_item("example", example)?;
    page.set_item("preview", preview)?;
    Ok(Some(page))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(edit_response, m)?)?;
    Ok(())
}
