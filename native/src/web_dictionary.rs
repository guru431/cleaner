//! Administrative writes and impact previews. Only the authenticated
//! endpoint chooses the action. A review form cannot supply aliases,
//! comments or a different chat's identifier.
use super::{
    Dict, Obj,
    admin::{field, http_error},
    casefold, index,
    settings::dictionary_csv,
};
use crate::{service::fields, text::space};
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

fn return_to<'py>(form: &Dict<'py>, id: &str) -> PyResult<Option<Dict<'py>>> {
    let py = form.py();
    if field(form, "return_to")? == "builtin" || field(form, "back")? == "builtin" {
        return Ok(Some(fields!(py,"builtin"=>true)));
    }
    if !form.contains("return_to")? {
        return Ok(None);
    }
    let group = field(form, "return_list")?;
    if !group.is_empty() {
        list(py, &group)?;
    }
    let kind = field(form, "return_type")?;
    if !kind.is_empty() {
        entity(py, &kind)?;
    }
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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(dictionary_change, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_import, m)?)
}
