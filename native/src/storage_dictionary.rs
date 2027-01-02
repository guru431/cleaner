//! Shared dictionary, custom patterns and policy materialization.
use super::*;
use pyo3::types::PyFrozenSet;
use std::collections::HashSet;

#[pyfunction]
pub(super) fn dictionary<'py>(key: &[u8], rows: &Bound<'py, PyList>) -> PyResult<Vec<Obj<'py>>> {
    let py = rows.py();
    let entity = class(py, "EntityType")?;
    rows.iter()
        .map(|row| {
            let id: String = row.get_item("id")?.extract()?;
            let kind = row.get_item("type")?;
            let kind = if kind.is_truthy()? {
                Some(entity.call1((kind,))?)
            } else {
                None
            };
            let aliases = open_json(
                key,
                &row.get_item("aliases_enc")?,
                &format!("dictionary.aliases:{id}"),
            )?;
            let value = open_text(
                key,
                &row.get_item("value_enc")?,
                &format!("dictionary.value:{id}"),
            )?;
            let comment = open_text(
                key,
                &row.get_item("comment_enc")?,
                &format!("dictionary.comment:{id}"),
            )?;
            Ok(Bound::new(
                py,
                records::DictionaryRow {
                    id,
                    list: row.get_item("list")?.extract()?,
                    r#type: kind.map(Bound::unbind),
                    value: value.extract()?,
                    aliases: aliases.cast::<PyList>()?.to_tuple().unbind(),
                    comment: comment.extract()?,
                    inflect: row.get_item("inflect")?.is_truthy()?,
                    created_at: row.get_item("created_at")?.extract()?,
                },
            )?
            .into_any())
        })
        .collect()
}

#[pyfunction]
pub(super) fn in_dictionary(repo: &Obj<'_>, list: &str, value: &Obj<'_>) -> PyResult<bool> {
    let wanted = value.call_method0("lower")?;
    let key = repo.getattr("global_key")?;
    let rows = repo.call_method1(
        "_all",
        (
            "SELECT id, value_enc FROM dictionary WHERE list = ? ORDER BY created_at, id",
            list,
        ),
    )?;
    for row in rows.try_iter()? {
        let row = row?;
        let id: String = row.get_item("id")?.extract()?;
        let data = repo.call_method1(
            "_dec",
            (
                &key,
                row.get_item("value_enc")?,
                format!("dictionary.value:{id}"),
            ),
        )?;
        if data.call_method0("lower")?.eq(&wanted)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
pub(super) fn insert_dictionary(
    conn: &Obj<'_>,
    key: &[u8],
    identity: (&str, &str, Option<&str>),
    value: &str,
    aliases: &Obj<'_>,
    comment: &str,
    options: (&str, bool),
) -> PyResult<()> {
    transaction(conn)?;
    let (id, list, kind) = identity;
    let (created, inflect) = options;
    let value = seal(
        conn.py(),
        key,
        value.as_bytes(),
        &format!("dictionary.value:{id}"),
    )?;
    let aliases = seal_json(key, aliases, &format!("dictionary.aliases:{id}"), false)?;
    let comment = seal(
        conn.py(),
        key,
        comment.as_bytes(),
        &format!("dictionary.comment:{id}"),
    )?;
    run(
        conn,
        "INSERT INTO dictionary(id, list, type, value_enc, aliases_enc, comment_enc, created_at, inflect) \
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (id, list, kind, value, aliases, comment, created, inflect),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn import_dictionary(
    repo: &Obj<'_>,
    list: &str,
    values: &Obj<'_>,
    kind: Option<&str>,
    inflect: bool,
    aliases: &Dict<'_>,
) -> PyResult<usize> {
    let conn = repo.getattr("conn")?;
    transaction(&conn)?;
    let py = repo.py();
    let key = repo.getattr("global_key")?;
    let key = key.cast::<PyBytes>()?.as_bytes();
    let mut known = HashSet::<String>::new();
    for row in repo.call_method0("dictionary")?.try_iter()? {
        let row = row?;
        if row.getattr("list")?.eq(list)? {
            known.insert(row.getattr("value")?.call_method0("lower")?.extract()?);
        }
    }
    let stamps = repo.call_method0("dictionary_timestamps")?;
    let uuid = py.import("uuid")?.getattr("uuid4")?;
    let empty = PyTuple::empty(py).into_any();
    let mut count = 0;
    for value in values.try_iter()? {
        let value = value?;
        if !known.insert(value.call_method0("lower")?.extract()?) {
            continue;
        }
        let id = uuid.call0()?.getattr("hex")?;
        let forms = aliases.get_item(&value)?.unwrap_or_else(|| empty.clone());
        let created = stamps.call_method0("__next__")?;
        insert_dictionary(
            &conn,
            key,
            (id.extract()?, list, kind),
            value.extract()?,
            &forms,
            "",
            (created.extract()?, inflect),
        )?;
        count += 1;
    }
    Ok(count)
}

#[pyfunction]
pub(super) fn update_dictionary(
    conn: &Obj<'_>,
    key: &[u8],
    id: &str,
    aliases: &Obj<'_>,
    comment: &str,
    inflect: bool,
) -> PyResult<()> {
    let aliases = seal_json(key, aliases, &format!("dictionary.aliases:{id}"), false)?;
    let comment = seal(
        conn.py(),
        key,
        comment.as_bytes(),
        &format!("dictionary.comment:{id}"),
    )?;
    run(
        conn,
        "UPDATE dictionary SET aliases_enc = ?, comment_enc = ?, inflect = ? WHERE id = ?",
        (aliases, comment, inflect, id),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn add_pattern(
    conn: &Obj<'_>,
    key: &[u8],
    id: &str,
    name: &str,
    regex: &str,
    kind: &str,
) -> PyResult<()> {
    let name = seal(
        conn.py(),
        key,
        name.as_bytes(),
        &format!("patterns.name:{id}"),
    )?;
    let regex = seal(
        conn.py(),
        key,
        regex.as_bytes(),
        &format!("patterns.regex:{id}"),
    )?;
    run(
        conn,
        "INSERT INTO patterns(id, name_enc, regex_enc, type, enabled) VALUES (?, ?, ?, ?, 1)",
        (id, name, regex, kind),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn patterns<'py>(key: &[u8], rows: &Bound<'py, PyList>) -> PyResult<Vec<Obj<'py>>> {
    let kind = class(rows.py(), "EntityType")?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows.iter() {
        let id: String = row.get_item("id")?.extract()?;
        let name = open_text(
            key,
            &row.get_item("name_enc")?,
            &format!("patterns.name:{id}"),
        )?;
        let regex = open_text(
            key,
            &row.get_item("regex_enc")?,
            &format!("patterns.regex:{id}"),
        )?;
        result.push(records::PatternRow {
            id,
            name: name.extract()?,
            regex: regex.extract()?,
            r#type: kind.call1((row.get_item("type")?,))?.unbind(),
            enabled: row.get_item("enabled")?.is_truthy()?,
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
        .into_iter()
        .map(|row| Ok(Bound::new(rows.py(), row)?.into_any()))
        .collect()
}

#[pyfunction]
pub(super) fn policies<'py>(rows: &Bound<'py, PyList>) -> PyResult<Obj<'py>> {
    let py = rows.py();
    let defaults = class(py, "default_policies")?.call0()?;
    let kind = class(py, "EntityType")?;
    let policy = class(py, "Policy")?;
    for row in rows.iter() {
        defaults.set_item(
            kind.call1((row.get_item("type")?,))?,
            policy.call1((row.get_item("policy")?,))?,
        )?;
    }
    Ok(defaults)
}

// Preview snapshots contain ordinary dictionaries, committed rows are
// DictionaryRow objects. Both paths must agree on inflection and exclusions.
pub(crate) fn dictionary_fields<'py>(rows: &Bound<'py, PyList>) -> PyResult<Dict<'py>> {
    let py = rows.py();
    let kind = class(py, "EntityType")?;
    let mut always = vec![];
    let mut never = vec![];
    for row in rows.iter() {
        let snapshot = row.is_instance_of::<PyDict>();
        let get = |key: &str| {
            if snapshot {
                row.get_item(key)
            } else {
                row.getattr(key)
            }
        };
        let list = get("list")?;
        let aliases = get("aliases")?;
        let aliases = if let Ok(rows) = aliases.cast::<PyList>() {
            rows.to_tuple()
        } else {
            aliases.cast_into::<PyTuple>()?
        };
        if list.eq("always")? && !get("type")?.is_none() {
            let ty = get("type")?;
            let ty = if snapshot { kind.call1((ty,))? } else { ty };
            let inflect = if snapshot {
                row.call_method1("get", ("inflect", false))?
            } else {
                get("inflect")?
            };
            always.push(crate::detectors::dictionary::dictionary_entry(
                &ty,
                &get("value")?,
                &aliases,
                inflect.is_truthy()?,
            )?);
        } else if list.eq("never")? {
            for form in std::iter::once(get("value")?).chain(aliases.iter()) {
                let stripped = form.call_method0("strip")?;
                if stripped.is_truthy()? {
                    never.push(stripped.call_method0("lower")?);
                }
            }
        }
    }
    let fields = PyDict::new(py);
    fields.set_item("always", PyTuple::new(py, always)?)?;
    fields.set_item("never", PyFrozenSet::new(py, never)?)?;
    Ok(fields)
}

#[pyfunction]
pub(super) fn settings<'py>(
    repo: &Obj<'py>,
    rows: &Bound<'py, PyList>,
    suffixes: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = rows.py();
    let custom = class(py, "CustomPattern")?;
    let fields = dictionary_fields(rows)?;
    let mut patterns = vec![];
    for row in repo.call_method0("patterns")?.try_iter()? {
        let row = row?;
        if row.getattr("enabled")?.is_truthy()? {
            patterns.push(custom.call1((
                row.getattr("name")?,
                row.getattr("regex")?,
                row.getattr("type")?,
            ))?);
        }
    }
    fields.set_item("patterns", PyTuple::new(py, patterns)?)?;
    fields.set_item("policies", repo.call_method0("policies")?)?;
    fields.set_item("internal_suffixes", suffixes)?;
    class(py, "Settings")?.call((), Some(&fields))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        dictionary,
        in_dictionary,
        insert_dictionary,
        import_dictionary,
        update_dictionary,
        add_pattern,
        patterns,
        policies,
        settings
    );
    Ok(())
}
