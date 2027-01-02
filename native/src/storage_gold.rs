//! Encrypted gold set, chat associations and independent data partitions.
use super::*;
use pyo3::IntoPyObjectExt;
use sha2::{Digest, Sha256};

fn value(meta: &Dict<'_>, name: &str) -> PyResult<Option<String>> {
    match meta.get_item(name)? {
        Some(v) if v.is_truthy()? => Ok(Some(v.extract()?)),
        _ => Ok(None),
    }
}

fn belongs(meta: &Dict<'_>, chat: &str) -> PyResult<bool> {
    // A null chat explicitly detaches an example; a missing field is legacy.
    match meta.get_item("chat")? {
        Some(id) => id.eq(chat),
        None => Ok(value(meta, "source")? == Some(format!("chat:{chat}"))),
    }
}

fn source(meta: &Dict<'_>) -> PyResult<Option<String>> {
    Ok(value(meta, "source")?.or(value(meta, "chat")?.map(|id| format!("chat:{id}"))))
}

fn metadata<'py>(key: &[u8], row: &Obj<'py>, id: &str) -> PyResult<Dict<'py>> {
    let blob = row.get_item("metadata_enc")?;
    if blob.is_none() {
        return Ok(PyDict::new(row.py()));
    }
    Ok(open_json(key, &blob, &format!("gold.metadata:{id}"))?.cast_into::<PyDict>()?)
}

#[pyfunction]
pub(super) fn gold_annotation<'py>(
    key: &[u8],
    id: &str,
    row: &Obj<'py>,
) -> PyResult<(Bound<'py, PyString>, Obj<'py>)> {
    Ok((
        open_text(key, &row.get_item("text_enc")?, &format!("gold.text:{id}"))?,
        open_json(
            key,
            &row.get_item("spans_enc")?,
            &format!("gold.spans:{id}"),
        )?,
    ))
}

#[pyfunction]
pub(super) fn gold_rows<'py>(
    key: &[u8],
    rows: &Bound<'py, PyList>,
    overview: bool,
) -> PyResult<Vec<Obj<'py>>> {
    rows.iter()
        .map(|row| {
            let id: String = row.get_item("id")?.extract()?;
            let meta = metadata(key, &row, &id)?;
            let (user_id, text, spans, created_at) = if overview {
                let spans = open_json(
                    key,
                    &row.get_item("spans_enc")?,
                    &format!("gold.spans:{id}"),
                )?;
                (Some(String::new()), String::new(), spans, String::new())
            } else {
                let (text, spans) = gold_annotation(key, &id, &row)?;
                (
                    row.get_item("user_id")?.extract()?,
                    text.extract()?,
                    spans,
                    row.get_item("created_at")?.extract()?,
                )
            };
            Ok(Bound::new(
                rows.py(),
                records::GoldRow {
                    id,
                    user_id,
                    text,
                    spans: spans.cast_into::<PyList>()?.unbind(),
                    created_at,
                    metadata: meta.unbind(),
                },
            )?
            .into_any())
        })
        .collect()
}

#[pyfunction]
pub(super) fn gold_links<'py>(
    key: &[u8],
    chat: &str,
    rows: &Bound<'py, PyList>,
) -> PyResult<Dict<'py>> {
    let result = PyDict::new(rows.py());
    for row in rows.iter() {
        let id: String = row.get_item("id")?.extract()?;
        let meta = metadata(key, &row, &id)?;
        if belongs(&meta, chat)? {
            result.set_item(id, meta)?;
        }
    }
    Ok(result)
}

pub(super) fn links_digest(links: &Dict<'_>) -> PyResult<String> {
    let mut list = Vec::with_capacity(links.len());
    for (id, meta) in links.iter() {
        list.push((
            id.extract::<String>()?,
            value(meta.cast::<PyDict>()?, "purpose")?.unwrap_or_default(),
        ));
    }
    list.sort_unstable();
    let data = dumps(&list.into_bound_py_any(links.py())?, true)?;
    Ok(format!(
        "{:x}",
        Sha256::digest(data.extract::<&str>()?.as_bytes())
    ))
}

#[pyfunction]
pub(super) fn gold_revision(
    conn: &Obj<'_>,
    key: &[u8],
    item: &str,
    text: &str,
    links: &Dict<'_>,
) -> PyResult<String> {
    let mut digest = Sha256::new();
    let mut ids = links.keys().extract::<Vec<String>>()?;
    ids.sort_unstable();
    for id in ids {
        let meta = links.as_any().get_item(&id)?.cast_into::<PyDict>()?;
        let source = meta.get_item("item")?;
        if let Some(ref entry) = source
            && !entry.is_none()
            && !entry.eq(item)?
        {
            continue;
        }
        let row = one(
            conn,
            "SELECT text_enc, spans_enc, metadata_enc FROM gold WHERE id = ?",
            (&id,),
        )?;
        if row.is_none() {
            continue;
        }
        if !source.map(|v| v.is_truthy()).transpose()?.unwrap_or(false)
            && !open_text(key, &row.get_item("text_enc")?, &format!("gold.text:{id}"))?
                .as_any()
                .eq(text)?
        {
            continue;
        }
        digest.update(id.as_bytes());
        for field in ["text_enc", "spans_enc", "metadata_enc"] {
            digest.update(Sha256::digest(
                row.get_item(field)?.cast::<PyBytes>()?.as_bytes(),
            ));
        }
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn same_text(conn: &Obj<'_>, key: &[u8], id: &str, text: &str) -> PyResult<bool> {
    let row = one(conn, "SELECT text_enc FROM gold WHERE id = ?", (id,))?;
    let previous = unseal(key, &row.get_item(0)?, &format!("gold.text:{id}"))?;
    Ok(previous.as_slice() == text.as_bytes())
}

fn find_example(
    conn: &Obj<'_>,
    key: &[u8],
    meta: &Dict<'_>,
    text: &str,
    origin: Option<(&str, &str)>,
) -> PyResult<Option<String>> {
    let requested = value(meta, "purpose")?;
    if requested.is_none() && origin.is_none() {
        return Ok(None);
    }
    let mut by_item = None;
    let mut legacy = None;
    let mut partitions = Vec::new();
    for row in query(
        conn,
        "SELECT id, metadata_enc FROM gold WHERE metadata_enc IS NOT NULL",
        (),
    )?
    .try_iter()?
    {
        let row = row?;
        let id: String = row.get_item("id")?.extract()?;
        let previous = metadata(key, &row, &id)?;
        let purpose = value(&previous, "purpose")?;
        if purpose.is_some() && purpose != requested {
            partitions.push((id.clone(), purpose.clone(), source(&previous)?));
        }
        let Some((chat, item)) = origin else {
            continue;
        };
        let previous_item = value(&previous, "item")?;
        if value(&previous, "chat")?.as_deref() == Some(chat)
            && previous_item.as_deref() == Some(item)
        {
            if purpose.is_some() && requested.is_some() && purpose != requested {
                return Err(PyValueError::new_err(
                    "Этот текст уже сохранён для другого назначения эталона",
                ));
            }
            if by_item.is_none() || purpose.is_some() {
                by_item = Some((id, previous));
            }
        } else if previous_item.is_none()
            && belongs(&previous, chat)?
            && same_text(conn, key, &id, text)?
            && (legacy.is_none() || purpose.is_some())
        {
            legacy = Some((id, previous));
        }
    }
    // Restore purpose and source before checking for collisions. A user may
    // be re-saving an annotation without explicitly repeating its purpose.
    let matched = by_item.or(legacy);
    let inherited = |name: &str| match &matched {
        Some((_, m)) => value(m, name),
        None => Ok(None),
    };
    let purpose = requested.or(inherited("purpose")?);
    if let Some(purpose) = purpose {
        if let Some((chat, _)) = origin {
            meta.set_item("purpose", &purpose)?;
            meta.set_item(
                "source",
                value(meta, "source")?
                    .or(inherited("source")?)
                    .unwrap_or_else(|| format!("chat:{chat}")),
            )?;
        }
        let current = source(meta)?;
        for (id, other_purpose, other_source) in partitions {
            if other_purpose.as_ref() == Some(&purpose) {
                continue;
            }
            if (current.is_some() && current == other_source) || same_text(conn, key, &id, text)? {
                return Err(PyValueError::new_err(
                    "Примеры одного источника нельзя разделять между настройкой и контролем",
                ));
            }
        }
    }
    Ok(matched.map(|(id, _)| id))
}

fn check_annotation(
    repo: &Obj<'_>,
    conn: &Obj<'_>,
    origin: (&str, &str, i64),
    shown: Option<&str>,
    text: &str,
    spans: &Obj<'_>,
) -> PyResult<()> {
    let (chat, item, version) = origin;
    let row = required(
        one(
            conn,
            "SELECT c.version FROM items i JOIN chats c ON c.id = i.chat_id \
        WHERE i.id = ? AND i.chat_id = ? AND i.kind = 'input' AND i.status = 'done'",
            (item, chat),
        )?,
        item,
    )?;
    if row.get_item(0)?.extract::<i64>()? != version
        || (shown.is_some()
            && !repo
                .call_method1("gold_item_revision", (chat, item, text))?
                .eq(shown)?)
    {
        let error = class(repo.py(), "StaleState")?;
        return Err(PyErr::from_value(error.call1((chat,))?));
    }
    let size = text.chars().count();
    for span in spans.try_iter()? {
        let span = span?;
        let start = span.get_item("start")?;
        let end = span.get_item("end")?;
        // Python offsets count code points. Preserve arbitrary precision integers.
        if !start.ge(0)? || !start.lt(&end)? || !end.le(size)? {
            return Err(PyValueError::new_err("Разметка выходит за границы текста"));
        }
    }
    Ok(())
}

#[pyfunction]
pub(super) fn gold_overview<'py>(
    repo: &Obj<'py>,
    matrix: &Obj<'py>,
) -> PyResult<(usize, Obj<'py>)> {
    let conn = repo.getattr("conn")?;
    let version = one(&conn, "PRAGMA data_version", ())?.get_item(0)?;
    let previous = repo.getattr("_gold_overview")?;
    if !previous.is_none() && previous.get_item(0)?.eq(&version)? {
        return Ok((previous.get_item(1)?.extract()?, previous.get_item(2)?));
    }
    let key = repo.getattr("global_key")?;
    let rows = query(&conn, "SELECT id, spans_enc, metadata_enc FROM gold", ())?
        .call_method0("fetchall")?
        .cast_into::<PyList>()?;
    let data = gold_rows(key.cast::<PyBytes>()?.as_bytes(), &rows, true)?;
    let count = data.len();
    let result = matrix.call1((data,))?;
    repo.setattr("_gold_overview", (version, count, &result))?;
    Ok((count, result))
}

#[pyfunction]
pub(super) fn save_gold(
    repo: &Obj<'_>,
    user: Option<&str>,
    text: &str,
    spans: &Obj<'_>,
    meta: &Dict<'_>,
    origin: Option<(&str, &str, i64)>,
    shown: Option<&str>,
) -> PyResult<String> {
    let py = repo.py();
    let conn = repo.getattr("conn")?;
    transaction(&conn)?;
    let meta = meta.copy()?;
    if let Some((chat, item, version)) = origin {
        check_annotation(repo, &conn, (chat, item, version), shown, text, spans)?;
        meta.set_item("chat", chat)?;
        meta.set_item("item", item)?;
    }
    let global = repo.getattr("global_key")?;
    let key = global.cast::<PyBytes>()?.as_bytes();
    let matched = find_example(
        &conn,
        key,
        &meta,
        text,
        origin.map(|(chat, item, _)| (chat, item)),
    )?;
    let spans = dumps(spans, true)?;
    let meta = dumps(&meta, true)?;
    let spans = spans.extract::<&str>()?;
    let meta = meta.extract::<&str>()?;
    repo.setattr("_gold_overview", py.None())?;
    let update = matched.is_some();
    let id = match matched {
        Some(id) => {
            let row = one(
                &conn,
                "SELECT text_enc, spans_enc, metadata_enc FROM gold WHERE id = ?",
                (&id,),
            )?;
            let mut unchanged = true;
            for (name, data) in [("text", text), ("spans", spans), ("metadata", meta)] {
                let previous = unseal(
                    key,
                    &row.get_item(format!("{name}_enc"))?,
                    &format!("gold.{name}:{id}"),
                )?;
                unchanged &= previous.as_slice() == data.as_bytes();
            }
            if unchanged {
                return Ok(id);
            }
            id
        }
        None => py
            .import("uuid")?
            .call_method0("uuid4")?
            .getattr("hex")?
            .extract()?,
    };
    let encrypt =
        |name: &str, value: &str| seal(py, key, value.as_bytes(), &format!("gold.{name}:{id}"));
    let text = encrypt("text", text)?;
    let spans = encrypt("spans", spans)?;
    let meta = encrypt("metadata", meta)?;
    if update {
        run(
            &conn,
            "UPDATE gold SET text_enc = ?, spans_enc = ?, metadata_enc = ? WHERE id = ?",
            (text, spans, meta, &id),
        )?;
    } else {
        run(
            &conn,
            "INSERT INTO gold(id, user_id, text_enc, spans_enc, created_at, metadata_enc) VALUES (?, ?, ?, ?, ?, ?)",
            (&id, user, text, spans, repo.call_method0("_now")?, meta),
        )?;
    }
    Ok(id)
}

#[pyfunction]
pub(super) fn remove_chat_rows(
    conn: &Obj<'_>,
    key: &[u8],
    chat: &str,
    examples: &Dict<'_>,
    delete: bool,
) -> PyResult<()> {
    transaction(conn)?;
    for (id, meta) in examples.iter() {
        let id = id.extract::<&str>()?;
        if delete {
            run(conn, "DELETE FROM gold WHERE id = ?", (id,))?;
        } else {
            let meta = meta.cast::<PyDict>()?;
            meta.set_item("chat", conn.py().None())?;
            if meta.contains("item")? {
                meta.del_item("item")?;
            }
            let data = seal_json(key, meta, &format!("gold.metadata:{id}"), true)?;
            run(
                conn,
                "UPDATE gold SET metadata_enc = ? WHERE id = ?",
                (data, id),
            )?;
        }
    }
    run(conn, "DELETE FROM chats WHERE id = ?", (chat,))?;
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        gold_annotation,
        gold_rows,
        gold_overview,
        gold_links,
        gold_revision,
        save_gold,
        remove_chat_rows
    );
    Ok(())
}
