//! Encrypted provider credentials and API-key configuration.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[pyfunction]
fn provider_binding(provider: &Obj<'_>) -> PyResult<String> {
    let py = provider.py();
    let data = py
        .import("dataclasses")?
        .call_method1("asdict", (provider,))?;
    let options = PyDict::new(py);
    options.set_item("sort_keys", true)?;
    options.set_item("default", py.get_type::<PyString>())?;
    let serialized = py
        .import("json")?
        .call_method("dumps", (data,), Some(&options))?;
    let bytes = serialized.extract::<&str>()?.as_bytes();
    Ok(py.detach(|| format!("{:x}", Sha256::digest(bytes))))
}

#[pyfunction]
fn allowed_models<'py>(
    models: &Bound<'py, PyTuple>,
    allowed: Vec<String>,
    enabled: bool,
) -> PyResult<Bound<'py, PyTuple>> {
    if !enabled {
        return Ok(PyTuple::empty(models.py()));
    }
    if allowed.is_empty() {
        return Ok(models.clone());
    }
    let allowed = allowed.into_iter().collect::<HashSet<_>>();
    let mut result = vec![];
    for model in models.iter() {
        if allowed.contains(model.extract::<&str>()?) {
            result.push(model);
        }
    }
    PyTuple::new(models.py(), result)
}

#[pyfunction]
fn key_tail(key: &str) -> &str {
    key.char_indices()
        .rev()
        .nth(4)
        .map_or("", |(offset, c)| &key[offset + c.len_utf8()..])
}

fn pref_set<'py>(defaults: &Dict<'py>, values: &Dict<'py>) -> PyResult<Dict<'py>> {
    let result = PyDict::new(defaults.py());
    for (name, default) in defaults.iter() {
        let value = values.get_item(&name)?.unwrap_or(default);
        result.set_item(name, value.is_truthy()?)?;
    }
    Ok(result)
}

#[pyfunction]
pub(super) fn layer_defaults<'py>(defaults: &Dict<'py>, raw: &Obj<'py>) -> PyResult<Dict<'py>> {
    if !raw.is_truthy()? {
        return defaults.copy();
    }
    pref_set(defaults, loads(raw)?.cast::<PyDict>()?)
}

#[pyfunction]
pub(super) fn chat_layers<'py>(row: &Obj<'py>) -> PyResult<Dict<'py>> {
    let layers = loads(&row.get_item("layers")?)?.cast_into::<PyDict>()?;
    let result = PyDict::new(row.py());
    for (name, value) in layers.iter() {
        result.set_item(name, value.is_truthy()?)?;
    }
    if row
        .get_item("kind")?
        .extract::<&str>()?
        .starts_with("isolated:")
    {
        result.set_item("llm", false)?;
    }
    Ok(result)
}

#[pyfunction]
pub(super) fn set_chat_layer(
    conn: &Obj<'_>,
    chat: &str,
    name: &str,
    enabled: bool,
) -> PyResult<()> {
    transaction(conn)?;
    let row = required(
        one(conn, "SELECT layers FROM chats WHERE id = ?", (chat,))?,
        chat,
    )?;
    let layers = loads(&row.get_item(0)?)?.cast_into::<PyDict>()?;
    layers.set_item(name, enabled)?;
    run(
        conn,
        "UPDATE chats SET layers = ? WHERE id = ?",
        (dumps(&layers, true)?, chat),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn provider<'py>(key: &[u8], row: &Obj<'py>) -> PyResult<Obj<'py>> {
    let id: String = row.get_item("id")?.extract()?;
    let token = open_text(
        key,
        &row.get_item("api_key_enc")?,
        &format!("providers.api_key:{id}"),
    )?;
    let models = loads(&row.get_item("models")?)?
        .cast_into::<PyList>()?
        .to_tuple();
    class(row.py(), "Provider")?.call1((
        id,
        row.get_item("name")?,
        row.get_item("protocol")?,
        row.get_item("base_url")?,
        row.get_item("auth_style")?,
        token,
        models,
        row.get_item("max_tokens")?,
        loads(&row.get_item("extra_body")?)?,
        row.get_item("enabled")?.is_truthy()?,
    ))
}

#[pyfunction]
pub(super) fn providers<'py>(repo: &Obj<'py>, key: &[u8]) -> PyResult<Vec<Obj<'py>>> {
    let rows = repo.call_method1("_all", ("SELECT * FROM providers ORDER BY name, id",))?;
    rows.try_iter()?.map(|row| provider(key, &row?)).collect()
}

#[pyfunction]
pub(super) fn api_keys<'py>(
    repo: &Obj<'py>,
    key: &[u8],
    defaults: &Dict<'py>,
    owner: Option<&str>,
) -> PyResult<Vec<Obj<'py>>> {
    let rows = if let Some(owner) = owner {
        repo.call_method1(
            "_all",
            (
                "SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, id",
                owner,
            ),
        )?
    } else {
        repo.call_method1(
            "_all",
            ("SELECT * FROM api_keys ORDER BY created_at DESC, id",),
        )?
    };
    rows.try_iter()?
        .map(|row| api_key(key, &row?, defaults))
        .collect()
}

#[pyfunction]
pub(super) fn save_provider(
    conn: &Obj<'_>,
    key: &[u8],
    id: &str,
    provider: &Obj<'_>,
    api_key: Option<&str>,
    created: Option<&str>,
) -> PyResult<()> {
    let py = conn.py();
    let args = PyDict::new(py);
    args.set_item("id", id)?;
    for name in [
        "name",
        "protocol",
        "base_url",
        "auth_style",
        "max_tokens",
        "enabled",
    ] {
        args.set_item(name, provider.getattr(name)?)?;
    }
    for name in ["models", "extra_body"] {
        args.set_item(name, dumps(&provider.getattr(name)?, false)?)?;
    }
    if let Some(value) = api_key {
        args.set_item(
            "api_key_enc",
            seal(
                py,
                key,
                value.as_bytes(),
                &format!("providers.api_key:{id}"),
            )?,
        )?;
    }
    if let Some(now) = created {
        args.set_item("now", now)?;
        run(
            conn,
            "INSERT INTO providers(id,name,protocol,base_url,auth_style,api_key_enc,models,max_tokens,extra_body,enabled,created_at) \
            VALUES (:id,:name,:protocol,:base_url,:auth_style,:api_key_enc,:models,:max_tokens,:extra_body,:enabled,:now)",
            args,
        )?;
    } else {
        transaction(conn)?;
        let changed = run(
            conn,
            "UPDATE providers SET name=:name,protocol=:protocol,base_url=:base_url,auth_style=:auth_style,\
            models=:models,max_tokens=:max_tokens,extra_body=:extra_body,enabled=:enabled WHERE id=:id",
            &args,
        )?;
        if changed != 1 {
            return Err(PyKeyError::new_err(id.to_owned()));
        }
        if api_key.is_some() {
            run(
                conn,
                "UPDATE providers SET api_key_enc=:api_key_enc WHERE id=:id",
                args,
            )?;
        }
    }
    Ok(())
}

#[pyfunction]
pub(super) fn provider_usage<'py>(
    conn: &Obj<'py>,
    id: &str,
    models: Vec<String>,
) -> PyResult<Dict<'py>> {
    let mut chats = HashMap::<Option<String>, i64>::new();
    let mut total = 0;
    for row in query(
        conn,
        "SELECT model, COUNT(*) FROM chats WHERE provider_id = ? GROUP BY model",
        (id,),
    )?
    .try_iter()?
    {
        let row = row?;
        let n = row.get_item(1)?.extract::<i64>()?;
        total += n;
        chats.insert(row.get_item(0)?.extract()?, n);
    }
    let mut grants = HashMap::<String, usize>::new();
    let mut keys = 0usize;
    let mut all = 0usize;
    for row in query(
        conn,
        "SELECT models FROM api_keys WHERE upstream = ? AND disabled = 0",
        (format!("provider:{id}"),),
    )?
    .try_iter()?
    {
        keys += 1;
        let allowed = loads(&row?.get_item(0)?)?.extract::<Vec<String>>()?;
        if allowed.is_empty() {
            all += 1;
        }
        for model in allowed.into_iter().collect::<HashSet<_>>() {
            *grants.entry(model).or_default() += 1;
        }
    }
    let result = PyDict::new(conn.py());
    let by_model = PyDict::new(conn.py());
    for model in models {
        let count = chats.get(&Some(model.clone())).copied().unwrap_or_default();
        let granted = grants.get(&model).copied().unwrap_or_default();
        by_model.set_item(model, (count, all + granted))?;
    }
    result.set_item("total", (total, keys))?;
    result.set_item("models", by_model)?;
    Ok(result)
}

#[pyfunction]
pub(super) fn api_key<'py>(key: &[u8], row: &Obj<'py>, defaults: &Dict<'py>) -> PyResult<Obj<'py>> {
    let py = row.py();
    let id: String = row.get_item("id")?.extract()?;
    let name = open_text(
        key,
        &row.get_item("name_enc")?,
        &format!("api_keys.name:{id}"),
    )?;
    let layers = defaults.copy()?;
    layers.call_method1("update", (loads(&row.get_item("layers")?)?,))?;
    let models = loads(&row.get_item("models")?)?
        .cast_into::<PyList>()?
        .to_tuple();
    Ok(Bound::new(
        py,
        records::ApiKey {
            id,
            name: name.extract()?,
            layers: layers.unbind(),
            models: models.unbind(),
            user_id: row.get_item("user_id")?.extract()?,
            tail: row.get_item("tail")?.extract()?,
            created_at: row.get_item("created_at")?.extract()?,
            upstream: row.get_item("upstream")?.extract()?,
            chat_id: row.get_item("chat_id")?.extract()?,
            agent_epoch: row.get_item("agent_epoch")?.extract()?,
            disabled: row.get_item("disabled")?.is_truthy()?,
            hold_secrets: row.get_item("hold_secrets")?.is_truthy()?,
            last_used_at: row
                .get_item("last_used_at")?
                .extract::<Option<String>>()?
                .unwrap_or_default(),
        },
    )?
    .into_any())
}

#[pyfunction]
pub(super) fn add_api_key(
    conn: &Obj<'_>,
    key: &[u8],
    identity: (&str, &str, &str, &str, &str),
    access: (Obj<'_>, Obj<'_>, Dict<'_>, bool),
    defaults: &Dict<'_>,
    now: &str,
) -> PyResult<()> {
    let (id, user, name, token, tail) = identity;
    let (upstream, models, layers, hold) = access;
    let encrypted = seal(
        conn.py(),
        key,
        name.as_bytes(),
        &format!("api_keys.name:{id}"),
    )?;
    let layers = pref_set(defaults, &layers)?;
    run(
        conn,
        "INSERT INTO api_keys(id,user_id,name_enc,token_hash,tail,disabled,created_at,upstream,models,layers,hold_secrets) \
        VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
        (
            id,
            user,
            encrypted,
            token,
            tail,
            now,
            upstream,
            dumps(&models, false)?,
            dumps(&layers, true)?,
            hold,
        ),
    )?;
    Ok(())
}

#[pyfunction]
pub(crate) fn local_settings<'py>(repo: &Obj<'py>, factory: &Obj<'py>) -> PyResult<Obj<'py>> {
    let _guard = lock(repo)?;
    let py = repo.py();
    let defaults = factory.call0()?;
    let setting = |key: &str| repo.call_method1("setting", (format!("local_llm.{key}"),));
    let value = |key: &str| -> PyResult<Obj<'py>> {
        let current = setting(key)?;
        if current.is_truthy()? {
            Ok(current)
        } else {
            defaults.getattr(key)
        }
    };
    let stored = setting("trusted")?;
    let trusted = if stored.is_truthy()? {
        py.import("builtins")?
            .getattr("frozenset")?
            .call1((loads(&stored)?,))?
    } else {
        defaults.getattr("trusted")?
    };
    let schema = setting("schema")?;
    let schema = !schema.is_truthy()? || schema.eq("response_format")?;
    factory.call1((
        value("url")?,
        value("model")?,
        trusted,
        schema,
        value("ocr_model")?,
    ))
}

#[pyfunction]
fn save_local_settings(
    repo: &Obj<'_>,
    settings: &Obj<'_>,
    check_address: &Obj<'_>,
) -> PyResult<()> {
    check_address.call1((settings.getattr("url")?, settings.getattr("trusted")?))?;
    write(repo, || store_local_settings(repo, settings))
}

fn store_local_settings(repo: &Obj<'_>, settings: &Obj<'_>) -> PyResult<()> {
    let trusted = repo
        .py()
        .import("builtins")?
        .getattr("sorted")?
        .call1((settings.getattr("trusted")?,))?;
    let schema = if settings.getattr("schema")?.is_truthy()? {
        "response_format"
    } else {
        "prompt"
    };
    for key in ["url", "model", "ocr_model"] {
        repo.call_method1(
            "set_setting",
            (format!("local_llm.{key}"), settings.getattr(key)?),
        )?;
    }
    repo.call_method1("set_setting", ("local_llm.trusted", dumps(&trusted, true)?))?;
    repo.call_method1("set_setting", ("local_llm.schema", schema))?;
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        provider_binding,
        allowed_models,
        key_tail,
        layer_defaults,
        local_settings,
        save_local_settings,
        chat_layers,
        set_chat_layer,
        provider,
        providers,
        api_keys,
        save_provider,
        provider_usage,
        api_key,
        add_api_key
    );
    Ok(())
}
