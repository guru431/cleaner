//! Administrative counters are computed solely from snapshots already
//! selected for the administrator. No request text enters the quality report.
use super::{Dict, Obj, message};
use crate::service::fields;
use crate::text::space;
use pyo3::{prelude::*, types::PyDict};
use std::collections::{BTreeSet, HashMap};

#[pyfunction]
pub(super) fn internal_suffix(value: &str) -> Option<String> {
    let value = value.trim_matches(space).to_lowercase();
    let value = value.trim_start_matches(['*', '.']);
    value
        .split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .then(|| value.to_owned())
}

fn enabled(rows: &Obj<'_>) -> PyResult<usize> {
    let mut count = 0;
    for row in rows.try_iter()? {
        count += usize::from(row?.getattr("enabled")?.is_truthy()?);
    }
    Ok(count)
}

#[pyfunction]
fn database_size(conn: &Obj<'_>) -> PyResult<(u64, u64)> {
    let pragma = |sql: &str, column: usize| {
        conn.call_method1("execute", (sql,))?
            .call_method0("fetchone")?
            .get_item(column)
    };
    let pages = pragma("PRAGMA page_count", 0)?.extract::<u64>()?;
    let size = pragma("PRAGMA page_size", 0)?.extract::<u64>()?;
    let path = pragma("PRAGMA database_list", 2)?.extract::<String>()?;
    let wal = if path.is_empty() {
        0
    } else {
        match std::fs::metadata(format!("{path}-wal")) {
            Ok(meta) => meta.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        }
    };
    Ok((pages * size, wal))
}

fn busy(limits: &[(u64, u64)]) -> &'static str {
    if limits.iter().any(|(usage, cap)| usage >= cap) {
        "bad"
    } else if limits
        .iter()
        .any(|&(usage, cap)| u128::from(usage) * 5 >= u128::from(cap) * 4)
    {
        "warn"
    } else {
        "good"
    }
}

// Keep the service panel limited to counters. Do not copy any job ownership
// data, gateway credentials or user-controlled text into the payload.
#[pyfunction]
fn service_panel<'py>(
    state: &Obj<'py>,
    sizes: (u64, u64),
    gold: &Obj<'py>,
    local: &Obj<'py>,
    tr: &Obj<'py>,
    pool_names: Vec<String>,
    checkpoint: (usize, Obj<'py>, usize),
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let mib = 1_048_576;
    let budget = state.getattr("jobs")?.getattr("budget")?;
    let (jobs, used): (u64, u64) = budget.call_method0("usage")?.extract()?;
    let max_jobs = budget.getattr("max_jobs")?.extract::<u64>()?;
    let max_bytes = budget.getattr("max_bytes")?.extract::<u64>()?;
    let result = PyDict::new(py);
    let limits = PyDict::new(py);
    limits.set_item("jobs", jobs)?;
    limits.set_item("max_jobs", max_jobs)?;
    limits.set_item("mib", (used as f64 / mib as f64).round_ties_even() as u64)?;
    limits.set_item("max_mib", max_bytes / mib)?;
    limits.set_item("state", busy(&[(jobs, max_jobs), (used, max_bytes)]))?;
    result.set_item("budget", limits)?;
    let now = state.getattr("clock")?.call_method0("now")?;
    let mut pools = vec![];
    let iso = py
        .import("datetime")?
        .getattr("datetime")?
        .getattr("fromisoformat")?;
    for (i, pool) in state.getattr("job_pools")?.try_iter()?.enumerate() {
        let row = pool?.call_method0("overview")?;
        let expires = row.get_item("expires")?;
        let left = if expires.is_truthy()? {
            let remaining = iso
                .call1((expires,))?
                .call_method1("__sub__", (&now,))?
                .call_method0("total_seconds")?
                .extract::<f64>()?;
            Some(remaining.max(0.0) as u64)
        } else {
            None
        };
        let name = pool_names.get(i).map_or("Другие задания", String::as_str);
        row.set_item("name", tr.call1((name,))?)?;
        row.set_item("left", left)?;
        row.set_item(
            "state",
            if row.get_item("queued")?.is_truthy()? {
                "warn"
            } else {
                "good"
            },
        )?;
        pools.push(row);
    }
    result.set_item("pools", pools)?;
    let slots = state.getattr("agent_slots")?;
    let agents = PyDict::new(py);
    let active = slots.getattr("busy")?.extract::<u64>()?;
    let limit = slots.getattr("limit")?.extract::<u64>()?;
    agents.set_item("busy", active)?;
    agents.set_item("limit", limit)?;
    agents.set_item("refused", slots.getattr("refused")?)?;
    agents.set_item("state", busy(&[(active, limit)]))?;
    result.set_item("agents", agents)?;
    let checkpoints = PyDict::new(py);
    checkpoints.set_item("count", checkpoint.0)?;
    checkpoints.set_item("last", checkpoint.1)?;
    checkpoints.set_item("days", checkpoint.2)?;
    result.set_item("checkpoint", checkpoints)?;
    let database = PyDict::new(py);
    let round = py.import("builtins")?.getattr("round")?;
    database.set_item("mib", round.call1((sizes.0 as f64 / mib as f64, 1))?)?;
    database.set_item("wal_mib", round.call1((sizes.1 as f64 / mib as f64, 1))?)?;
    result.set_item("database", database)?;
    let engines = state.getattr("engines")?;
    let models = PyDict::new(py);
    let connection = PyDict::new(py);
    connection.set_item("connected", !engines.is_none())?;
    connection.set_item("model", local.getattr("model")?)?;
    let (present, total, key) = if engines.is_none() {
        (0, 0, false)
    } else {
        let status = engines.call_method0("status")?;
        let installed = status.get_item("models")?;
        let count = installed
            .cast::<PyDict>()?
            .iter()
            .try_fold(0usize, |n, (_, v)| {
                v.is_truthy().map(|ok| n + usize::from(ok))
            })?;
        (
            count,
            installed.len()?,
            status.get_item("key")?.is_truthy()?,
        )
    };
    models.set_item("present", present)?;
    models.set_item("total", total)?;
    result.set_item("models", models)?;
    connection.set_item("key", key)?;
    result.set_item("local", connection)?;
    let ocr = local.getattr("ocr_model")?;
    result.set_item(
        "ocr",
        if ocr.is_truthy()? {
            ocr
        } else {
            tr.call1(("служба ocr-ru",))?
        },
    )?;
    let providers = state.getattr("repo")?.call_method0("providers")?;
    result.set_item(
        "providers",
        std::collections::BTreeMap::from([
            ("enabled", enabled(&providers)?),
            ("total", providers.len()?),
        ]),
    )?;
    result.set_item("gold", gold)?;
    result.set_item("measure", state.getattr("measure")?.get_item("status")?)?;
    result.set_item("not_checked", tr.call1(("не проверялось",))?)?;
    Ok(result)
}

type Counters = (usize, usize, usize, usize, usize, usize, usize);

#[pyfunction]
fn settings_totals(
    providers: &Obj<'_>,
    policies: &Dict<'_>,
    defaults: &Dict<'_>,
    dictionary: &Obj<'_>,
    patterns: &Obj<'_>,
    users: &Obj<'_>,
) -> PyResult<Counters> {
    let (mut off, mut changed, mut always, mut disabled, mut admins) = (0, 0, 0, 0, 0);
    for (kind, policy) in policies.iter() {
        off += usize::from(policy.eq("off")?);
        changed += usize::from(!policy.is(&defaults.as_any().get_item(kind)?));
    }
    for row in dictionary.try_iter()? {
        always += usize::from(row?.getattr("list")?.eq("always")?);
    }
    for user in users.try_iter()? {
        let user = user?;
        if user.getattr("disabled")?.is_truthy()? {
            disabled += 1;
        } else if user.getattr("role")?.eq("admin")? {
            admins += 1;
        }
    }
    Ok((
        enabled(providers)?,
        off,
        changed,
        always,
        enabled(patterns)?,
        disabled,
        admins,
    ))
}

#[derive(Default, FromPyObject)]
#[pyo3(from_item_all)]
struct Detected {
    entities: [i64; 2],
    mentions: [i64; 2],
    found: i64,
    correct: i64,
    typed: i64,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Layer {
    types: HashMap<String, Detected>,
    chars: [i64; 3],
    overmasked: [i64; 2],
}

fn share([part, total]: [i64; 2]) -> String {
    if total == 0 {
        "—".to_owned()
    } else {
        format!("{:.3} ({part}/{total})", part as f64 / total as f64)
    }
}

type Quality = (Vec<Vec<String>>, Vec<(String, Vec<String>)>);

fn quality_tables(layers: Vec<Layer>, template: &str) -> Quality {
    let mut metrics = vec![Vec::new(); 6];
    let mut names = BTreeSet::new();
    for layer in &layers {
        let (mut correct, mut found, mut typed) = (0, 0, 0);
        for (name, row) in &layer.types {
            names.insert(name);
            correct += row.correct;
            found += row.found;
            typed += row.typed;
        }
        let [outside, masked, remaining] = layer.chars;
        metrics[0].push(share([correct, found]));
        metrics[1].push(share([typed, correct]));
        metrics[2].push(share([outside, masked]));
        metrics[3].push(share([outside, remaining]));
        metrics[4].push(share(layer.overmasked));
        metrics[5].push((found - correct).to_string());
    }
    let empty = Detected::default();
    let by_type = names
        .into_iter()
        .map(|name| {
            let cells = layers
                .iter()
                .map(|layer| {
                    let row = layer.types.get(name).unwrap_or(&empty);
                    template
                        .replace("{entities}", &share(row.entities))
                        .replace("{mentions}", &share(row.mentions))
                        .replace("{precision}", &share([row.correct, row.found]))
                })
                .collect();
            (name.clone(), cells)
        })
        .collect();
    (metrics, by_type)
}

#[pyfunction]
fn quality_rows<'py>(layers: &Dict<'py>, translate: &Obj<'py>) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let py = layers.py();
    let template =
        translate.call1(("{entities}; по упоминаниям {mentions}; точность {precision}",))?;
    let (columns, by_type) = quality_tables(layers.values().extract()?, template.extract()?);
    let labels: [String; 6] = py
        .import("cleaner.web.routes_settings")?
        .getattr("_QUALITY_LABELS")?
        .extract()?;
    let rows = labels.into_iter().zip(columns).collect::<Vec<_>>();
    Ok((
        rows.into_pyobject(py)?.into_any(),
        by_type.into_pyobject(py)?.into_any(),
    ))
}

#[pyfunction]
fn gold_card<'py>(
    overview: (usize, Obj<'py>),
    target: usize,
    measured: Option<&str>,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let (count, matrix) = overview;
    let mut empty = vec![];
    for row in matrix.get_item("rows")?.try_iter()? {
        let row = row?;
        if row
            .get_item("cells")?
            .extract::<Vec<usize>>()?
            .iter()
            .all(|n| *n == 0)
        {
            empty.push(tr.call1((row.get_item("title")?,))?.extract::<String>()?);
        }
    }
    let measured = match measured {
        Some(date) => message(tr, "последний замер — {date}", [("date", date)])?,
        None => tr.call1(("замера не было",))?.extract()?,
    };
    let detail = if empty.is_empty() {
        measured.clone()
    } else {
        message(
            tr,
            "пустых классов — {count}: {names}",
            [
                ("count", empty.len().to_string()),
                ("names", empty.join(", ")),
            ],
        )?
    };
    let state = if count >= target && empty.is_empty() {
        "good"
    } else {
        "warn"
    };
    Ok(
        fields!(tr.py(), "count"=>count,"target"=>target,"state"=>state,"detail"=>detail,"measured"=>measured),
    )
}

#[pyfunction]
fn labels_card(
    rows: &Obj<'_>,
    since: &str,
    until: &str,
    days: usize,
    tr: &Obj<'_>,
) -> PyResult<(&'static str, String, String)> {
    let mut flagged = BTreeSet::new();
    let (mut answers, mut labels) = (0i128, 0i128);
    for row in rows.try_iter()? {
        let row = row?;
        if row.get_item("flagged")?.is_truthy()? {
            flagged.insert((
                row.get_item("provider_id")?.extract::<String>()?,
                row.get_item("model")?.extract::<String>()?,
            ));
        }
        answers += row.get_item("answers")?.extract::<i128>()?;
        labels += row.get_item("labels")?.extract::<i128>()?;
    }
    let period = format!(" · {since} — {until}");
    if !flagged.is_empty() {
        let status = message(
            tr,
            "отклонения в метках — {count}",
            [("count", flagged.len())],
        )?;
        let names = flagged
            .into_iter()
            .map(|(_, name)| name)
            .collect::<Vec<_>>()
            .join(", ");
        return Ok(("warn", status, names + &period));
    }
    Ok((
        "good",
        message(
            tr,
            "ответов за {days} дней — {count}",
            [("days", days as i128), ("count", answers)],
        )?,
        message(tr, "замен в них — {count}", [("count", labels)])? + &period,
    ))
}

#[pyfunction]
fn settings_cards<'py>(
    state: &Obj<'py>,
    defaults: &Dict<'py>,
    since: &str,
    key: &str,
    gold: &Obj<'py>,
    labels: &Obj<'py>,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let providers = repo.call_method0("providers")?;
    let policies = repo.call_method0("policies")?.cast_into::<PyDict>()?;
    let rows = repo.call_method0("dictionary")?;
    let patterns = repo.call_method0("patterns")?;
    let users = repo.call_method0("users")?;
    let (enabled, off, changed, always, active, disabled, admins) =
        settings_totals(&providers, &policies, defaults, &rows, &patterns, &users)?;
    let never = rows.len()? - always;
    let period = fields!(py,"since"=>since);
    let events = repo
        .call_method("audit_count", (), Some(&period))?
        .extract::<usize>()?;
    let errors = repo
        .call_method("audit_count", ("error",), Some(&period))?
        .extract::<usize>()?;
    let access = state.getattr("network_access")?;
    let engines = state.getattr("engines")?;
    let title = |label: &str| tr.call1((label,))?.extract::<String>();
    let count = |label: &str, n: usize| message(tr, label, [("count", n)]);
    let cards = PyDict::new(py);
    let local = if engines.is_none() {
        (
            "bad",
            title("не подключена")?,
            title("слои 4 и 5 и сканы недоступны")?,
        )
    } else if !engines
        .call_method0("status")?
        .get_item("key")?
        .is_truthy()?
    {
        (
            "bad",
            title("ключ шлюза не задан")?,
            message(tr, "переменная {key} в окружении службы", [("key", key)])?,
        )
    } else {
        let note = if repo
            .call_method0("layer_defaults")?
            .get_item("llm")?
            .is_truthy()?
        {
            "допроверка в новых чатах включена; доступность — кнопкой на странице"
        } else {
            "допроверка в новых чатах выключена; доступность — кнопкой на странице"
        };
        ("good", title("ключ шлюза задан")?, title(note)?)
    };
    cards.set_item("/settings/local-llm", local)?;
    cards.set_item(
        "/settings/providers",
        if enabled > 0 {
            (
                "good",
                count("включено — {count}", enabled)?,
                count("всего — {count}", providers.len()?)?,
            )
        } else {
            (
                "warn",
                title("включённых нет")?,
                title("отправки из чата нет — только перенос вручную")?,
            )
        },
    )?;
    let changes = count("изменено от умолчаний — {count}", changed)?;
    cards.set_item(
        "/settings/policies",
        if off > 0 {
            ("warn", count("не ищется типов — {count}", off)?, changes)
        } else {
            ("good", changes, count("типов — {count}", policies.len())?)
        },
    )?;
    cards.set_item(
        "/settings/dictionary",
        (
            if rows.is_truthy()? { "good" } else { "warn" },
            count("записей — {count}", rows.len()?)?,
            if rows.is_truthy()? {
                message(
                    tr,
                    "скрывать — {always}, не скрывать — {never}",
                    [("always", always), ("never", never)],
                )?
            } else {
                title("словарь организации пуст")?
            },
        ),
    )?;
    cards.set_item(
        "/settings/patterns",
        (
            "good",
            count("включено — {count}", active)?,
            count("всего — {count}", patterns.len()?)?,
        ),
    )?;
    cards.set_item(
        "/settings/builtin",
        (
            "good",
            count(
                "своих суффиксов — {count}",
                repo.call_method0("internal_suffixes")?.len()?,
            )?,
            count("своих «никогда не скрывать» — {count}", never)?,
        ),
    )?;
    let status = tr.call1(("эталон — %d из %d",))?.call_method1(
        "__mod__",
        ((gold.get_item("count")?, gold.get_item("target")?),),
    )?;
    cards.set_item(
        "/settings/gold",
        (gold.get_item("state")?, status, gold.get_item("detail")?),
    )?;
    cards.set_item("/settings/labels", labels)?;
    cards.set_item(
        "/settings/users",
        (
            "good",
            count("пользователей — {count}", users.len()? - disabled)?,
            message(
                tr,
                "администраторов — {admins}, отключено — {disabled}",
                [("admins", admins), ("disabled", disabled)],
            )?,
        ),
    )?;
    cards.set_item(
        "/settings/networks",
        if access.is_truthy()? {
            (
                "good",
                count(
                    "разрешено сетей — {count}",
                    access.getattr("allowed")?.len()?,
                )?,
                title("Веб-интерфейс, API и шлюз агентов")?,
            )
        } else {
            (
                "good",
                title("по правилам хоста")?,
                title("Профиль клиентских сетей не задан")?,
            )
        },
    )?;
    cards.set_item(
        "/settings/audit",
        (
            if errors > 0 { "warn" } else { "good" },
            count("событий за сутки — {count}", events)?,
            count("ошибок за сутки — {count}", errors)?,
        ),
    )?;
    Ok(cards)
}

fn since(state: &Obj<'_>, days: usize) -> PyResult<String> {
    let py = state.py();
    let delta = py.import("datetime")?.call_method1("timedelta", (days,))?;
    let start = state
        .getattr("clock")?
        .call_method0("now")?
        .call_method1("__sub__", (delta,))?;
    start
        .call_method("isoformat", (), Some(&fields!(py,"timespec"=>"seconds")))?
        .extract()
}

fn checkpoints<'py>(state: &Obj<'py>, days: usize) -> PyResult<(usize, Obj<'py>, usize)> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let criteria = fields!(py,"since"=>since(state,days)?,"kind"=>"CheckpointBusy");
    let count = repo
        .call_method("audit_count", ("error",), Some(&criteria))?
        .extract::<usize>()?;
    if count > 0 {
        criteria.set_item("limit", 1)?;
        let last = repo.call_method("audit_events", ("error",), Some(&criteria))?;
        if !last.is_empty()? {
            return Ok((count, last.get_item(0)?.getattr("ts")?, days));
        }
    }
    Ok((count, pyo3::types::PyString::new(py, "").into_any(), days))
}

fn gold_overview<'py>(state: &Obj<'py>, tr: &Obj<'py>, target: usize) -> PyResult<Dict<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let runner = py.import("cleaner.eval.runner")?;
    let saved = runner
        .call_method1("passport", (&repo,))?
        .call_method1("get", (runner.getattr("GOLD")?,))?;
    let measured = if saved.is_truthy()? {
        let english = tr.is(py.import("cleaner.web.i18n")?.getattr("english")?);
        let stamp = saved.get_item("measured_at")?;
        Some(
            py.import("cleaner.web.deps")?
                .call_method1(
                    "_local",
                    (
                        stamp,
                        state.getattr("tz")?,
                        if english { "en" } else { "ru" },
                    ),
                )?
                .extract::<String>()?,
        )
    } else {
        None
    };
    gold_card(
        repo.call_method0("gold_overview")?.extract()?,
        target,
        measured.as_deref(),
        tr,
    )
}

// The polled fragment and the full page share the same service panel.
// Neither path probes a provider, loads models or reads chat contents.
#[pyfunction]
fn settings_overview<'py>(state: &Obj<'py>, tr: &Obj<'py>, full: bool) -> PyResult<Dict<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let ui = py.import("cleaner.web.routes_settings")?;
    let engines = py.import("cleaner.engines")?;
    let gold = gold_overview(state, tr, ui.getattr("GOLD_TARGET")?.extract()?)?;
    let page = PyDict::new(py);
    if full {
        let days = ui.getattr("LABEL_DAYS")?.extract()?;
        let (start, end) = super::audit::label_dates(state, days)?;
        let rows = super::audit::dated_labels(
            state,
            &start,
            &end,
            "",
            &py.import("cleaner.web.i18n")?.getattr("identity")?,
        )?;
        let labels = labels_card(&rows, &start, &end, days, tr)?.into_pyobject(py)?;
        let defaults = py
            .import("cleaner.core.types")?
            .call_method0("default_policies")?;
        let cards = settings_cards(
            state,
            defaults.cast()?,
            &since(state, 1)?,
            engines.getattr("GATEWAY_KEY_ENV")?.extract()?,
            &gold,
            &labels,
            tr,
        )?;
        page.set_item("cards", cards)?;
    }
    let checkpoint = checkpoints(state, ui.getattr("CHECKPOINT_DAYS")?.extract()?)?;
    let sizes = {
        let _lock = crate::storage::lock(&repo)?;
        database_size(&repo.getattr("conn")?)?
    };
    let local = engines.call_method1("local_settings", (&repo,))?;
    let panel = service_panel(
        state,
        sizes,
        &gold,
        &local,
        tr,
        ui.getattr("POOL_NAMES")?.extract()?,
        checkpoint,
    )?;
    page.set_item("service", panel)?;
    Ok(page)
}

#[pyfunction]
fn settings_sections<'py>(tr: &Obj<'py>) -> PyResult<Bound<'py, pyo3::types::PyList>> {
    let py = tr.py();
    let sections = py
        .import("cleaner.web.routes_settings")?
        .getattr("SECTIONS")?;
    let groups = pyo3::types::PyList::empty(py);
    for section in sections.try_iter()? {
        let section = section?;
        let title = tr.call1((section.get_item(0)?,))?;
        let mut links = vec![];
        for link in section.get_item(1)?.try_iter()? {
            let link = link?;
            links.push((
                link.get_item(0)?,
                tr.call1((link.get_item(1)?,))?,
                tr.call1((link.get_item(2)?,))?,
            ));
        }
        groups.append((title, links))?;
    }
    Ok(groups)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(settings_sections, m)?)?;
    m.add_function(wrap_pyfunction!(settings_overview, m)?)?;
    m.add_function(wrap_pyfunction!(settings_cards, m)?)?;
    m.add_function(wrap_pyfunction!(labels_card, m)?)?;
    m.add_function(wrap_pyfunction!(gold_card, m)?)?;
    m.add_function(wrap_pyfunction!(database_size, m)?)?;
    m.add_function(wrap_pyfunction!(service_panel, m)?)?;
    m.add_function(wrap_pyfunction!(settings_totals, m)?)?;
    m.add_function(wrap_pyfunction!(internal_suffix, m)?)?;
    m.add_function(wrap_pyfunction!(quality_rows, m)?)?;
    Ok(())
}
