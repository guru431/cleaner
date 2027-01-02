//! Both the audit page and the CSV export use an inclusive range of local
//! calendar days. Convert each midnight independently to handle offset changes.
use super::{
    Dict, Obj,
    admin::http_error,
    http::audit_links,
    settings::{LABEL_COUNTERS, audit_chunk, label_report},
};
use crate::service::fields;
use indexmap::IndexMap;
use pyo3::{
    exceptions::{PyOverflowError, PyValueError},
    prelude::*,
    types::{PyDict, PyIterator, PyList, PyTuple},
};

fn day_start(zone: &Obj<'_>, value: &str, following: bool) -> PyResult<Option<String>> {
    if value.is_empty() {
        return Ok(None);
    }
    let py = zone.py();
    let datetime = py.import("datetime")?;
    let midnight = || {
        let mut day = datetime
            .getattr("date")?
            .call_method1("fromisoformat", (value,))?;
        if following {
            day = day.call_method1("__add__", (datetime.call_method1("timedelta", (1,))?,))?;
        }
        let start = datetime
            .getattr("datetime")?
            .call_method1("combine", (day, datetime.call_method0("time")?, zone))?;
        let utc = start.call_method1(
            "astimezone",
            (datetime.getattr("timezone")?.getattr("utc")?,),
        )?;
        utc.call_method("isoformat", (), Some(&fields!(py,"timespec"=>"seconds")))?
            .extract::<String>()
    };
    match midnight() {
        Err(err)
            if err.is_instance_of::<PyValueError>(py)
                || err.is_instance_of::<PyOverflowError>(py) =>
        {
            Err(http_error(py, 400, "Дата — в виде ГГГГ-ММ-ДД")?)
        }
        result => result.map(Some),
    }
}

type Filters<'a> = (&'a str, &'a str, &'a str, &'a str);

fn selection<'py>(
    state: &Obj<'py>,
    (event, user, since, until): Filters<'_>,
) -> PyResult<Bound<'py, PyTuple>> {
    let tz = state.getattr("tz")?;
    (
        (!event.is_empty()).then_some(event),
        (!user.is_empty()).then_some(user),
        day_start(&tz, since, false)?,
        day_start(&tz, until, true)?,
    )
        .into_pyobject(state.py())
}

fn parameters((event, user, since, until): Filters<'_>) -> IndexMap<String, String> {
    [
        ("event", event),
        ("user", user),
        ("since", since),
        ("until", until),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect()
}

pub(super) fn logins<'py>(users: &Obj<'py>) -> PyResult<Dict<'py>> {
    let names = PyDict::new(users.py());
    for account in users.try_iter()? {
        let account = account?;
        names.set_item(account.getattr("id")?, account.getattr("login")?)?;
    }
    Ok(names)
}

#[pyfunction]
fn audit_page<'py>(
    state: &Obj<'py>,
    filters: Filters<'_>,
    raw: &str,
    size: usize,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let offset = if raw.len() < 9 && raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse::<usize>().unwrap_or_default()
    } else {
        0
    };
    let args = selection(state, filters)?;
    let rows = repo.call_method(
        "audit_events",
        &args,
        Some(&fields!(py,"limit"=>size,"offset"=>offset)),
    )?;
    let total = repo.call_method1("audit_count", args)?.extract()?;
    let (newer, older) = audit_links(parameters(filters), offset, size, rows.len()?, total);
    let users = repo.call_method0("users")?;
    let (event, user, since, until) = filters;
    Ok(
        fields!(py,"rows"=>rows,"logins"=>logins(&users)?,"users"=>users,
        "event"=>event,"user"=>user,"since"=>since,"until"=>until,
        "total"=>total,"offset"=>offset,"newer"=>newer,"older"=>older),
    )
}

fn audit_snapshot<'py>(
    state: &Obj<'py>,
    actor: &str,
    filters: Filters<'_>,
    resources: &Obj<'py>,
) -> PyResult<(Obj<'py>, Dict<'py>)> {
    let repo = state.getattr("repo")?;
    let context = repo.call_method1("audit_export", selection(state, filters)?)?;
    let snapshot = resources.call_method1("enter_context", (context,))?;
    let users = logins(&repo.call_method0("users")?)?;
    let details = fields!(state.py(),"rows"=>snapshot.get_item(0)?,"filter"=>parameters(filters));
    repo.call_method("audit", ("audit_export", actor), Some(&details))?;
    Ok((snapshot.get_item(1)?, users))
}

// Yield the header exactly once, including empty selections, then one
// snapshot batch at a time. The ASGI response owns the snapshot lifetime.
#[pyclass(module = "_cleaner_core")]
struct AuditCsv {
    header: bool,
    batches: Py<PyIterator>,
    logins: Py<PyDict>,
}

#[pymethods]
impl AuditCsv {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<String>> {
        if self.header {
            self.header = false;
            return Ok(Some(
                "\u{feff}time_utc,login,user_id,chat_id,event,details\r\n".into(),
            ));
        }
        let Some(rows) = self.batches.bind(py).clone().next() else {
            return Ok(None);
        };
        audit_chunk(&rows?, self.logins.bind(py)).map(Some)
    }
}

#[pyfunction]
fn audit_stream<'py>(
    state: &Obj<'py>,
    actor: &str,
    filters: Filters<'_>,
    resources: &Obj<'py>,
) -> PyResult<AuditCsv> {
    let (batches, logins) = audit_snapshot(state, actor, filters, resources)?;
    Ok(AuditCsv {
        header: true,
        batches: batches.try_iter()?.unbind(),
        logins: logins.unbind(),
    })
}

#[pyfunction]
pub(super) fn label_totals<'py>(
    repo: &Obj<'py>,
    since: Option<&str>,
    before: Option<&str>,
    source: &str,
    tr: &Obj<'py>,
) -> PyResult<Vec<Dict<'py>>> {
    let py = repo.py();
    let ui = py.import("cleaner.web.routes_settings")?;
    let translated = |catalog: Obj<'py>| -> PyResult<IndexMap<String, String>> {
        let mut result = IndexMap::new();
        for (code, label) in catalog.cast::<PyDict>()?.iter() {
            result.insert(code.extract()?, tr.call1((label,))?.extract()?);
        }
        Ok(result)
    };
    let mut names = std::collections::HashMap::new();
    for provider in repo.call_method0("providers")?.try_iter()? {
        let provider = provider?;
        names.insert(
            provider.getattr("id")?.extract()?,
            provider.getattr("name")?.extract()?,
        );
    }
    names.extend(translated(
        py.import("cleaner.web.routes_keys")?
            .getattr("SUBSCRIPTION_NAMES")?,
    )?);
    let styles = translated(ui.getattr("LABEL_STYLES")?)?;
    let sources = translated(ui.getattr("LABEL_SOURCES")?)?;
    let fields = ("source", "provider", "model", "label_style");
    let rows = repo.call_method1(
        "audit_sums",
        (
            "restore",
            fields,
            PyTuple::new(py, LABEL_COUNTERS)?,
            since,
            before,
        ),
    )?;
    label_report(
        rows.cast()?,
        source,
        names,
        styles.into_iter().collect(),
        sources,
        ui.getattr("LABEL_MIN_LABELS")?.extract()?,
        ui.getattr("LABEL_DISTORTION_SHARE")?.extract()?,
    )
}

pub(super) fn label_dates(state: &Obj<'_>, days: usize) -> PyResult<(String, String)> {
    let today = state
        .getattr("clock")?
        .call_method0("now")?
        .call_method1("astimezone", (state.getattr("tz")?,))?
        .call_method0("date")?;
    let delta = state
        .py()
        .import("datetime")?
        .call_method1("timedelta", (days.saturating_sub(1),))?;
    let start = today.call_method1("__sub__", (delta,))?;
    Ok((
        start.call_method0("isoformat")?.extract()?,
        today.call_method0("isoformat")?.extract()?,
    ))
}

pub(super) fn dated_labels<'py>(
    state: &Obj<'py>,
    since: &str,
    until: &str,
    source: &str,
    tr: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let zone = state.getattr("tz")?;
    let since = day_start(&zone, since, false)?;
    let before = day_start(&zone, until, true)?;
    let rows = label_totals(
        &state.getattr("repo")?,
        since.as_deref(),
        before.as_deref(),
        source,
        tr,
    )?;
    PyList::new(state.py(), rows)
}

#[pyfunction]
fn label_page<'py>(
    state: &Obj<'py>,
    since: Option<String>,
    mut until: String,
    source: &str,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let ui = py.import("cleaner.web.routes_settings")?;
    let since = match since {
        Some(since) => since,
        None => {
            let (start, today) = label_dates(state, ui.getattr("LABEL_DAYS")?.extract()?)?;
            if until.is_empty() {
                until = today;
            }
            start
        }
    };
    let sources = ui.getattr("LABEL_SOURCES")?;
    if !source.is_empty() && !sources.contains(source)? {
        return Err(http_error(py, 400, "Неизвестный источник ответов")?);
    }
    let rows = dated_labels(state, &since, &until, source, tr)?;
    Ok(
        fields!(py, "rows"=>rows,"since"=>since,"until"=>until,"source"=>source,"sources"=>sources,
        "share"=>ui.getattr("LABEL_DISTORTION_SHARE")?,"minimum"=>ui.getattr("LABEL_MIN_LABELS")?,
        "styles"=>ui.getattr("LABEL_STYLES")?,"style"=>state.getattr("repo")?.call_method0("label_style")?),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(audit_stream, m)?)?;
    m.add_function(wrap_pyfunction!(audit_page, m)?)?;
    m.add_function(wrap_pyfunction!(label_totals, m)?)?;
    m.add_function(wrap_pyfunction!(label_page, m)?)
}
