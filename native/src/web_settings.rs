//! Dictionary import, filtering and the two administrative audit views.
use super::{Dict, Obj, casefold, index, pagination};
use crate::text::space;
use indexmap::IndexMap;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList},
};
use std::{
    collections::{HashMap, HashSet},
    iter::Peekable,
    str::Chars,
};

type Counts = HashMap<String, usize>;
type DictionaryPage<'py> = (Vec<Obj<'py>>, Counts, Counts, usize, usize, usize);

#[pyfunction]
pub(super) fn dictionary_page<'py>(
    rows: &Bound<'py, PyList>,
    list: &str,
    kind: &str,
    search: &str,
    focus: &str,
    page: &str,
    size: usize,
) -> PyResult<DictionaryPage<'py>> {
    let py = rows.py();
    let mut by_list = Counts::new();
    let mut by_type = Counts::new();
    let mut selected = Vec::new();
    let fold = |s: &str| casefold(py, s).map(|s| s.replace('ё', "е"));
    let needle = fold(search.trim_matches(space))?;
    for row in rows {
        let group: String = row.getattr("list")?.extract()?;
        let code: Option<String> = row.getattr("type")?.extract()?;
        *by_list.entry(group.clone()).or_default() += 1;
        if let Some(code) = &code {
            *by_type.entry(code.clone()).or_default() += 1;
        }
        if !list.is_empty() && list != group || !kind.is_empty() && code.as_deref() != Some(kind) {
            continue;
        }
        if !needle.is_empty() && !fold(row.getattr("value")?.extract()?)?.contains(&needle) {
            let mut found = false;
            for alias in row.getattr("aliases")?.try_iter()? {
                if fold(alias?.extract()?)?.contains(&needle) {
                    found = true;
                    break;
                }
            }
            if !found {
                continue;
            }
        }
        selected.push((group != "always", row));
    }
    selected.sort_by_key(|(later, _)| *later);
    let (mut number, pages) = pagination(selected.len(), size, page)?;
    if !focus.is_empty() {
        for (i, (_, row)) in selected.iter().enumerate() {
            if row.getattr("id")?.extract::<&str>()? == focus {
                number = i / size + 1;
                break;
            }
        }
    }
    let total = selected.len();
    let shown = selected
        .into_iter()
        .skip((number - 1) * size)
        .take(size)
        .map(|(_, row)| row)
        .collect();
    Ok((shown, by_list, by_type, total, number, pages))
}

// Same strict dialect as csv.reader(StringIO(..., newline=""), strict=True).
// A line break inside a quoted field is data, and increments the physical line
// number. Keep only the header, selected columns and the current record.
struct Csv<'a> {
    chars: Peekable<Chars<'a>>,
    delimiter: char,
    limit: isize,
    line: usize,
}

impl Csv<'_> {
    fn error(&self) -> PyErr {
        PyValueError::new_err(format!("Файл CSV не разбирается, строка {}", self.line))
    }

    fn row(&mut self) -> PyResult<Option<Vec<String>>> {
        if self.chars.peek().is_none() {
            return Ok(None);
        }
        self.line += 1;
        let mut row = vec![];
        loop {
            let mut field = String::new();
            let mut length = 0isize;
            let quoted = self.chars.next_if_eq(&'"').is_some();
            let mut multiline = false;
            loop {
                let Some(&c) = self.chars.peek() else {
                    if quoted {
                        return Err(self.error());
                    }
                    break;
                };
                if multiline {
                    self.line += 1;
                    multiline = false;
                }
                if !quoted && (c == self.delimiter || matches!(c, '\r' | '\n')) {
                    break;
                }
                self.chars.next();
                if quoted && c == '"' && self.chars.next_if_eq(&'"').is_none() {
                    break;
                }
                if quoted && (c == '\n' || c == '\r' && self.chars.peek() != Some(&'\n')) {
                    multiline = true;
                }
                if length >= self.limit {
                    return Err(self.error());
                }
                field.push(c);
                length += 1;
            }
            let end = self.chars.next();
            if quoted || length != 0 || !row.is_empty() || end == Some(self.delimiter) {
                row.push(field.trim_matches(space).to_owned());
            }
            match end {
                Some(c) if c == self.delimiter => continue,
                Some('\r') => {
                    self.chars.next_if_eq(&'\n');
                }
                Some('\n') | None => {}
                _ => return Err(self.error()),
            }
            return Ok(Some(row));
        }
    }
}

type Column = (
    Vec<String>,
    Option<usize>,
    Vec<String>,
    HashSet<String>,
    Vec<(usize, &'static str)>,
    usize,
);
type Aliases = IndexMap<String, Vec<String>>;
type Conflicts = Vec<(String, Vec<String>)>;

#[pyfunction]
#[pyo3(signature=(text,delimiter,choice,known,limit,alias=None))]
pub(super) fn dictionary_csv(
    py: Python<'_>,
    text: &str,
    delimiter: char,
    choice: (&str, &str),
    known: HashSet<String>,
    limit: isize,
    alias: Option<(usize, HashSet<String>)>,
) -> PyResult<(Column, Aliases, Conflicts)> {
    let (selection, legacy) = choice;
    let mut rows = Csv {
        chars: text.trim_start_matches('\u{feff}').chars().peekable(),
        delimiter,
        limit,
        line: 0,
    };
    let headers = rows.row()?.unwrap_or_default();
    let column = match index(selection) {
        Some(i) => (i < headers.len()).then_some(i),
        None if !legacy.is_empty() && headers.iter().filter(|s| *s == legacy).count() == 1 => {
            headers.iter().position(|v| v == legacy)
        }
        None => None,
    };
    let mut new = vec![];
    let mut seen = HashSet::new();
    let mut skipped = vec![];
    let mut count = 0;
    let mut owners = IndexMap::<String, IndexMap<String, (String, String)>>::new();
    while let Some(row) = rows.row()? {
        count += 1;
        let Some(i) = column else {
            continue;
        };
        let Some(value) = row.get(i) else {
            skipped.push((rows.line, "Поле отсутствует"));
            continue;
        };
        let key = value.to_lowercase();
        if key.is_empty() {
            skipped.push((rows.line, "Пустая ячейка"));
            continue;
        } else if !seen.insert(key.clone()) {
            skipped.push((rows.line, "Повтор в файле"));
        } else if known.contains(&key) {
            skipped.push((rows.line, "Уже в словаре"));
        } else {
            new.push(value.clone());
        }
        if let Some((j, _)) = &alias
            && let Some(other) = row.get(*j).filter(|v| !v.is_empty())
        {
            let source = casefold(py, value)?;
            let target = casefold(py, other)?;
            if source != target {
                owners
                    .entry(target)
                    .or_default()
                    .insert(source, (value.clone(), other.clone()));
            }
        }
    }
    let mut aliases = Aliases::new();
    let mut conflicts = Conflicts::new();
    if let Some((j, existing)) = alias
        && let Some(i) = column
    {
        if j >= headers.len() || j == i {
            return Err(PyValueError::new_err("Выберите другую колонку вариантов"));
        }
        let mut by_name = HashMap::new();
        for value in &new {
            by_name.insert(casefold(py, value)?, value);
        }
        for (key, choices) in owners {
            let Some((owner, (_, other))) = choices.first() else {
                continue;
            };
            if choices.len() > 1 || existing.contains(&key) || by_name.contains_key(&key) {
                conflicts.push((
                    other.clone(),
                    choices.into_values().map(|(value, _)| value).collect(),
                ));
            } else if let Some(&name) = by_name.get(owner) {
                aliases.entry(name.clone()).or_default().push(other.clone());
            }
        }
    }
    Ok((
        (headers, column, new, seen, skipped, count),
        aliases,
        conflicts,
    ))
}

// Per-batch generation keeps the SQLite snapshot and HTTP stream bounded.
#[pyfunction]
fn audit_csv(rows: Vec<Vec<Option<String>>>) -> String {
    let mut out = String::new();
    for row in rows {
        for (i, field) in row.into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let value = field.unwrap_or_default();
            let quoted = value.contains([',', '"', '\r', '\n']);
            if quoted {
                out.push('"');
            }
            if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
                out.push('\'');
            }
            if quoted {
                out.push_str(&value.replace('"', "\"\""));
                out.push('"');
            } else {
                out.push_str(&value);
            }
        }
        out.push_str("\r\n");
    }
    out
}

#[derive(Default)]
struct Totals {
    answers: i128,
    origins: HashSet<String>,
    counts: [i128; 5],
}

pub(super) const LABEL_COUNTERS: [&str; 5] = ["restored", "altered", "derived", "unknown", "kept"];

#[pyfunction]
pub(super) fn label_report<'py>(
    rows: &Bound<'py, PyList>,
    source: &str,
    names: HashMap<String, String>,
    styles: HashMap<String, String>,
    origins: IndexMap<String, String>,
    minimum: i128,
    threshold: f64,
) -> PyResult<Vec<Dict<'py>>> {
    let mut groups = IndexMap::<(String, String, String), Totals>::new();
    for row in rows {
        let field = |key| -> PyResult<String> {
            Ok(row
                .get_item(key)?
                .extract::<Option<String>>()?
                .unwrap_or_default())
        };
        let mut origin = field("source")?;
        if origin.is_empty() {
            origin = "chat".to_owned();
        }
        if !source.is_empty() && source != origin {
            continue;
        }
        let group = groups
            .entry((field("provider")?, field("model")?, field("label_style")?))
            .or_default();
        group.answers += row.get_item("events")?.extract::<i64>()? as i128;
        group.origins.insert(origin);
        for (counter, key) in group.counts.iter_mut().zip(LABEL_COUNTERS) {
            *counter += row.get_item(key)?.extract::<Option<i64>>()?.unwrap_or(0) as i128;
        }
    }
    let mut result = vec![];
    for ((id, model, style), group) in groups {
        let [restored, altered, derived, unknown, _] = group.counts;
        let known = restored + altered + derived;
        let labels = known + unknown;
        let share = if known != 0 {
            altered as f64 / known as f64
        } else {
            0.0
        };
        let flagged = !id.is_empty() && !model.is_empty() && known >= minimum && share > threshold;
        let row = PyDict::new(rows.py());
        row.set_item("provider_id", &id)?;
        row.set_item(
            "connection",
            if id.is_empty() {
                &id
            } else {
                names.get(&id).unwrap_or(&id)
            },
        )?;
        row.set_item("model", model)?;
        row.set_item("style", styles.get(&style).unwrap_or(&style))?;
        row.set_item("answers", group.answers)?;
        let sources = origins
            .iter()
            .filter(|(k, _)| group.origins.contains(*k))
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        row.set_item("sources", sources)?;
        for (key, n) in LABEL_COUNTERS.into_iter().zip(group.counts) {
            row.set_item(key, n)?;
        }
        row.set_item("labels", labels)?;
        row.set_item("share", share)?;
        row.set_item("flagged", flagged)?;
        result.push(((!flagged, -labels), row));
    }
    result.sort_by_key(|(k, _)| *k);
    Ok(result.into_iter().map(|(_, row)| row).collect())
}

#[pyfunction]
fn audit_chunk(rows: &Obj<'_>, logins: &Dict<'_>) -> PyResult<String> {
    let py = rows.py();
    let options = PyDict::new(py);
    options.set_item("ensure_ascii", false)?;
    let json = py.import("json")?;
    let mut values = vec![];
    for row in rows.try_iter()? {
        let row = row?;
        let user = row.getattr("user_id")?;
        let login = logins.call_method1("get", (&user, ""))?;
        let detail = json.call_method("dumps", (row.getattr("details")?,), Some(&options))?;
        values.push(vec![
            row.getattr("ts")?.extract()?,
            login.extract()?,
            user.extract()?,
            row.getattr("chat_id")?.extract()?,
            row.getattr("event")?.extract()?,
            detail.extract()?,
        ]);
    }
    Ok(audit_csv(values))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(audit_chunk, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_page, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_csv, m)?)?;
    m.add_function(wrap_pyfunction!(audit_csv, m)?)?;
    m.add_function(wrap_pyfunction!(label_report, m)?)?;
    Ok(())
}
