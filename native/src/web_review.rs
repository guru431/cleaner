//! Review view models. Browser offsets for the PDF use UTF-16, other offsets
//! are scalar indices in the original Python text.
use super::{Dict, Obj};
use crate::review::{Mark, Range, project};
use indexmap::IndexMap;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList},
};
use std::collections::{BTreeSet, HashMap, HashSet};

#[pyfunction]
pub(super) fn surrogate_names(surrogates: &Dict<'_>) -> PyResult<IndexMap<String, Vec<String>>> {
    let mut names = IndexMap::<String, Vec<String>>::new();
    for (name, owner) in surrogates.iter() {
        names
            .entry(owner.getattr("entity_id")?.extract()?)
            .or_default()
            .push(name.extract()?);
    }
    Ok(names)
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Span {
    start: usize,
    end: usize,
    surrogate: String,
    entity_id: String,
}

fn notice(range: Range, class: &str, title: &str) -> Mark {
    (
        range.0,
        range.1,
        IndexMap::from([
            ("class".to_owned(), class.to_owned()),
            ("title".to_owned(), title.to_owned()),
        ]),
    )
}

#[pyfunction]
pub(super) fn review_marks(
    item: &Obj<'_>,
    entities: &Dict<'_>,
    blocked: HashSet<Range>,
    leaks: Option<Vec<Range>>,
    titles: &Dict<'_>,
    tr: &Obj<'_>,
) -> PyResult<Vec<Mark>> {
    let spans: Vec<Span> = item.getattr("spans")?.extract()?;
    let mut notices = vec![];
    if !blocked.is_empty() {
        for n in item.getattr("notices")?.try_iter()? {
            let n = n?;
            let range = (
                n.get_item("start")?.extract()?,
                n.get_item("end")?.extract()?,
            );
            if blocked.contains(&range) {
                notices.push(range);
            }
        }
    }
    let (positions, notices) = if leaks.is_some() {
        project(
            spans
                .iter()
                .map(|s| (s.start, s.end, s.surrogate.chars().count()))
                .collect(),
            notices,
        )
        .ok_or_else(|| PyValueError::new_err("Invalid projected span"))?
    } else {
        (
            spans
                .iter()
                .enumerate()
                .map(|(i, s)| (i, s.start, s.end))
                .collect(),
            notices,
        )
    };
    let mut marks = Vec::with_capacity(spans.len() + notices.len());
    let mut translated = HashMap::<String, String>::new();
    for (i, start, end) in positions {
        let span = &spans[i];
        let (code, name) = if let Some(entity) = entities.get_item(&span.entity_id)? {
            let kind = entity.getattr("type")?;
            let code: String = kind.extract()?;
            if !translated.contains_key(&code) {
                translated.insert(
                    code.clone(),
                    tr.call1((titles.as_any().get_item(kind)?,))?.extract()?,
                );
            }
            let name = &translated[&code];
            (code, name.as_str())
        } else {
            ("X".into(), "?")
        };
        let suffix = if blocked.contains(&(span.start, span.end)) {
            " blocked"
        } else {
            ""
        };
        marks.push((
            start,
            end,
            IndexMap::from([
                ("class".into(), format!("t-{code}{suffix}")),
                ("data-entity".into(), span.entity_id.clone()),
                (
                    "data-occurrence".into(),
                    format!("{}:{}", span.start, span.end),
                ),
                ("title".into(), format!("{name}: {}", span.surrogate)),
            ]),
        ));
    }
    if !notices.is_empty() {
        let title = tr.call1(("Замена сущности с политикой «блокировать»",))?;
        let title = title.extract::<&str>()?;
        marks.extend(
            notices
                .into_iter()
                .map(|range| notice(range, "blocked", title)),
        );
    }
    if let Some(leaks) = leaks
        && !leaks.is_empty()
    {
        let title = tr.call1(("Оригинал в очищенном тексте",))?;
        let title = title.extract::<&str>()?;
        marks.extend(leaks.into_iter().map(|range| notice(range, "leak", title)));
    }
    Ok(marks)
}

#[pyfunction]
fn restored_marks(segments: &Obj<'_>, titles: &Dict<'_>, tr: &Obj<'_>) -> PyResult<Vec<Mark>> {
    let mut marks = vec![];
    for segment in segments.try_iter()? {
        let segment = segment?;
        let kind = segment.getattr("kind")?;
        let name = titles.get_item(&kind)?.unwrap_or_else(|| kind.clone());
        let mut attrs = IndexMap::from([
            ("class".into(), format!("r-{}", kind.extract::<&str>()?)),
            ("title".into(), tr.call1((name,))?.extract()?),
        ]);
        if let Some(t) = segment
            .getattr("type")?
            .extract::<Option<String>>()?
            .filter(|t| !t.is_empty())
        {
            attrs.insert("data-result-type".into(), t);
        }
        marks.push((
            segment.getattr("start")?.extract()?,
            segment.getattr("end")?.extract()?,
            attrs,
        ));
    }
    Ok(marks)
}

#[pyfunction]
fn review_summary(
    spans: &Bound<'_, PyList>,
    entities: &Dict<'_>,
    titles: HashMap<String, String>,
) -> PyResult<Vec<(String, usize)>> {
    let mut counts = HashMap::<String, usize>::new();
    for span in spans {
        if let Some(e) = entities.get_item(span.get_item("entity_id")?)? {
            *counts.entry(e.getattr("type")?.extract()?).or_default() += 1;
        }
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by(|(a, x), (b, y)| y.cmp(x).then_with(|| a.cmp(b)));
    counts
        .into_iter()
        .map(|(kind, n)| {
            titles
                .get(&kind)
                .cloned()
                .map(|label| (label, n))
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(kind))
        })
        .collect()
}

#[pyfunction]
fn review_fragments<'py>(item: &Obj<'py>, why: &Dict<'py>) -> PyResult<Vec<Dict<'py>>> {
    let py = item.py();
    let mut spans: Vec<Span> = item.getattr("spans")?.extract()?;
    spans.sort_by_key(|s| s.start);
    let mut seen = HashSet::new();
    let mut fragments = vec![];
    let original = item.getattr("original")?;
    for span in spans {
        let Some(detail) = why.get_item(format!("{}:{}", span.start, span.end))? else {
            continue;
        };
        let value: String = original
            .get_item(pyo3::types::PySlice::new(
                py,
                span.start as isize,
                span.end as isize,
                1,
            ))?
            .extract()?;
        let sources: Vec<String> = detail.get_item("sources")?.extract()?;
        if seen.insert((
            value.clone(),
            span.surrogate.clone(),
            sources,
            detail.get_item("validated")?.is_truthy()?,
        )) {
            let row = PyDict::new(py);
            row.set_item("value", value)?;
            row.set_item("surrogate", span.surrogate)?;
            row.set_item("type", detail.get_item("type")?)?;
            row.set_item("why", detail)?;
            fragments.push(row);
        }
    }
    Ok(fragments)
}

fn pages(meta: &Dict<'_>, key: &str) -> PyResult<BTreeSet<usize>> {
    Ok(meta
        .get_item(key)?
        .map(|v| v.extract::<Vec<usize>>())
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .collect())
}

fn failed(meta: &Dict<'_>) -> PyResult<BTreeSet<usize>> {
    let mut failed = pages(meta, "unread_pages")?;
    failed.extend(pages(meta, "failed_pages")?);
    Ok(failed)
}

#[pyfunction]
fn ocr_pages(meta: &Dict<'_>) -> PyResult<Vec<usize>> {
    Ok(pages(meta, "ocr_pages")?
        .difference(&failed(meta)?)
        .copied()
        .collect())
}

#[pyfunction]
fn page_runs(numbers: Vec<usize>) -> String {
    let mut labels = vec![];
    let mut from = 0;
    while from < numbers.len() {
        let mut end = from;
        while end + 1 < numbers.len() && numbers[end].checked_add(1) == Some(numbers[end + 1]) {
            end += 1;
        }
        if end - from > 1 {
            labels.push(format!("{}–{}", numbers[from], numbers[end]));
        } else {
            labels.extend(numbers[from..=end].iter().map(usize::to_string));
        }
        from = end + 1;
    }
    labels.join(", ")
}

#[pyfunction]
fn pdf_layers(meta: &Dict<'_>) -> PyResult<(Vec<usize>, Vec<usize>, Vec<usize>)> {
    let count: usize = meta.as_any().get_item("pages")?.extract()?;
    let failed = failed(meta)?;
    let ocr = pages(meta, "ocr_pages")?;
    let layer = (1..=count)
        .filter(|n| !ocr.contains(n) && !failed.contains(n))
        .collect();
    Ok((
        ocr.difference(&failed).copied().collect(),
        layer,
        failed.into_iter().collect(),
    ))
}

#[pyfunction]
fn pdf_navigation<'py>(original: &str, meta: &Dict<'py>) -> PyResult<(Vec<Dict<'py>>, Vec<isize>)> {
    let bounds = meta.as_any().get_item("page_bounds")?;
    let count: usize = meta.as_any().get_item("pages")?.extract()?;
    let mut offsets = HashMap::<usize, isize>::new();
    let mut chars = original.chars();
    let (mut previous, mut position) = (0, 0isize);
    for bound in bounds.try_iter()? {
        let bound = bound?;
        let start = bound.get_item(1)?.extract::<usize>()?;
        let Some(width) = start.checked_sub(previous) else {
            return Err(PyValueError::new_err("Invalid PDF offsets"));
        };
        position += chars
            .by_ref()
            .take(width)
            .map(|c| c.len_utf16() as isize)
            .sum::<isize>();
        offsets.insert(bound.get_item(0)?.extract()?, position);
        previous = start;
    }
    let incomplete = failed(meta)?;
    let ocr = pages(meta, "ocr_pages")?;
    let doubtful = pages(meta, "doubtful_pages")?;
    let mut following = position + chars.map(|c| c.len_utf16() as isize).sum::<isize>() - 1;
    let mut result = vec![];
    let mut gaps = vec![];
    for number in (1..=count).rev() {
        let offset = offsets.get(&number).copied();
        following = offset.unwrap_or(following);
        let unread = incomplete.contains(&number);
        let gap = unread || doubtful.contains(&number);
        if gap {
            gaps.push(following);
        }
        let row = PyDict::new(meta.py());
        row.set_item("number", number)?;
        row.set_item("offset", offset)?;
        row.set_item("gap", gap)?;
        row.set_item("ocr", !unread && ocr.contains(&number))?;
        result.push(row);
    }
    Ok((result, gaps))
}

type Clues = IndexMap<String, Vec<usize>>;

// Only search unchanged portions. The browser normalizes CRLF to one scalar
// before mapping these one-based references to the original text.
#[pyfunction]
fn risk_clues(
    original: &str,
    sanitized: &str,
    spans: Vec<(usize, usize, usize)>,
    clues: Vec<String>,
) -> PyResult<Clues> {
    let mut result = Clues::new();
    let bytes: Vec<_> = original
        .char_indices()
        .map(|(i, _)| i)
        .chain([original.len()])
        .collect();
    let total = bytes.len() - 1;
    let crlf: Vec<_> = original.match_indices("\r\n").map(|(i, _)| i + 2).collect();
    let mut source = 0;
    let mut clean = sanitized.chars();
    let mut passed_end = false;
    for (a, b, len) in spans.into_iter().chain([(total, total, 0)]) {
        if source > a || b < a || b > total {
            return Err(PyValueError::new_err("Invalid span"));
        }
        let part = &original[bytes[source]..bytes[a]];
        if !passed_end && clean.as_str().starts_with(part) {
            for clue in clues.iter().filter(|v| !v.is_empty()) {
                let found = result.entry(clue.clone()).or_default();
                for (offset, _) in part.match_indices(clue).take(30 - found.len()) {
                    let byte = bytes[source] + offset;
                    let position = bytes.partition_point(|&b| b < byte);
                    found.push(position + 1 - crlf.partition_point(|&end| end <= byte));
                }
            }
        }
        let skip = (a - source).saturating_add(len);
        if skip > 0 && clean.nth(skip - 1).is_none() {
            passed_end = true;
        }
        source = b;
    }
    Ok(result)
}

#[pyfunction]
fn search_token(raw: &str) -> bool {
    (1..=1200).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b'-'))
}

/// Only accept an item id, the manual view, or known entity-list filters.
/// The returned redirect never uses a supplied scheme, path or fragment.
#[pyfunction]
fn review_return(chat: &str, item: &str, back: &str, types: &Obj<'_>) -> PyResult<String> {
    if item.len() == 32
        && item
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Ok(format!("/chats/{chat}/items/{item}"));
    }
    if back == "manual" {
        return Ok(format!("/chats/{chat}/manual"));
    }
    let fields = types
        .py()
        .import("urllib.parse")?
        .call_method1("parse_qs", (back,))?
        .cast_into::<PyDict>()?;
    let first = |key: &str| {
        fields
            .get_item(key)?
            .map(|v| v.get_item(0)?.extract::<String>())
            .transpose()
            .map(Option::unwrap_or_default)
    };
    let kind = first("type")?;
    let page = super::index(&first("page")?).unwrap_or(1);
    let search = first("search")?;
    let mut url = format!("/chats/{chat}/entities?");
    if types.contains(&kind)? {
        super::http::parameter(&mut url, "type", &kind);
    }
    if page > 1 {
        super::http::parameter(&mut url, "page", &page.to_string());
    }
    if search_token(&search) {
        super::http::parameter(&mut url, "search", &search);
    }
    if url.ends_with('?') {
        url.pop();
    }
    Ok(url)
}

#[pyfunction]
fn edit_version<'py>(raw: &str, pattern: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
    let py = pattern.py();
    if raw.is_empty() {
        return Ok(None);
    }
    if pattern.call_method1("fullmatch", (raw,))?.is_truthy()? {
        return Ok(Some(raw.into_pyobject(py)?.into_any()));
    }
    if raw.len() > 18 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(super::admin::http_error(py, 400, "Неверная версия чата")?);
    }
    Ok(Some(
        raw.parse::<u64>()
            .expect("at most 18 digits")
            .into_pyobject(py)?
            .into_any(),
    ))
}

#[pyfunction]
fn edit_details<'py>(form: &Dict<'py>, texts: &Obj<'py>, target: &str) -> PyResult<Dict<'py>> {
    let details = PyDict::new(form.py());
    let fields = PyList::empty(form.py());
    for (key, value) in form.iter() {
        if !matches!(key.extract::<&str>()?, "csrf" | "version") {
            fields.append((key, value))?;
        }
    }
    let mut totals = IndexMap::from([
        ("hidden", 0_i64),
        ("opened", 0),
        ("relabeled", 0),
        ("exposed", 0),
    ]);
    let sent = PyList::empty(form.py());
    for text in texts.try_iter()? {
        let text = text?;
        for (attr, value) in &mut totals {
            *value += text.getattr(*attr)?.extract::<i64>()?;
        }
        if text.getattr("sent")?.is_truthy()? {
            sent.append(text.getattr("seq")?)?;
        }
    }
    details.set_item("fields", fields)?;
    details.set_item("totals", totals)?;
    details.set_item("sent", sent)?;
    details.set_item("undoable", !target.ends_with("/undo"))?;
    Ok(details)
}

/// Short summary for the chat and the exact outgoing preview. Keep page
/// references distinct and only expose aggregate counts for omissions.
#[pyfunction]
fn extraction_summary(meta: &Dict<'_>, tr: &Obj<'_>, max_pages: usize) -> PyResult<String> {
    let py = meta.py();
    let translate = |label: &str| tr.call1((label,))?.extract::<String>();
    let count = |label: &str, n: usize| -> PyResult<String> {
        let kw = PyDict::new(py);
        kw.set_item("count", n)?;
        tr.call((label,), Some(&kw))?.extract()
    };
    let mut incomplete = failed(meta)?;
    incomplete.extend(pages(meta, "doubtful_pages")?);
    let mut parts = vec![];
    if incomplete.len() > max_pages {
        parts.push(count("страниц — {count}", incomplete.len())?);
    } else if !incomplete.is_empty() {
        let kw = PyDict::new(py);
        kw.set_item(
            "pages",
            incomplete
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        )?;
        let label = if incomplete.len() == 1 {
            "страница {pages}"
        } else {
            "страницы {pages}"
        };
        parts.push(tr.call((label,), Some(&kw))?.extract()?);
    }
    if let Some(missing) = meta.get_item("omissions")? {
        let missing = missing.cast::<PyDict>()?;
        for (key, label) in [
            ("rows", "скрытых строк"),
            ("columns", "скрытых столбцов"),
            ("runs", "скрытых фрагментов Word"),
            ("shapes", "скрытых фигур PowerPoint"),
        ] {
            if let Some(n) = missing.get_item(key)? {
                parts.push(format!("{} — {n}", translate(label)?));
            }
        }
        if let Some(slides) = missing.get_item("slides")? {
            let numbers = slides
                .try_iter()?
                .map(|n| Ok(n?.to_string()))
                .collect::<PyResult<Vec<_>>>()?;
            parts.push(format!(
                "{} {}",
                translate("скрытые слайды")?,
                numbers.join(", ")
            ));
        }
        if missing.contains("bcc")? {
            parts.push(translate("скрытая копия письма")?);
        }
    }
    for (field, label) in [
        ("hidden_sheets", "скрытых листов — {count}"),
        ("numeric_conflicts", "расхождения чисел в PDF"),
        (
            "uncached_formulas",
            "формул без сохранённого результата — {count}",
        ),
        ("formatted_columns", "форматы чисел Excel"),
        ("ambiguous_encoding", "неоднозначная кодировка"),
        ("truncated_utf8", "Неполный символ UTF-8"),
        ("omitted_attachments", "вложений — {count}"),
        ("images", "рисунков без распознавания — {count}"),
    ] {
        if let Some(value) = meta.get_item(field)?
            && value.is_truthy()?
        {
            parts.push(if label.contains("{count}") {
                count(label, value.extract()?)?
            } else {
                translate(label)?
            });
        }
    }
    Ok(parts.join("; "))
}

#[pyfunction]
fn review_legend<'py>(
    why: &Dict<'py>,
    item: &Obj<'py>,
    names: &Dict<'py>,
    summary: Vec<(String, usize)>,
    tr: &Obj<'py>,
    flags: (bool, bool, bool),
    labels: (Dict<'py>, Dict<'py>, String),
) -> PyResult<Dict<'py>> {
    let (blocked, leaks, opened) = flags;
    let (notices, source_names, opened_title) = labels;
    let translate = |label: &str| tr.call1((label,))?.extract::<String>();
    let counts = summary
        .into_iter()
        .map(|(key, n)| Ok((translate(&key)?, n)))
        .collect::<PyResult<HashMap<_, _>>>()?;
    let mut codes = HashSet::<String>::new();
    let mut legend = BTreeSet::<(String, String, usize)>::new();
    for (_, reason) in why.iter() {
        let code = reason.get_item("code")?.extract::<String>()?;
        let label = reason.get_item("type")?.extract::<String>()?;
        let n = counts.get(&label).copied().unwrap_or_default();
        legend.insert((format!("t-{code}"), label, n));
        codes.extend(reason.get_item("sources")?.extract::<Vec<String>>()?);
    }
    let mut legend = legend.into_iter().collect::<Vec<_>>();
    if blocked {
        legend.push(("blocked".into(), translate("блокировка по политике")?, 0));
    }
    if leaks {
        legend.push(("leak".into(), translate("оригинал в очищенном")?, 0));
    }
    if opened {
        legend.push(("opened".into(), translate(&opened_title)?.to_lowercase(), 0));
    }
    let mut sources = vec![];
    for (code, label) in source_names.iter() {
        if codes.contains(code.extract::<&str>()?) {
            sources.push((code, tr.call1((label,))?));
        }
    }
    let mut tally = IndexMap::<String, usize>::new();
    for notice in item.getattr("notices")?.try_iter()? {
        *tally
            .entry(notice?.get_item("code")?.extract()?)
            .or_default() += 1;
    }
    let mut messages = vec![];
    for (code, n) in tally {
        let label = match notices.get_item(&code)? {
            Some(template) => tr.call1((template,))?.extract::<String>()?,
            None => code,
        };
        messages.push((label, n));
    }
    let panel = PyDict::new(why.py());
    panel.set_item("legend", legend)?;
    panel.set_item("sources", sources)?;
    panel.set_item("notices", messages)?;
    panel.set_item("exposed", exposed_names(names, item)?)?;
    Ok(panel)
}

pub(super) fn exposed_names(names: &Dict<'_>, item: &Obj<'_>) -> PyResult<Vec<String>> {
    let mut exposed = vec![];
    for id in item.getattr("exposed")?.try_iter()? {
        let name = match names.get_item(id?)? {
            Some(labels) => labels.extract::<Vec<String>>()?.join(", "),
            None => "?".to_owned(),
        };
        exposed.push(name);
    }
    Ok(exposed)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(extraction_summary, m)?)?;
    m.add_function(wrap_pyfunction!(review_legend, m)?)?;
    m.add_function(wrap_pyfunction!(search_token, m)?)?;
    m.add_function(wrap_pyfunction!(review_return, m)?)?;
    m.add_function(wrap_pyfunction!(edit_version, m)?)?;
    m.add_function(wrap_pyfunction!(edit_details, m)?)?;
    m.add_function(wrap_pyfunction!(surrogate_names, m)?)?;
    m.add_function(wrap_pyfunction!(review_marks, m)?)?;
    m.add_function(wrap_pyfunction!(restored_marks, m)?)?;
    m.add_function(wrap_pyfunction!(review_summary, m)?)?;
    m.add_function(wrap_pyfunction!(review_fragments, m)?)?;
    m.add_function(wrap_pyfunction!(ocr_pages, m)?)?;
    m.add_function(wrap_pyfunction!(page_runs, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_layers, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_navigation, m)?)?;
    m.add_function(wrap_pyfunction!(risk_clues, m)?)?;
    Ok(())
}
