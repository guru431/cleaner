//! Resolve workbook relationships without opening external links and bound
//! aggregate sizes before asking Docling or openpyxl to allocate a document.
use super::*;
use crate::office::OfficeScan;

fn relative(parent: &str, target: &str) -> String {
    if let Some(full) = target.strip_prefix('/') {
        return full.to_owned();
    }
    let mut parts = vec![];
    for part in parent.split('/').chain(target.split('/')) {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|&last| last != "..") => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

#[pyfunction]
pub(super) fn office_hidden(
    read: &Obj<'_>,
    types: Vec<String>,
    fallback: String,
) -> PyResult<HashSet<String>> {
    let mut declared = HashMap::new();
    for row in read
        .call1(("[Content_Types].xml", "Override"))?
        .try_iter()?
    {
        let row = row?.cast_into::<PyDict>()?;
        if let (Some(kind), Some(path)) = (row.get_item("ContentType")?, row.get_item("PartName")?)
        {
            declared.insert(
                kind.extract::<String>()?,
                path.extract::<&str>()?.trim_start_matches('/').to_owned(),
            );
        }
    }
    let book = types
        .into_iter()
        .find_map(|kind| declared.remove(&kind))
        .unwrap_or(fallback);
    let (parent, name) = book.rsplit_once('/').unwrap_or(("", &book));
    let parent = parent.trim_end_matches('/');
    let file = if parent.is_empty() {
        format!("_rels/{name}.rels")
    } else {
        format!("{parent}/_rels/{name}.rels")
    };
    let mut rels = HashMap::new();
    for row in read.call1((file, "Relationship"))?.try_iter()? {
        let row = row?.cast_into::<PyDict>()?;
        if let (Some(id), Some(target)) = (row.get_item("Id")?, row.get_item("Target")?)
            && target.is_truthy()?
            && !row.call_method1("get", ("TargetMode",))?.eq("External")?
        {
            rels.insert(id.extract()?, relative(parent, target.extract()?));
        }
    }
    hidden_worksheets(read.call1((book, "sheet"))?.extract()?, rels)
}

#[pyfunction]
pub(super) fn office_parts(
    reader: &Obj<'_>,
    package: &Obj<'_>,
    parts: &Bound<'_, PyList>,
    markup: HashSet<String>,
    hidden: HashSet<String>,
    limits: (usize, u64, u64),
    error: &Obj<'_>,
) -> PyResult<()> {
    let (chars, cell_chars, area) = limits;
    let scan = reader.getattr("scan")?.cast_into::<OfficeScan>()?;
    let options = PyDict::new(package.py());
    for part in parts {
        let name = part.getattr("filename")?;
        let name = name.extract::<&str>()?;
        if !markup.contains(name) {
            continue;
        }
        options.set_item("visible", !hidden.contains(name))?;
        reader.call_method("read", (package, part), Some(&options))?;
        const SPLIT: &str = "Загрузите нужную часть таблицы отдельным файлом";
        let reason = match scan.borrow().exceeded(chars, cell_chars, area) {
            None => continue,
            Some("cells") => format!(
                "Таблица слишком большая: её текст заведомо длиннее {chars} знаков. {SPLIT}"
            ),
            Some("area") => format!(
                "Таблица слишком большая для разбора: в областях данных листов больше {area} клеток. {SPLIT}"
            ),
            Some(_) => format!(
                "Документ слишком большой: его текст заведомо длиннее {chars} знаков. Разделите его на части"
            ),
        };
        return Err(PyErr::from_value(error.call1((reason,))?));
    }
    Ok(())
}

#[pyfunction]
fn visible_workbook(
    sheets: &Obj<'_>,
    read: &Obj<'_>,
    limit: usize,
    omissions: &Dict<'_>,
) -> PyResult<Option<String>> {
    let mut remaining = limit;
    let mut text = String::new();
    let mut rows = 0usize;
    let mut columns = 0usize;
    for sheet in sheets.try_iter()? {
        let sheet = sheet?;
        if !sheet.getattr("sheet_state")?.eq("visible")? {
            continue;
        }
        let Some((section, r, c)) =
            read.call1((sheet, remaining))?
                .extract::<Option<(String, usize, usize)>>()?
        else {
            return Ok(None);
        };
        rows += r;
        columns += c;
        if !section.is_empty() {
            let n = section.chars().count() + if text.is_empty() { 0 } else { 2 };
            let Some(left) = remaining.checked_sub(n) else {
                return Ok(None);
            };
            remaining = left;
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(&section);
        }
    }
    for (key, n) in [("rows", rows), ("columns", columns)] {
        if n > 0 {
            omissions.set_item(key, n)?;
        }
    }
    Ok(Some(text))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(office_hidden, m)?)?;
    m.add_function(wrap_pyfunction!(office_parts, m)?)?;
    m.add_function(wrap_pyfunction!(visible_workbook, m)?)?;
    Ok(())
}
