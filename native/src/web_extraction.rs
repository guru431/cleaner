//! Metadata on the review page. Omitted sheets and hidden material
//! contribute counts only. Never copy their contents into the warning.
use super::{
    Dict, Obj, message,
    review::{extraction_summary, ocr_pages, page_runs, pdf_layers},
};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};

fn present<'py>(meta: &Dict<'py>, key: &str) -> PyResult<Option<Obj<'py>>> {
    if let Some(value) = meta.get_item(key)?
        && value.is_truthy()?
    {
        return Ok(Some(value));
    }
    Ok(None)
}

fn extraction(meta: &Dict<'_>, tr: &Obj<'_>, all: &str) -> PyResult<String> {
    let Some(count) = present(meta, "pages")? else {
        return Ok(String::new());
    };
    if !meta.call_method1("get", ("kind",))?.eq("pdf")? {
        return Ok(String::new());
    }
    let (ocr, layer, failed) = pdf_layers(meta)?;
    let suggest = !layer.is_empty() && present(meta, "ocr_all")?.is_none();
    let mut parts = vec![];
    for (numbers, label) in [
        (ocr, "распознаванием — {pages}"),
        (layer, "из слоя текста файла — {pages}"),
        (failed, "не распознаны — {pages}"),
    ] {
        if !numbers.is_empty() {
            parts.push(message(tr, label, [("pages", page_runs(numbers))])?);
        }
    }
    let label = if count.eq(1)? {
        "PDF, {count} страница: {parts}."
    } else {
        "PDF, страниц — {count}: {parts}."
    };
    let mut text = message(
        tr,
        label,
        [("count", count.to_string()), ("parts", parts.join("; "))],
    )?;
    if suggest {
        text.push(' ');
        text.push_str(&message(tr, "Если в оригинале не хватает текста с картинок или слой текста нечитаем — загрузите файл ещё раз с отметкой «{ocr_all}».", [("ocr_all", all)])?);
    }
    Ok(text)
}

// Same 1-based range A..ZZZ as openpyxl, without loading the spreadsheet
// library to display a saved document.
fn column(mut value: u32) -> PyResult<String> {
    if !(1..=18278).contains(&value) {
        return Err(PyValueError::new_err("Invalid column index"));
    }
    let mut chars = vec![];
    while value != 0 {
        value -= 1;
        chars.push((b'A' + (value % 26) as u8) as char);
        value /= 26;
    }
    Ok(chars.into_iter().rev().collect())
}

fn warnings(meta: &Dict<'_>, tr: &Obj<'_>, all: &str) -> PyResult<Vec<String>> {
    let mut warnings = vec![];
    if let Some(omissions) = present(meta, "omissions")? {
        let missing = PyDict::new(meta.py());
        missing.set_item("omissions", omissions)?;
        warnings.push(format!(
            "{} — {}",
            tr.call1(("Не включены в текст",))?,
            extraction_summary(&missing, tr, 0)?
        ));
    }
    if let Some(count) = present(meta, "uncached_formulas")? {
        warnings.push(message(tr, "Формул без сохранённого результата: {count}. Пересчитайте формулы, сохраните книгу в Excel и загрузите снова.", [("count", count)])?);
    }
    if let Some(columns) = present(meta, "formatted_columns")? {
        let names = columns
            .extract::<Vec<u32>>()?
            .into_iter()
            .map(column)
            .collect::<PyResult<Vec<_>>>()?;
        warnings.push(message(tr, "Столбцы с процентами или ведущими нулями: {columns}. Сверьте отображаемые значения в Excel или выгрузите их в CSV.", [("columns", names.join(", "))])?);
    }
    for (field, text) in [
        (
            "ambiguous_encoding",
            "Кодировка определена неоднозначно. Сверьте текст с оригиналом и при необходимости загрузите файл с выбранной кодировкой.",
        ),
        (
            "truncated_utf8",
            "Файл обрывается внутри символа UTF-8. Сверьте конец текста с оригиналом.",
        ),
        (
            "edited",
            "Извлечённый текст изменён вручную. Номера страниц относятся к исходному файлу.",
        ),
    ] {
        if present(meta, field)?.is_some() {
            warnings.push(tr.call1((text,))?.extract()?);
        }
    }
    let pages = ocr_pages(meta)?;
    if !pages.is_empty() {
        warnings.push(message(tr, "Текст получен распознаванием изображения (страницы: {pages}). Распознавание ошибается в именах и числах — проверьте замены особенно внимательно.", [("pages", page_runs(pages))])?);
    }
    for (field, text) in [
        (
            "unread_pages",
            "Извлечено частично. На страницах {pages} распознавание не нашло текста: их содержимое в очищенный текст не попало.",
        ),
        (
            "failed_pages",
            "Извлечено частично. Страницы {pages} распознать не удалось: их содержимое в очищенный текст не попало. Загрузите файл ещё раз или сверьте эти страницы с файлом.",
        ),
        (
            "numeric_conflicts",
            "Числа в распознавании и текстовом слое расходятся на страницах {pages}. Сверьте их с исходным PDF.",
        ),
        (
            "doubtful_pages",
            "Извлечено частично. Распознавание не дало текста на страницах {pages}. Использован только текстовый слой. Сверьте эти страницы с файлом.",
        ),
    ] {
        if let Some(numbers) = present(meta, field)? {
            warnings.push(message(
                tr,
                text,
                [("pages", page_runs(numbers.extract()?))],
            )?);
        }
    }
    if let Some(count) = present(meta, "hidden_sheets")? {
        warnings.push(message(tr, "Извлечено частично. Скрытые листы книги ({count}) не извлечены: их содержимое в очищенный текст не попало. Если оно нужно — покажите листы в Excel и загрузите файл снова.", [("count", count)])?);
    }
    if let Some(count) = present(meta, "images")? {
        warnings.push(message(tr, "Встроенных изображений в документе — {count}: текст на них не распознаётся и в очищенный текст не попал. Если на них есть нужный текст — сохраните документ как PDF и загрузите его с отметкой «{ocr_all}».", [("count", count.to_string()), ("ocr_all", all.to_owned())])?);
    }
    if let Some(count) = present(meta, "omitted_attachments")? {
        warnings.push(message(tr, "Вложений письма вне очищенного текста — {count}. Загрузите нужные вложения отдельными файлами.", [("count", count)])?);
    }
    Ok(warnings)
}

#[pyfunction]
pub(super) fn review_extraction<'py>(
    meta: &Dict<'py>,
    tr: &Obj<'py>,
    ocr: &str,
    names: &Dict<'py>,
    labels: &Dict<'py>,
) -> PyResult<Dict<'py>> {
    let all: String = tr.call1((ocr,))?.extract()?;
    let result = PyDict::new(meta.py());
    result.set_item("warnings", warnings(meta, tr, &all)?)?;
    result.set_item("extraction", extraction(meta, tr, &all)?)?;
    // Legacy items predate layers 4 and 5, so a missing field does not mean
    // either switch was disabled.
    let mut notes = vec![];
    if let Some(layers) = meta.get_item("layers")?
        && !layers.is_none()
    {
        for (code, name) in names.iter() {
            if layers.contains(&code)? {
                continue;
            }
            let name: String = tr.call1((name,))?.extract()?;
            let mut chars = name.chars();
            let lower = chars
                .next()
                .into_iter()
                .flat_map(char::to_lowercase)
                .chain(chars)
                .collect::<String>();
            let label = tr
                .call1((labels.as_any().get_item(code)?,))?
                .extract::<String>()?;
            notes.push(message(tr, "Переключатель «{label}» ({layer_name}) был выключен: для этого текста слой не выполнялся. Если он нужен — включите переключатель в шапке чата и нажмите «Очистить заново всеми включёнными слоями».", [("label", label), ("layer_name", lower)])?);
        }
    }
    result.set_item("layer_notes", notes)?;
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(review_extraction, m)?)
}
