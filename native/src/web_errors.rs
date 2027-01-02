//! Dynamic service errors may already contain numeric details or text from a
//! stored request. Only complete messages are translated. Nested error
//! prefixes are stripped one at a time without recursion.
use super::{Dict, Obj, protocol::locale::WebTranslation};
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};
use regex::Regex;
use std::sync::LazyLock;

const PREFIXES: &[(&str, &str)] = &[
    (
        "Распознавание текста не выполнено: ",
        "Text recognition failed",
    ),
    (
        "Адрес локальной модели отклонён: ",
        "Local model address rejected",
    ),
    ("Проверка остаточного риска: ", "Residual risk check"),
    ("Слой 5: ", "Layer 5"),
];

static DETAILS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    [
        (r"Файл больше (?P<limit>\d+) МБ",
         "Файл больше {limit} МБ"),
        (r"узла (?P<host>.+) нет в списке доверенных",
         "{host} is not on the trusted host list"),
        (r"(?P<host>.+) — не петлевой и не частный адрес, и его нет в списке доверенных",
         "{host} is neither a loopback nor a private address and is absent from the trusted host list"),
        (r"Файл CSV не разбирается, строка (?P<index>\d+)",
         "Cannot parse the CSV file at line {index}"),
        (r"пароль короче (?P<limit>\d+) знаков",
         "Use a password of at least {limit} characters"),
        (r"Ответ длиннее (?P<limit>\d+) знаков: дальше он не читается",
         "The reply exceeds {limit} characters. The rest was discarded"),
        (r"Тип не изменён: значение найдено как (?P<kind>[A-Z_]+), и политика этого типа \(«(?P<policy>[^»]+)»\) строже выбранного\. Открыть значение можно, сняв с него замену",
         "Type unchanged. The value was detected as {kind}, whose {policy} policy is stricter. Unmask the value to reveal it"),
        (r"текст длиннее (?P<limit>\d+) знаков",
         "The text exceeds the {limit}-character limit"),
        (r"Файл слишком большой для текста до (?P<limit>\d+) знаков",
         "The file is too large for a text of up to {limit} characters"),
        (r"Текст (?P<index>\d+) ещё обрабатывается: дождитесь очистки",
         "Text {index} is still being cleaned. Wait for it to finish"),
        (r"Строка (?P<index>\d+) не подходит для строгой очистки \.env",
         "Line {index} has unsupported .env syntax"),
        (r"Документ слишком большой: его текст заведомо длиннее (?P<limit>\d+) знаков\. Разделите его на части",
         "The document exceeds the {limit}-character limit. Split it into smaller files"),
        (r"Документ слишком большой для разбора: без сжатия больше (?P<limit>\d+) МБ",
         "The document exceeds the {limit} MB uncompressed size limit"),
        (r"Документ слишком большой для разбора: его разметка без сжатия больше (?P<limit>\d+) МБ\. Разделите его на части",
         "The document markup exceeds the {limit} MB uncompressed limit. Split the document into smaller files"),
        (r"Таблица слишком большая: её текст заведомо длиннее (?P<limit>\d+) знаков\. Загрузите нужную часть таблицы отдельным файлом",
         "The spreadsheet exceeds the {limit}-character limit. Upload the required portion as a separate file"),
        (r"Таблица слишком большая для разбора: в областях данных листов больше (?P<limit>\d+) клеток\. Загрузите нужную часть таблицы отдельным файлом",
         "The spreadsheet has more than {limit} cells in its data ranges. Upload the required portion as a separate file"),
        (r"Подключение «(?P<name>[^\r\n]*)» выключено администратором",
         "An administrator disabled the {name} connection"),
        (r"шлюз отклонил ключ \((?P<status>\d+)\)",
         "The gateway rejected the key ({status})"),
        (r"шлюз ответил (?P<status>\d+)",
         "The gateway returned HTTP {status}"),
        (r"локальная модель ответила (?P<status>\d+)",
         "The local model returned HTTP {status}"),
        (r"Локальная модель недоступна: в окружении службы не задан ключ шлюза (?P<variable>[A-Z_]+)",
         "The local model is unavailable. Set the gateway key in the service environment variable {variable}"),
        (r"Слой 4 недоступен: модели не загружены \((?P<models>[^\r\n]+)\); выполните models download",
         "Layer 4 is unavailable. Run models download to install {models}"),
        (r"шаблон «(?P<name>[^\r\n]*)» выполняется слишком долго",
         "Pattern {name} took too long to run"),
    ].into_iter().map(|(pattern, template)| {
        (Regex::new(&format!(r"\A(?:{pattern})\z")).expect("static message pattern"), template)
    }).collect()
});

fn translated(message: &str, catalog: &Dict<'_>) -> PyResult<String> {
    let mut text = message;
    let mut result = String::new();
    loop {
        if let Some(value) = catalog.get_item(text)?
            && !value.eq(text)?
        {
            result.push_str(value.extract()?);
            return Ok(result);
        }
        for (re, template) in DETAILS.iter() {
            if let Some(captures) = re.captures(text) {
                let fields = PyDict::new(catalog.py());
                for name in re.capture_names().flatten() {
                    if let Some(found) = captures.name(name) {
                        let value = found.as_str();
                        fields.set_item(name, catalog.call_method1("get", (value, value))?)?;
                    }
                }
                // Shared templates use the existing translation catalog.
                // Insert captured values once, even if they contain braces.
                let label = catalog.call_method1("get", (template, template))?;
                let message = label.call_method("format", (), Some(&fields))?;
                result.push_str(message.extract()?);
                return Ok(result);
            }
        }
        let Some((prefix, label)) = PREFIXES.iter().find(|(prefix, _)| text.starts_with(prefix))
        else {
            result.push_str(text);
            return Ok(result);
        };
        result.push_str(label);
        result.push_str(": ");
        text = &text[prefix.len()..];
    }
}

#[pyfunction]
pub(super) fn localized_error<'py>(translate: &Obj<'py>, message: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = translate.py();
    let Ok(tr) = translate.cast::<WebTranslation>() else {
        return Ok(message.clone());
    };
    let Some(catalog) = &tr.get().catalog else {
        return Ok(message.clone());
    };
    let text = translated(message.extract()?, catalog.bind(py))?;
    Ok(PyString::new(py, &text).into_any())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(localized_error, m)?)
}
