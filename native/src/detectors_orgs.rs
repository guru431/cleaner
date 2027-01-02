//! Legal forms followed by explicit quoted organisation names.
use crate::{
    numbers::Range,
    text::{Offsets, word},
};

fn pattern() -> &'static regex::Regex {
    re!(concat!(
        r"(?i)((?:ООО|ОАО|ЗАО|ПАО|НАО|АО|ИП|ФГУП|ФГБУ|ФГБОУ|ГУП|МУП|ГБУ|МБУ|АНО|НКО|ТОО|ТСЖ|СНТ",
        r"|Обществ(?:о|а|у|ом|е) с ограниченной ответственностью",
        r"|(?:(?:Публичн|Непубличн|Закрыт|Открыт)(?:ое|ого|ому|ым|ом) )?",
        r"акционерн(?:ое|ого|ому|ым|ом) обществ(?:о|а|у|ом|е))[\s\x1c-\x1f]*)",
        r#"(?:«[^»\n]{1,80}»|"[^"\n]{1,80}"|\\"[^"\n]{0,79}[^"\\\n]\\"|„[^“”\n]{1,80}[“”]|“[^”\n]{1,80}”)"#
    ))
}

// Byte boundary for entity-key generation, not a document position.
pub fn prefix_end(value: &str) -> usize {
    pattern()
        .captures(value)
        .and_then(|c| c.get(1))
        .filter(|m| m.start() == 0)
        .map_or(0, |m| m.end())
}

pub fn legal_form(value: &str) -> String {
    let form = value[..prefix_end(value)]
        .trim_end_matches(super::space)
        .to_lowercase();
    if form.contains("ограниченной ответственностью") {
        return "ооо".into();
    }
    if form.contains("акционерн") {
        for (prefix, short) in [
            ("непубличн", "нао"),
            ("публичн", "пао"),
            ("закрыт", "зао"),
            ("открыт", "оао"),
        ] {
            if form.starts_with(prefix) {
                return short.into();
            }
        }
        return "ао".into();
    }
    form
}

pub fn detect(text: &str) -> Vec<Range> {
    let mut start = 0;
    let mut out = vec![];
    let mut offsets = None;
    while let Some(m) = pattern().find_at(text, start) {
        if text[..m.start()].ends_with(word) {
            start = m.start() + m.as_str().chars().next().unwrap().len_utf8();
        } else {
            let positions = offsets.get_or_insert_with(|| Offsets::new(text));
            out.push((positions.character(m.start()), positions.character(m.end())));
            start = m.end();
        }
    }
    out
}

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    #[pyfunction]
    fn detect_orgs(
        py: Python<'_>,
        text: &str,
        ctx: &Bound<'_, PyAny>,
    ) -> PyResult<Vec<super::Span>> {
        let _ = ctx;
        let rows = py.detach(|| detect(text));
        super::Span::from_rows(
            py,
            "rules",
            rows.into_iter().map(|(a, b)| (a, b, "ORG", false, true)),
        )
    }

    #[pyfunction]
    fn legal_forms_differ(forms: &Bound<'_, PyAny>) -> PyResult<bool> {
        let mut first = None;
        for value in forms.try_iter()? {
            let form = legal_form(value?.extract()?);
            if !form.is_empty() && first.get_or_insert_with(|| form.clone()) != &form {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[pyfunction]
    fn org_legal_form(value: &str) -> String {
        legal_form(value)
    }

    m.add_function(wrap_pyfunction!(detect_orgs, m)?)?;
    m.add_function(wrap_pyfunction!(org_legal_form, m)?)?;
    m.add_function(wrap_pyfunction!(legal_forms_differ, m)?)?;
    Ok(())
}
