//! First-layer candidate classification. The lexical patterns retain
//! backreferences and lookarounds, the core resolves overlapping number
//! classes, context windows, calendar validity and checksum precedence.
use super::{Input, Range, space};
use crate::{
    identifiers::valid,
    numbers::{self, Detected},
    text::{ascii_digit, decimal, word},
};
use std::collections::{HashMap, HashSet};

fn spacing(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

pub fn typography(text: &str) -> String {
    let mut before = false;
    let mut result = String::with_capacity(text.len());
    for (byte, c) in text.char_indices() {
        if spacing(c) {
            result.push(' ');
            continue;
        }
        let ch = if matches!(c, '\u{2010}'..='\u{2015}' | '\u{2212}') {
            if before
                && text[byte + c.len_utf8()..]
                    .trim_start_matches(spacing)
                    .starts_with(decimal)
            {
                '-'
            } else {
                ' '
            }
        } else {
            c
        };
        result.push(ch);
        before = decimal(c);
    }
    result
}

fn int(s: &str) -> Option<u32> {
    s.chars().map(ascii_digit).collect::<String>().parse().ok()
}

fn date(day: u32, month: u32, year: u32) -> bool {
    let days = match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    (1..=9999).contains(&year) && (1..=days).contains(&day)
}

fn numeric_date(value: &str) -> Option<bool> {
    let mut fields = value.split(['.', '/', '-']);
    let (a, b, c) = (fields.next()?, fields.next()?, fields.next()?);
    Some(if a.chars().count() == 4 {
        date(int(c)?, int(b)?, int(a)?)
    } else {
        date(
            int(a)?,
            int(b)?,
            int(c)? + if c.chars().count() == 2 { 2000 } else { 0 },
        )
    })
}

fn written_date(value: &str) -> Option<bool> {
    let mut fields = value.split(space).filter(|s| !s.is_empty());
    let (a, b, c) = (fields.next()?, fields.next()?, fields.next()?);
    let (day, month) = if a.starts_with(decimal) {
        (a, b)
    } else {
        (b.trim_end_matches(|c| !decimal(c)), a)
    };
    let stem = month.chars().take(3).collect::<String>().to_lowercase();
    let month = match stem.as_str() {
        "янв" | "jan" => 1,
        "фев" | "feb" => 2,
        "мар" | "mar" => 3,
        "апр" | "apr" => 4,
        "мая" | "may" => 5,
        "июн" | "jun" => 6,
        "июл" | "jul" => 7,
        "авг" | "aug" => 8,
        "сен" | "sep" => 9,
        "окт" | "oct" => 10,
        "ноя" | "nov" => 11,
        "дек" | "dec" => 12,
        _ => return None,
    };
    Some(date(int(day)?, month, int(c)?))
}

fn has_date(text: &str) -> bool {
    let date =
        re!(r"^(?:\d{1,2}[./-]\d{1,2}[./-]\d{4}|\d{4}-\d{2}-\d{2}|\d{2}[./-]\d{2}[./-]\d{2})");
    let mut next = 0;
    for (i, c) in text.char_indices() {
        if i < next || !decimal(c) || text[..i].ends_with(|c| word(c) || c == '.') {
            continue;
        }
        if let Some(m) = date.find(&text[i..]) {
            let tail = &text[i + m.end()..];
            if tail.starts_with(word)
                || tail
                    .strip_prefix('.')
                    .is_some_and(|s| s.starts_with(decimal))
            {
                continue;
            }
            if numeric_date(m.as_str()) == Some(true) {
                return true;
            }
            next = i + m.end();
        }
    }
    false
}

fn v4(value: &str) -> bool {
    let mut parts = value.split('.');
    for _ in 0..4 {
        let Some(p) = parts.next() else {
            return false;
        };
        if p.chars().count() > 3 || !int(p).is_some_and(|x| x <= 255) {
            return false;
        }
    }
    parts.next().is_none()
}

fn context(input: &Input<'_>, (a, b): Range) -> Option<String> {
    let left = input.slice((a.saturating_sub(40), a))?;
    let right = input.after(b)?.chars().take(15).collect::<String>();
    Some(format!("{left} {right}"))
}

fn grouped(input: &Input<'_>, (a, b): Range, out: &mut Vec<Detected>) -> Option<()> {
    let raw = input.slice((a, b))?;
    // Even single digit groups with a " - " separator fit in 45 chars.
    if b - a > 45 || raw.chars().all(decimal) {
        return Some(());
    }
    let digits = raw.chars().filter(|&c| decimal(c)).collect::<String>();
    let n = digits.chars().count();
    if !(9..=12).contains(&n) || v4(raw) || has_date(raw) {
        return Some(());
    }
    let near = context(input, (a, b))?.to_lowercase();
    if matches!(n, 10 | 12) && near.contains("инн") && valid("inn", &digits, "") {
        let widths = re!(r"\d+")
            .find_iter(raw)
            .map(|p| p.as_str().chars().count())
            .collect::<Vec<_>>();
        let field = re!(r"(?i)\bинн[\s\x1c-\x1f]*[:=№]?[\s\x1c-\x1f]*$");
        if !matches!(widths.as_slice(), [4, 6] | [2, 2, 6])
            || field.is_match_at(input.before(a)?, input.byte(a.saturating_sub(24))?)
        {
            out.push((a, b, "INN", true));
        }
    } else if n == 9 && near.contains("кпп") && re!(r"^\d{3}[ -]\d{3}[ -]\d{3}$").is_match(raw) {
        out.push((a, b, "KPP", false));
    } else if n == 11 && near.contains("снилс") && valid("snils", &digits, "") {
        out.push((a, b, "SNILS", true));
    }
    Some(())
}

fn phone(input: &Input<'_>, (a, b): Range, russian: bool) -> Option<bool> {
    let s = input.slice((a, b))?;
    if russian {
        let digits = s.strip_prefix("+7").or_else(|| s.strip_prefix('8'))?;
        let mut widths = digits
            .split(|c| !decimal(c))
            .filter(|g| !g.is_empty())
            .map(|g| g.chars().count());
        if widths.next()? < 3 || !s.contains('(') && widths.any(|w| w < 2) {
            return Some(false);
        }
    }
    if s.contains('.')
        && (input
            .before(a)?
            .strip_suffix('.')
            .is_some_and(|s| s.ends_with(decimal))
            || input
                .after(b)?
                .strip_prefix('.')
                .is_some_and(|s| s.starts_with(decimal)))
    {
        return Some(false);
    }
    Some(
        (8..=15).contains(&s.chars().filter(|&c| decimal(c)).count())
            && !re!(r"(?:19|20)\d\d-[01]\d-[0-3]\d").is_match(s),
    )
}

pub type Rules = HashMap<String, Vec<Range>>;
pub fn detect(text: &str, rules: &Rules) -> Option<Vec<Detected>> {
    if rules.values().all(Vec::is_empty) {
        return Some(vec![]);
    }
    let input = Input::new(text);
    for &(a, b) in rules.values().flatten() {
        if a >= b {
            return None;
        }
        input.byte(b)?;
    }
    let mut out = vec![];
    let mut russian = HashSet::new();
    for kind in ["ru", "intl"] {
        for &(a, b) in rules.get(kind)? {
            if (kind == "ru" || !russian.contains(&a)) && phone(&input, (a, b), kind == "ru")? {
                if kind == "ru" {
                    russian.insert(a);
                }
                out.push((a, b, "PHONE", false));
            }
        }
    }
    let near = re!(r"(?i)\b(?:тел(?:еф|\b)|моб|номер|tel[.:])|звон|phone");
    for &(a, b) in rules.get("local")? {
        let right = input.byte(b + 15).unwrap_or(text.len());
        if near.is_match_at(input.before(a)?, input.byte(a.saturating_sub(40))?)
            || near.is_match_at(&text[..right], input.byte(b)?)
        {
            out.push((a, b, "PHONE", false));
        }
    }
    let runs = rules.get("runs")?;
    let mut cards = numbers::detect(text, runs, &[])?.into_iter().peekable();
    for &(a, b) in runs {
        while let Some(hit) = cards.next_if(|p| p.0 < b) {
            out.push(hit);
        }
        grouped(&input, (a, b), &mut out)?;
    }
    for &(a, b) in rules.get("snils")? {
        let value = input.slice((a, b))?;
        let digits = value.chars().filter(|&c| decimal(c)).collect::<String>();
        if !v4(value) && valid("snils", &digits, "") {
            out.push((a, b, "SNILS", true));
        }
    }
    out.extend(numbers::detect(text, &[], rules.get("number")?)?);
    for &(a, b) in rules.get("iban")? {
        if valid("iban", input.slice((a, b))?, "") {
            out.push((a, b, "BANK_ACCOUNT", true));
        }
    }
    for &(a, b) in rules.get("person")? {
        out.push((a, b, "PERSON", false));
    }
    let documents = re!(
        r"(?i)водительск|\bв/?у\b|\bвод\.\s*уд|\bстс\b|\bэ?птс\b|паспорт\w*\s+т/?с|регистрации\s+т/?с"
    );
    for kind in ["passport", "series", "foreign", "document"] {
        for &(a, b) in rules.get(kind)? {
            let near = context(&input, (a, b))?;
            let allowed = match kind {
                "series" => true,
                "foreign" => near.to_lowercase().contains("загран"),
                "document" => documents.is_match(&near),
                _ => {
                    let lower = near.to_lowercase();
                    ["паспорт", "серия", "выдан"]
                        .iter()
                        .any(|w| lower.contains(w))
                        || documents.is_match(&near) && !valid("inn", input.slice((a, b))?, "")
                }
            };
            if allowed {
                out.push((a, b, "PASSPORT", false));
            }
        }
    }
    let birth = re!(concat!(
        r"(?i)(?:^|[^\p{L}\p{N}_])(?:дата рождения|д\.р\.|г\.р\.|родил(?:ся|ась|ись)|born|dob|date of birth|birthday)",
        r"(?:$|[^\p{L}\p{N}_])"
    ));
    for kind in ["date", "written"] {
        for &(a, b) in rules.get(kind)? {
            let s = input.slice((a, b))?;
            let allowed = if kind == "date" {
                numeric_date(s)?
            } else {
                written_date(s)?
            };
            if allowed && birth.is_match(&context(&input, (a, b))?) {
                out.push((a, b, "BIRTHDATE", false));
            }
        }
    }
    Some(out)
}

#[cfg(any(feature = "python", test))]
#[path = "detectors_numeric.rs"]
mod numeric;

#[cfg(feature = "python")]
pub(super) fn register(m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    use super::{
        Words,
        capture::{Obj, group, matches, span},
        invalid,
    };
    use pyo3::{prelude::*, types::PyString};

    #[derive(FromPyObject)]
    struct Patterns<'py> {
        email: Obj<'py>,
        login: Obj<'py>,
        names: Obj<'py>,
        numbers: Vec<(String, Obj<'py>)>,
        written: Obj<'py>,
    }

    #[pyfunction]
    fn detect_rules<'py>(
        source: &Obj<'py>,
        patterns: Patterns<'py>,
        ctx: &Obj<'py>,
        mut excluded: Words,
    ) -> PyResult<Vec<Detected>> {
        let py = source.py();
        let text = source.extract::<&str>()?;
        let mut emails = vec![];
        let mut logins = vec![];
        if text.contains('@') || text.contains("%40") {
            for m in matches(&patterns.email, source)? {
                emails.push(span(&m?)?);
            }
        }
        if text.contains("://") {
            for m in matches(&patterns.login, source)? {
                logins.push(group(&m?, "login")?);
            }
        }
        let mut out = vec![];
        if !emails.is_empty() || !logins.is_empty() {
            excluded.extend(
                ctx.getattr("builtin")?
                    .getattr("builtin_accounts")?
                    .extract::<Words>()?,
            );
            let domains = ctx.getattr("issued_domains")?.extract::<Words>()?;
            out = py
                .detach(|| crate::contacts::classify(text, &emails, &logins, &excluded, &domains))
                .ok_or_else(invalid)?;
        }
        let (adjusted, numeric, names, dates) = rule_inputs(py, text);
        let value = adjusted.as_deref().map(|s| PyString::new(py, s).into_any());
        let target = value.as_ref().unwrap_or(source);
        let mut people = vec![];
        if names {
            for m in matches(&patterns.names, target)? {
                let m = m?;
                people.push(
                    m.call_method1("span", (m.getattr("lastindex")?,))?
                        .extract::<Range>()?,
                );
            }
        }
        if !numeric {
            out.extend(people.into_iter().map(|(a, b)| (a, b, "PERSON", false)));
            return Ok(out);
        }
        let mut rules = Rules::new();
        rules.insert("person".into(), people);
        for (name, pattern) in patterns.numbers {
            let mut rows = vec![];
            for m in matches(&pattern, target)? {
                rows.push(span(&m?)?);
            }
            rules.insert(name, rows);
        }
        let mut written = vec![];
        if dates {
            for m in matches(&patterns.written, target)? {
                written.push(span(&m?)?);
            }
        }
        rules.insert("written".into(), written);
        let text = adjusted.as_deref().unwrap_or(text);
        out.extend(
            py.detach(|| {
                numeric::collect(text, dates, &mut rules);
                detect(text, &rules)
            })
            .ok_or_else(invalid)?,
        );
        Ok(out)
    }
    fn rule_inputs(py: Python<'_>, text: &str) -> (Option<String>, bool, bool, bool) {
        py.detach(|| {
            let mut replace = false;
            let mut numeric = false;
            let mut names = false;
            for c in text.chars() {
                numeric |= decimal(c);
                let substitute =
                    (c != ' ' && spacing(c)) || matches!(c, '\u{2010}'..='\u{2015}' | '\u{2212}');
                replace |= substitute;
                names |= substitute || matches!(c, ' ' | '\t');
            }
            let adjusted = replace.then(|| typography(text));
            let dates = numeric && {
                let lower = adjusted.as_deref().unwrap_or(text).to_lowercase();
                [
                    "дата рождения",
                    "д.р.",
                    "г.р.",
                    "родил",
                    "born",
                    "dob",
                    "date of birth",
                    "birthday",
                ]
                .iter()
                .any(|w| lower.contains(w))
            };
            (adjusted, numeric, names, dates)
        })
    }

    m.add_function(wrap_pyfunction!(detect_rules, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn calendar_and_grouping() {
        assert_eq!(typography("тел—8\u{a0}916—123−45"), "тел 8 916-123-45");
        assert_eq!(written_date("Feb. 29th, 2000"), Some(true));
        assert_eq!(written_date("29 февраля 1900"), Some(false));
        assert_eq!(numeric_date("29.02.00"), Some(true));
        assert!(has_date("01-01-2024 12"));
        assert!(!has_date("00-01-2024 12"));
    }
}
