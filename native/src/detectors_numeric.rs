//! Lexical boundaries for structured numbers. Positions remain in Unicode
//! characters even after typographic spaces and dashes have been normalized.
use super::{Input, Range, Rules, decimal, word};
use regex::Regex;

fn joined(c: char) -> bool {
    word(c) || c == '-'
}

fn decimal_after(tail: &str) -> bool {
    tail.strip_prefix('.')
        .is_some_and(|s| s.starts_with(decimal))
}

// Keep only the longest valid window in each connected run. An adjacent
// word invalidates the first or last group, but not a separate following ID.
fn digit_runs(s: &[char]) -> (Vec<Range>, Vec<Range>) {
    let mut plain = vec![];
    let mut runs = vec![];
    let mut i = 0;
    while i < s.len() {
        if !decimal(s[i]) {
            i += 1;
            continue;
        }
        let mut start = None;
        let mut end = 0;
        loop {
            let a = i;
            while i < s.len() && decimal(s[i]) {
                i += 1;
            }
            let left = a.checked_sub(1).map(|p| s[p]);
            let right = s.get(i).copied();
            if (9..=20).contains(&(i - a))
                && !left.is_some_and(|c| word(c) || c == '.')
                && !right.is_some_and(word)
                && !(right == Some('.') && s.get(i + 1).is_some_and(|c| decimal(*c)))
            {
                plain.push((a, i));
            }
            if !left.is_some_and(joined) {
                start.get_or_insert(a);
            }
            if !right.is_some_and(joined) {
                end = i;
            }
            let gap = if s[i..].starts_with(&[' ', '-', ' ']) {
                3
            } else if matches!(right, Some(' ' | '.' | '/' | '-')) {
                1
            } else {
                break;
            };
            if !s.get(i + gap).is_some_and(|c| decimal(*c)) {
                break;
            }
            i += gap;
        }
        if let Some(first) = start
            && end >= first + 9
        {
            runs.push((first, end));
        }
    }
    (plain, runs)
}

#[derive(Clone, Copy)]
enum Kind {
    Document,
    Date,
    Snils,
    Russian,
    International,
    Local,
    Iban,
    Written,
}

fn scan(input: &Input<'_>, pattern: &Regex, kind: Kind) -> Vec<Range> {
    let mut out = vec![];
    let text = input.text;
    let mut from = 0;
    // International numbers and IBANs have variable-length final groups.
    // Include the end assertion in the search so an earlier valid grouping
    // is still tried when the first one stops inside another number or word.
    let next = |from| match kind {
        Kind::International | Kind::Iban => pattern.captures_at(text, from)?.get(1),
        _ => pattern.find_at(text, from),
    };
    while let Some(m) = next(from) {
        let left = text[..m.start()].chars().next_back();
        let tail = &text[m.end()..];
        let accepted = match kind {
            Kind::Document => !left.is_some_and(joined) && !tail.starts_with(joined),
            Kind::Date => {
                !left.is_some_and(|c| word(c) || c == '.')
                    && !tail.starts_with(word)
                    && !decimal_after(tail)
            }
            Kind::Snils => {
                !left.is_some_and(|c| joined(c) || c == '.')
                    && !tail.starts_with(decimal)
                    && !decimal_after(tail)
            }
            Kind::Russian | Kind::International | Kind::Local => {
                !left.is_some_and(|c| {
                    c == '+'
                        || if m.as_str().starts_with('+') {
                            decimal(c)
                        } else {
                            word(c)
                        }
                }) && !tail.starts_with(decimal)
            }
            Kind::Iban => {
                !left.is_some_and(|c| c.is_ascii_alphanumeric())
                    && !tail.starts_with(|c: char| c.is_ascii_alphanumeric())
            }
            Kind::Written => {
                !left.is_some_and(|c| word(c) || c == '.') && !tail.starts_with(decimal)
            }
        };
        if accepted {
            out.push((input.position(m.start()), input.position(m.end())));
            from = m.end();
        } else {
            // A failed boundary can still contain the start of a different document.
            from = m.start() + m.as_str().chars().next().unwrap().len_utf8();
        }
    }
    out
}

pub(super) fn collect(input: &Input<'_>, dates: bool, rules: &mut Rules) {
    let text = input.text;
    let (plain, runs) = digit_runs(&text.chars().collect::<Vec<_>>());
    rules.insert("number".into(), plain);
    rules.insert("runs".into(), runs);
    for (name, pattern, kind) in [
        (
            "ru",
            re!(r"(?:\+7|8)(?:(?:[\s\x1c-\x1f()\-&&[^\r\n]]{0,3}|\.)\d){10}"),
            Kind::Russian,
        ),
        (
            "intl",
            re!(concat!(
                r"(\+\d{1,3}[\s\x1c-\x1f(\-&&[^\r\n]]{0,2}\d{1,4}[\s\x1c-\x1f)\-&&[^\r\n]]{0,2}\d{2,4}",
                r"(?:[\s\x1c-\x1f\-&&[^\r\n]]?\d{2,4}){1,3})(?:\D|\z)"
            )),
            Kind::International,
        ),
        (
            "local",
            re!(concat!(
                r"\(?\d{3}\)?[\s\x1c-\x1f\-&&[^\r\n]]{0,2}\d{3}",
                r"[\s\x1c-\x1f\-&&[^\r\n]]?\d{2}[\s\x1c-\x1f\-&&[^\r\n]]?\d{2}"
            )),
            Kind::Local,
        ),
        (
            "iban",
            re!(
                r"(?i-u:([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?))(?:[^A-Za-z0-9]|\z)"
            ),
            Kind::Iban,
        ),
        (
            "passport",
            re!(r"\d{2}[ -]?\d{2}[ -]?(?:№ ?)?\d{6}"),
            Kind::Document,
        ),
        ("foreign", re!(r"\d{2} ?(?:№ ?)?\d{7}"), Kind::Document),
        (
            "document",
            re!(r"(?i)(?:\d{2} ?)?[АВЕКМНОРСТУХABEKMHOPCTXY]{2} ?(?:№ ?)?\d{6}|\d{15}"),
            Kind::Document,
        ),
        (
            "snils",
            re!(r"\d{3}(?:-\d{3}-| - \d{3} - |\.\d{3}\.)\d{3}(?:[ -]| - |\.)\d{2}"),
            Kind::Snils,
        ),
    ] {
        rules.insert(name.into(), scan(input, pattern, kind));
    }
    let written = if dates {
        const MONTH: &str = concat!(
            r"(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря",
            r"|january|february|march|april|may|june|july|august|september|october|november|december",
            r"|янв|февр?|мар|апр|июн|июл|авг|сент?|окт|нояб?|дек|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\.?"
        );
        const GAP: &str = r"[\s\x1c-\x1f&&[^\r\n]]+";
        scan(
            input,
            re!(&format!(
                r"(?i)(?:\d{{1,2}}{GAP}{MONTH}|{MONTH}{GAP}\d{{1,2}}(?:st|nd|rd|th)?,?){GAP}(?:19|20)\d\d"
            )),
            Kind::Written,
        )
    } else {
        vec![]
    };
    rules.insert("written".into(), written);
    let dates = if dates {
        scan(
            input,
            re!(r"\d{1,2}[./-]\d{1,2}[./-]\d{4}|\d{4}-\d{2}-\d{2}|\d{2}[./-]\d{2}[./-]\d{2}"),
            Kind::Date,
        )
    } else {
        vec![]
    };
    rules.insert("date".into(), dates);
    let mut series = vec![];
    let pattern = re!(
        r"(?i)сери[яи][\s\x1c-\x1f]*(\d{2}[\s\x1c-\x1f]?\d{2})[\s\x1c-\x1f]*,?[\s\x1c-\x1f]*(?:номер|№|n)[\s\x1c-\x1f]*(\d{6})"
    );
    for caps in pattern.captures_iter(text) {
        let end = caps.get(2).unwrap().end();
        if !text[end..].starts_with(decimal) {
            series.push((
                input.position(caps.get(1).unwrap().start()),
                input.position(end),
            ));
        }
    }
    rules.insert("series".into(), series);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn international_grouping_retries_at_digit_boundaries() {
        let input = Input::new("☎ +6633-504365874");
        let mut rules = Rules::new();
        collect(&input, false, &mut rules);
        assert_eq!(input.slice(rules["intl"][0]), Some("+6633-504365874"));
    }

    #[test]
    fn lexical_boundaries_at_both_ends_of_a_chain() {
        let text = "а12 123456789 - 45 67b 🌿 12.123456789 123.456-789 01 123 - 456 - 789.01";
        let input = Input::new(text);
        let mut rules = Rules::new();
        collect(&input, false, &mut rules);
        let hits = |name: &str| {
            rules[name]
                .iter()
                .map(|&r| input.slice(r).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(hits("number"), ["123456789"]);
        assert_eq!(hits("runs")[0], "123456789 - 45");
        assert_eq!(hits("snils"), ["123 - 456 - 789.01"]);
    }
}
