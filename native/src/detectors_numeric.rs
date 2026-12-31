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
}

fn scan(input: &Input<'_>, pattern: &Regex, kind: Kind) -> Vec<Range> {
    let mut out = vec![];
    let text = input.text;
    let mut from = 0;
    while let Some(m) = pattern.find_at(text, from) {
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

pub(super) fn collect(text: &str, dates: bool, rules: &mut Rules) {
    let (plain, runs) = digit_runs(&text.chars().collect::<Vec<_>>());
    rules.insert("number".into(), plain);
    rules.insert("runs".into(), runs);
    let input = Input::new(text);
    for (name, pattern, kind) in [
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
        rules.insert(name.into(), scan(&input, pattern, kind));
    }
    let dates = if dates {
        scan(
            &input,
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
    fn lexical_boundaries_at_both_ends_of_a_chain() {
        let text = "а12 123456789 - 45 67b 🌿 12.123456789 123.456-789 01 123 - 456 - 789.01";
        let input = Input::new(text);
        let mut rules = Rules::new();
        collect(text, false, &mut rules);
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
