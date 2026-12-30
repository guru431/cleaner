//! Classify candidate digit runs. The first-layer scanner supplies positions
//! in the typography-normalized text (same number of characters as the input).
use crate::{identifiers::valid, text::decimal};
use regex::Regex;
use std::sync::LazyLock;

pub type Range = (usize, usize);
pub type Detected = (usize, usize, &'static str, bool);

const CARD: &str = r"карт|кредитк|card|visa|master|maestro|amex|cvv|cvc|\bмир\b";
static CARD_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("(?i){CARD}")).unwrap());
static CARD_NEAR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)(мед(?:ицинск\w*\s+|\.\s*|)карт)|{CARD}")).unwrap());
static POLICY_NEAR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(полис\w*\s+(?:осаго|каско))|полис|омс").unwrap());
static BIK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:бик|bik)\s*[:=№]?\s*\z").unwrap());

fn context(text: &[char], a: usize, b: usize) -> (String, String) {
    (
        text[a.saturating_sub(40)..a].iter().collect(),
        text[b..text.len().min(b + 15)].iter().collect(),
    )
}

fn distance(re: &Regex, left: &str, right: &str) -> Option<usize> {
    let before = re
        .captures_iter(left)
        .filter(|m| m.get(1).is_none())
        .map(|m| left[m.get(0).unwrap().end()..].chars().count());
    let after = re
        .captures_iter(right)
        .filter(|m| m.get(1).is_none())
        .map(|m| right[..m.get(0).unwrap().start()].chars().count());
    before.chain(after).min()
}

fn policy(left: &str, right: &str) -> bool {
    distance(&POLICY_NEAR, left, right)
        .is_some_and(|oms| distance(&CARD_NEAR, left, right).is_none_or(|card| oms <= card))
}

fn decimal_part(text: &[char], a: usize, b: usize) -> bool {
    a >= 2 && text[a - 1] == '.' && decimal(text[a - 2])
        || b + 1 < text.len() && text[b] == '.' && decimal(text[b + 1])
}

fn groups(text: &[char], start: usize, end: usize) -> Vec<Range> {
    let mut out = Vec::new();
    let mut i = start;
    while i < end {
        let a = i;
        while i < end && decimal(text[i]) {
            i += 1;
        }
        if i > a {
            out.push((a, i));
        }
        i += 1;
    }
    out
}

fn card_shape(widths: &[usize]) -> bool {
    widths.len() == 1
        || matches!(widths, [4, 6, 4 | 5])
        || widths[..widths.len() - 1].iter().all(|&w| w == 4) && widths[widths.len() - 1] <= 4
}

fn cards(text: &[char], start: usize, end: usize, out: &mut Vec<Detected>) {
    if end - start < 13 {
        return;
    }
    let groups = groups(text, start, end);
    let mut windows = Vec::new();
    let mut digits = String::with_capacity(19);
    for first in 0..groups.len() {
        let mut widths = [0; 5];
        digits.clear();
        let mut length = 0;
        for (index, &(a, b)) in groups.iter().skip(first).take(5).enumerate() {
            length += b - a;
            if length > 19 {
                break;
            }
            widths[index] = b - a;
            let parts = &widths[..=index];
            digits.extend(&text[a..b]);
            if length >= 13
                && card_shape(parts)
                && valid("luhn", &digits, "")
                && (index > 0 || !decimal_part(text, a, b))
            {
                windows.push((first, first + index, length));
            }
            if !(parts.iter().all(|&n| n == 4) || parts == [4, 6]) {
                break;
            }
        }
    }
    if windows.is_empty() {
        return;
    }
    let (left, right) = context(text, start, end);
    if !CARD_WORD.is_match(&format!("{left} {right}")) {
        // Do not mistake a sliding window inside a list of ports for a card.
        // Two adjacent complete cards may confirm each other's boundary.
        let mut before = vec![true; groups.len() + 1];
        let mut after = vec![true; groups.len()];
        for (i, &(a, b)) in groups.iter().enumerate() {
            if b - a == 4 && !matches!(&text[a..a + 2], ['1', '9'] | ['2', '0']) {
                before[i + 1] = false;
                if i > 0 {
                    after[i - 1] = false;
                }
            }
        }
        for &(i, j, _) in &windows {
            if before[i] {
                before[j + 1] = true;
            }
        }
        for &(i, j, _) in windows.iter().rev() {
            if i > 0 && after[j] {
                after[i - 1] = true;
            }
        }
        windows.retain(|&(i, j, _)| i == j || before[i] && after[j]);
    }
    for (i, j, length) in windows {
        let (a, b) = (groups[i].0, groups[j].1);
        let (left, right) = context(text, a, b);
        if i == j
            && length == 15
            && format!("{left} {right}").to_lowercase().contains("огрнип")
            && valid("ogrn", &text[a..b].iter().collect::<String>(), "")
        {
            continue;
        }
        let kind = if length == 16 && policy(&left, &right) {
            "OMS"
        } else {
            "CARD"
        };
        out.push((a, b, kind, true));
    }
}

fn account(text: &[char], a: usize, b: usize, digits: &str) -> bool {
    let from = a.saturating_sub(300);
    let window = &text[from..(b + 300).min(text.len())];
    groups(window, 0, window.len()).iter().any(|&(i, j)| {
        j - i == 9
            && window[i..i + 2] == ['0', '4']
            && valid(
                "bank_account",
                digits,
                &window[i..j].iter().collect::<String>(),
            )
    })
}

fn number(text: &[char], a: usize, b: usize) -> Option<Detected> {
    let digits: String = text[a..b].iter().collect();
    let around = std::cell::LazyCell::new(|| {
        let (left, right) = context(text, a, b);
        format!("{left} {right}").to_lowercase()
    });
    let (kind, checked) = match b - a {
        10 | 12 if valid("inn", &digits, "") => ("INN", true),
        11 if valid("snils", &digits, "") => ("SNILS", true),
        13 | 15 if valid("ogrn", &digits, "") => ("OGRN", true),
        20 if account(text, a, b, &digits) => ("BANK_ACCOUNT", true),
        20 if ["счёт", "счет", "р/с", "к/с", "account"]
            .iter()
            .any(|s| around.contains(s)) =>
        {
            ("BANK_ACCOUNT", false)
        }
        9 if BIK.is_match(&text[a.saturating_sub(24)..a].iter().collect::<String>()) => {
            ("BANK_ACCOUNT", false)
        }
        9 if around.contains("кпп") => ("KPP", false),
        16 if around.contains("полис") || around.contains("омс") => ("OMS", false),
        _ => return None,
    };
    Some((a, b, kind, checked))
}

pub fn detect(text: &str, runs: &[Range], numbers: &[Range]) -> Option<Vec<Detected>> {
    if runs.is_empty() && numbers.is_empty() {
        return Some(vec![]);
    }
    let text: Vec<_> = text.chars().collect();
    if runs
        .iter()
        .chain(numbers)
        .any(|&(a, b)| a >= b || b > text.len())
    {
        return None;
    }
    let mut out = Vec::new();
    for &(a, b) in runs {
        cards(&text, a, b, &mut out);
    }
    out.extend(numbers.iter().filter_map(|&(a, b)| number(&text, a, b)));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nearby_words_and_list_boundaries() {
        let card = "4111 1111 1111 1111";
        let adjacent = format!("{card} 5500 0000 0000 0004");
        assert_eq!(
            detect(&adjacent, &[(0, 39)], &[]).unwrap(),
            [(0, 19, "CARD", true), (20, 39, "CARD", true)]
        );
        assert!(
            detect(&format!("1234 {card} 1234"), &[(0, 29)], &[])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            detect(&format!("полис {card}"), &[(6, 25)], &[]).unwrap(),
            [(6, 25, "OMS", true)]
        );
    }
}
