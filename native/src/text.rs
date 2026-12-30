//! Text positions at the API boundary are Unicode scalar offsets, including on Windows.
use unicode_general_category::{GeneralCategory as Cat, get_general_category as category};
use unicode_normalization::{UnicodeNormalization, char::canonical_combining_class, is_nfc};

pub fn letter(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic();
    }
    matches!(
        category(c),
        Cat::LowercaseLetter
            | Cat::UppercaseLetter
            | Cat::OtherLetter
            | Cat::TitlecaseLetter
            | Cat::ModifierLetter
    )
}

pub fn decimal(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_digit()
    } else {
        category(c) == Cat::DecimalNumber
    }
}

// Each Unicode decimal block contains complete, ordered runs of 0 through 9.
pub fn ascii_digit(c: char) -> char {
    if c.is_ascii_digit() || !decimal(c) {
        return c;
    }
    let mut n = c as u32;
    while n > 0 && char::from_u32(n - 1).is_some_and(decimal) {
        n -= 1;
    }
    char::from_digit((c as u32 - n) % 10, 10).unwrap()
}

pub fn word(c: char) -> bool {
    c == '_' || letter(c) || c.is_numeric()
}

pub fn space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

// Maps UTF-8 regex boundaries back into the original text. ASCII needs no index.
pub struct Offsets(Vec<usize>);

impl Offsets {
    pub fn new(s: &str) -> Self {
        Self(if s.is_ascii() {
            Vec::new()
        } else {
            s.char_indices().map(|(i, _)| i).chain([s.len()]).collect()
        })
    }

    pub fn character(&self, byte: usize) -> usize {
        if self.0.is_empty() {
            byte
        } else {
            self.0.partition_point(|&b| b < byte)
        }
    }
}

pub type Replacement = (usize, usize, String);

pub fn replace(text: &str, spans: &[Replacement]) -> Option<String> {
    let mut result = String::with_capacity(text.len());
    let mut chars = text.chars();
    let mut cursor = 0;
    for (start, end, value) in spans {
        if *start < cursor || end <= start {
            return None;
        }
        for _ in cursor..*start {
            result.push(chars.next()?);
        }
        chars.nth(end - start - 1)?;
        result.push_str(value);
        cursor = *end;
    }
    result.push_str(chars.as_str());
    Some(result)
}

#[derive(Clone, Copy)]
struct Unit {
    ch: char,
    start: usize,
    end: usize,
}

// Remove format controls first. A removed mark belongs to the preceding character.
// In decomposed text NFC may consume an acute accent (e.g. José), so remove only
// the stress marks that remain after composing each cluster.
fn units(text: &str) -> Vec<Unit> {
    let nfc = is_nfc(text);
    let mut input: Vec<Unit> = Vec::with_capacity(text.len().min(500_000));
    for (i, ch) in text.chars().enumerate() {
        if !ch.is_ascii() && (category(ch) == Cat::Format || nfc && ch == '\u{301}') {
            if let Some(last) = input.last_mut() {
                last.end = i + 1;
            }
        } else {
            input.push(Unit {
                ch,
                start: i,
                end: i + 1,
            });
        }
    }
    let visible = input.iter().map(|c| c.ch).collect::<String>();
    // Removing a format control may put a combining mark against its base
    // for the first time, even when the original text was already NFC.
    let nfc = if visible.len() == text.len() {
        nfc
    } else {
        is_nfc(&visible)
    };
    let lower = visible.to_lowercase();
    let whole = nfc && lower.chars().count() == input.len();
    if whole {
        for (c, ch) in input.iter_mut().zip(lower.chars()) {
            c.ch = ch;
        }
    }
    let mut out: Vec<Unit> = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        i += 1;
        if space(c.ch) {
            if let Some(last) = out.last_mut().filter(|l| l.ch == ' ') {
                last.end = c.end;
            } else {
                out.push(Unit { ch: ' ', ..c });
            }
            continue;
        }
        let start = i - 1;
        if !whole && !nfc {
            while i < input.len() && canonical_combining_class(input[i].ch) != 0 {
                i += 1;
            }
        }
        let mut push = |ch: char| {
            if ch == '\u{301}' {
                return;
            }
            let ch = if whole {
                ch
            } else {
                let mut lower = ch.to_lowercase();
                let first = lower.next().unwrap();
                if lower.next().is_none() { first } else { ch }
            };
            out.push(Unit {
                ch: if ch == 'ё' { 'е' } else { ch },
                start: c.start,
                end: input[i - 1].end,
            });
        };
        if whole || (i == start + 1 && nfc) {
            push(c.ch);
        } else {
            input[start..i].iter().map(|u| u.ch).nfc().for_each(push);
        }
    }
    out
}

pub fn normalize(text: &str) -> String {
    if text.is_ascii() {
        return text
            .split(space)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
    }
    units(text)
        .iter()
        .map(|u| u.ch)
        .collect::<String>()
        .trim()
        .to_owned()
}

pub struct Folded {
    pub text: String,
    // At a UTF-8 boundary this gives original scalar offsets. A byte lookup
    // stays constant time even for thousands of matches in a long log.
    origin: Vec<(usize, usize)>,
}

impl Folded {
    pub fn new(input: &str) -> Self {
        if input.is_ascii()
            && !input.contains(['%', '\\'])
            && !input.contains("  ")
            && !input.bytes().any(|b| b < b' ' && space(b as char))
        {
            return Self {
                text: input.to_ascii_lowercase(),
                origin: Vec::new(),
            };
        }
        let chars = units(input);
        let at = |i| chars.get(i).map(|u: &Unit| u.ch);
        let mut text = String::with_capacity(input.len());
        let mut origin = Vec::with_capacity(input.len());
        let mut i = 0;
        while i < chars.len() {
            let unit = chars[i];
            let (ch, len) = match unit.ch {
                '\\' if i == 0 || chars[i - 1].ch != '\\' => match (at(i + 1), at(i + 2)) {
                    (Some(sign @ ('.' | '@')), _) => (sign, 2),
                    (Some('\\'), Some('.')) => ('.', 3),
                    _ => ('\\', 1),
                },
                '%' if at(i + 1) == Some('4') && at(i + 2) == Some('0') => ('@', 3),
                '%' if at(i + 1) == Some('2') && at(i + 2) == Some('b') => ('+', 3),
                ch => (ch, 1),
            };
            i += len;
            text.push(ch);
            origin.resize(text.len(), (unit.start, chars[i - 1].end));
        }
        Self { text, origin }
    }

    pub fn span(&self, start: usize, end: usize) -> (usize, usize) {
        if self.origin.is_empty() {
            (start, end)
        } else {
            (self.origin[start].0, self.origin[end - 1].1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn composed_and_invisible() {
        let s = "🌱 Семе\u{308}нов\u{301}\u{200b} \r\n Jose\u{301}%40a\\.ru";
        let folded = Folded::new(s);
        assert_eq!(folded.text, "🌱 семенов josé@a.ru");
        let (i, j) = folded.span("🌱 ".len(), "🌱 семенов".len());
        assert_eq!(
            replace(s, &[(i, j, "X".into())]).unwrap(),
            "🌱 X \r\n Jose\u{301}%40a\\.ru"
        );
        assert!(replace(s, &[(0, 2, "".into()), (1, 3, "".into())]).is_none());
        assert!(replace(s, &[(0, usize::MAX, "".into())]).is_none());
    }
}
