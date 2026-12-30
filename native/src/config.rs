//! Strict .env parsing. No evaluation, variable expansion or multiline literals.
use crate::text::Offsets;
use regex::Regex;
use std::sync::LazyLock;

pub type Secret = (usize, usize, bool);

pub fn detect(text: &str) -> Result<Vec<Secret>, usize> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\A[ \t]*(?:(?:export[ \t]+)?[A-Za-z_][\p{L}\p{N}_.-]*[ \t]*=[ \t]*",
            r#"(?:"((?:[^"\\\r]|\\[^\r])*)"|'([^'\r]*)'|"#,
            r"((?i:<[a-z]+(?:_[a-z]+)*_\d+>|\[\[[a-z]+(?:_[a-z]+)*_\d+\]\])",
            r#"|[^ \t\r'"\\#;|&<>`]*))[ \t]*)?(?:#([^\r]*))?\z"#
        ))
        .unwrap()
    });
    let mut spans = Vec::new();
    let mut offset = 0;
    for (number, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let caps = LINE.captures(line).ok_or(number + 1)?;
        let positions = Offsets::new(line);
        for i in 1..=4 {
            if let Some(m) = caps.get(i).filter(|m| !m.is_empty()) {
                spans.push((
                    offset + positions.character(m.start()),
                    offset + positions.character(m.end()),
                    i != 4 && m.as_str().trim().chars().count() >= 4,
                ));
            }
        }
        offset += raw.chars().count() + 1;
    }
    Ok(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_is_atomic() {
        assert_eq!(
            detect("a=1\r\n#й🛠\nexport b='тест#'").unwrap(),
            [(2, 3, false), (6, 8, false), (19, 24, true)]
        );
        for input in ["A=1\nexec command", "A=1\nA='incomplete", "A=1\nX=abc;foo"] {
            assert_eq!(detect(input), Err(2));
        }
    }
}
