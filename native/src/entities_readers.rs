//! Independent readings of links in Markdown, HTML text and HTML attributes.
//! The caller supplies the same HTML5 names and C0/C1 mappings as the UI.
#[cfg(feature = "python")]
use pyo3::prelude::*;
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock};

#[cfg_attr(feature = "python", pyclass(frozen, module = "_cleaner_core"))]
pub struct LinkReaders {
    names: HashMap<String, String>,
    controls: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Syntax {
    Html,
    Attribute,
    CommonMark,
    Markdown,
}

impl LinkReaders {
    pub fn from_tables(names: HashMap<String, String>, controls: Vec<String>) -> Self {
        Self { names, controls }
    }

    fn decode(&self, raw: &str, syntax: Syntax) -> String {
        if let Some(ch) = raw.strip_prefix('\\') {
            return ch.to_owned();
        }
        let name = &raw[1..];
        let md = matches!(syntax, Syntax::Markdown | Syntax::CommonMark);
        if let Some(body) = name.strip_prefix('#') {
            let hex = body.starts_with(['x', 'X']);
            let digits = body.trim_end_matches(';');
            let digits = if hex { &digits[1..] } else { digits };
            if md && (!name.ends_with(';') || digits.len() > if hex { 6 } else { 7 }) {
                return raw.to_owned();
            }
            // Parse only significant digits so that long runs of leading
            // zeroes never exceed an integer parser's limit.
            let digits = digits.trim_start_matches('0');
            let value = if digits.is_empty() {
                0
            } else {
                u32::from_str_radix(digits, if hex { 16 } else { 10 }).unwrap_or(u32::MAX)
            };
            if let Some(s) = self.controls.get(value as usize) {
                return s.clone();
            }
            let Some(ch) = char::from_u32(value) else {
                return char::REPLACEMENT_CHARACTER.to_string();
            };
            if (0xfdd0..=0xfdef).contains(&value) || value & 0xffff >= 0xfffe {
                return String::new();
            }
            return ch.to_string();
        }
        let mut end = name.len();
        while end >= 2 {
            let k = &name[..end];
            if let Some(value) = self.names.get(k) {
                let rest = &name[end..];
                if !k.ends_with(';')
                    && (md
                        || syntax == Syntax::Attribute
                            && rest
                                .as_bytes()
                                .first()
                                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'='))
                {
                    break;
                }
                return format!("{value}{rest}");
            }
            end -= k.chars().next_back().unwrap().len_utf8();
        }
        raw.to_owned()
    }

    fn render(&self, text: &str, syntax: Syntax, map: bool) -> (String, Vec<usize>) {
        static MD: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"\\[[:punct:]]|&#(?:[0-9]{1,7}|[xX][0-9a-fA-F]{1,6});|&[A-Za-z][A-Za-z0-9]{0,31};",
            )
            .unwrap()
        });
        static HTML: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"&(?:#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)").unwrap()
        });
        let pattern = if syntax == Syntax::Markdown {
            &*MD
        } else {
            &*HTML
        };
        let mut result = String::with_capacity(text.len());
        let mut offsets = Vec::new();
        let mut byte = 0;
        let mut position = 0;
        for m in pattern.find_iter(text) {
            let before = &text[byte..m.start()];
            let value = self.decode(m.as_str(), syntax);
            result.push_str(before);
            result.push_str(&value);
            if map {
                let start = position + before.chars().count();
                offsets.extend(position..start);
                position = start + m.as_str().chars().count();
                if value == m.as_str() {
                    offsets.extend(start..position);
                } else {
                    offsets.extend(std::iter::repeat_n(start, value.chars().count()));
                }
            }
            byte = m.end();
        }
        result.push_str(&text[byte..]);
        if map {
            offsets.extend(position..=position + text[byte..].chars().count());
        }
        (result, offsets)
    }

    pub fn markdown(&self, text: &str, map: bool) -> (String, Vec<usize>) {
        self.render(text, Syntax::Markdown, map)
    }

    pub fn readings(&self, text: &str, markdown: bool) -> Vec<String> {
        let mut out = Vec::new();
        let add = |out: &mut Vec<String>, value: String| {
            if value != text && !out.contains(&value) {
                out.push(value);
            }
        };
        if text.contains('&') {
            add(&mut out, self.render(text, Syntax::Html, false).0);
            add(&mut out, self.render(text, Syntax::Attribute, false).0);
        }
        let syntax = if markdown {
            Syntax::Markdown
        } else {
            Syntax::CommonMark
        };
        let decoded = self.render(text, syntax, false).0;
        let escaped = markdown.then(|| decoded.replace('\\', "\0"));
        add(&mut out, decoded);
        if let Some(escaped) = escaped {
            add(&mut out, escaped);
            add(&mut out, text.replace('\\', "\0"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readings_do_not_reexpand_escapes() {
        let r = LinkReaders::from_tables(
            HashMap::from([("colon;".into(), ":".into()), ("amp".into(), "&".into())]),
            vec![],
        );
        assert_eq!(
            r.markdown(r"🌿 \&colon;&colon;\/", true),
            (
                "🌿 &colon;:/".into(),
                vec![0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 17, 19]
            )
        );
        assert_eq!(r.readings("&ampx", false), ["&x"]);
        assert_eq!(r.readings("&#000000000000000000000047;", false), ["/"]);
    }
}
