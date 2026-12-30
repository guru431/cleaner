//! FR-2.4. Detect encodings before scanning so that one foreign line in a
//! log cannot turn all other lines into text the detectors will not recognize.
use std::str;
use unicode_general_category::{GeneralCategory as Cat, get_general_category};

const SAMPLE: usize = 4096;
const BINARY: &str = "это двоичный файл";
const SELECTED: &str = "файл не декодируется в выбранной кодировке";
const BOM: &str = "файл с меткой кодировки не декодируется";

pub type Decoded = (String, Option<&'static str>);

fn printable(text: &str) -> bool {
    if text.contains('\0') {
        return false;
    }
    let mut total = 0;
    let mut good = 0;
    for ch in text.chars().take(SAMPLE) {
        total += 1;
        if matches!(ch, '\t' | '\r' | '\n' | '\x0b' | '\x0c' | '\x1b')
            || !matches!(
                get_general_category(ch),
                Cat::Control
                    | Cat::Format
                    | Cat::PrivateUse
                    | Cat::Unassigned
                    | Cat::LineSeparator
                    | Cat::ParagraphSeparator
            )
        {
            good += 1;
        }
    }
    good * 100 >= 95 * total
}

fn checked(text: String, warning: Option<&'static str>) -> Result<Decoded, &'static str> {
    if !printable(&text) {
        return Err(BINARY);
    }
    Ok((text, warning))
}

fn wide(data: &[u8], le: bool, width: usize) -> Option<String> {
    if !data.len().is_multiple_of(width) {
        return None;
    }
    if width == 4 {
        data.as_chunks::<4>()
            .0
            .iter()
            .map(|&bytes| {
                char::from_u32(if le {
                    u32::from_le_bytes(bytes)
                } else {
                    u32::from_be_bytes(bytes)
                })
            })
            .collect()
    } else {
        let units = data.as_chunks::<2>().0.iter().map(|&bytes| {
            if le {
                u16::from_le_bytes(bytes)
            } else {
                u16::from_be_bytes(bytes)
            }
        });
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .ok()
    }
}

fn bomless(data: &[u8]) -> Option<String> {
    let sample = &data[..data.len().min(SAMPLE)];
    if sample.len() < 6 || !sample.len().is_multiple_of(2) {
        return None;
    }
    let count = |i| {
        sample
            .iter()
            .skip(i)
            .step_by(2)
            .filter(|&&b| b == 0 || b == 4)
            .count()
    };
    let mut candidates = [(count(1), true), (count(0), false)];
    if candidates[1].0 > candidates[0].0 {
        candidates.swap(0, 1);
    }
    for (n, le) in candidates {
        if 4 * n < sample.len() {
            break;
        }
        if let Some(text) = wide(data, le, 2).filter(|s| printable(s)) {
            return Some(text);
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq)]
enum Codec {
    Win,
    Dos,
}

fn single(data: &[u8], codec: Codec) -> Option<String> {
    let table = match codec {
        Codec::Win => {
            // The WHATWG decoder accepts 0x98, Python's strict CP1251 codec rejects it.
            if data.contains(&0x98) {
                return None;
            }
            encoding_rs::WINDOWS_1251
        }
        Codec::Dos => encoding_rs::IBM866,
    };
    table
        .decode_without_bom_handling_and_without_replacement(data)
        .map(|s| s.into_owned())
}

fn score(text: &str, start: usize) -> (f64, usize) {
    // All bytes before start are ASCII, so the byte and character offsets agree.
    let mut rare = 0;
    let mut russian = 0;
    let mut readable = 0;
    let mut len = 0;
    let mut vowel = false;
    for c in text[start..].chars().take(SAMPLE).chain([' ']) {
        if !c.is_ascii() && !c.is_whitespace() {
            rare += 1;
        }
        if matches!(c, 'А'..='я' | 'ё' | 'Ё') {
            russian += 1;
            len += 1;
            vowel |= "аеёиоуыэюяАЕЁИОУЫЭЮЯ".contains(c);
        } else {
            if len > 2 && vowel {
                readable += len;
            }
            len = 0;
            vowel = false;
        }
    }
    (
        if rare == 0 {
            1.0
        } else {
            russian as f64 / rare as f64
        },
        readable,
    )
}

fn choose(data: &[u8], preferred: Codec) -> (Codec, String, Option<&'static str>) {
    let dos = single(data, Codec::Dos).unwrap();
    let Some(win) = single(data, Codec::Win) else {
        return (Codec::Dos, dos, None);
    };
    let start = if data[..data.len().min(SAMPLE)].is_ascii() {
        data.iter().position(|b| !b.is_ascii()).unwrap_or(0)
    } else {
        0
    };
    let (a, b) = (score(&win, start), score(&dos, start));
    let warning = (a == b && win != dos).then_some("ambiguous_encoding");
    if a > b || a == b && preferred == Codec::Win {
        (Codec::Win, win, warning)
    } else {
        (Codec::Dos, dos, warning)
    }
}

fn mixed(data: &[u8]) -> Option<Decoded> {
    let lines = || data.split_inclusive(|&b| b == b'\r' || b == b'\n');
    if !lines().any(|line| !line.is_ascii() && str::from_utf8(line).is_ok()) {
        return None;
    }
    let mut foreign = Vec::new();
    for line in lines().filter(|s| str::from_utf8(s).is_err()) {
        foreign.extend_from_slice(line);
    }
    let (preferred, _, warning) = choose(&foreign, Codec::Win);
    let mut out = String::with_capacity(data.len());
    for line in lines() {
        match str::from_utf8(line) {
            Ok(valid) => out.push_str(valid),
            Err(_) => out.push_str(&choose(line, preferred).1),
        }
    }
    Some((out, warning))
}

pub fn decode(data: &[u8], encoding: &str) -> Result<Decoded, &'static str> {
    match encoding {
        "" | "utf-8" => (),
        "cp1251" | "cp866" => {
            let codec = if encoding == "cp1251" {
                Codec::Win
            } else {
                Codec::Dos
            };
            return checked(single(data, codec).ok_or(SELECTED)?, None);
        }
        _ => return Err("неизвестная кодировка"),
    }
    let utf8 = data.strip_prefix(b"\xef\xbb\xbf");
    if encoding.is_empty() && utf8.is_none() {
        for (marker, le, width) in [
            (&b"\xff\xfe\0\0"[..], true, 4),
            (b"\0\0\xfe\xff", false, 4),
            (b"\xff\xfe", true, 2),
            (b"\xfe\xff", false, 2),
        ] {
            if let Some(raw) = data.strip_prefix(marker) {
                return checked(wide(raw, le, width).ok_or(BOM)?, None);
            }
        }
        if let Some(text) = bomless(data) {
            return Ok((text, None));
        }
    }
    let raw = utf8.unwrap_or(data);
    if utf8.is_none() && raw[..raw.len().min(SAMPLE)].contains(&0) {
        return Err(BINARY);
    }
    match str::from_utf8(raw) {
        Ok(text) => return checked(text.to_owned(), None),
        Err(error) if error.error_len().is_none() => {
            let prefix = &raw[..error.valid_up_to()];
            if utf8.is_some() || !encoding.is_empty() || !prefix.is_ascii() {
                return checked(
                    str::from_utf8(prefix).unwrap().to_owned(),
                    Some("truncated_utf8"),
                );
            }
        }
        _ => (),
    }
    if utf8.is_some() {
        return Err(BOM);
    }
    if !encoding.is_empty() {
        return Err(SELECTED);
    }
    if let Some((text, warn)) = mixed(data) {
        return checked(text, warn);
    }
    let (_, text, warning) = choose(data, Codec::Win);
    checked(text, warning)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logs_with_foreign_lines_and_truncated_utf8() {
        let mut data = "журнал\r\n".as_bytes().to_vec();
        data.extend_from_slice(b"\xf2\xe5\xf1\xf2\r\n");
        assert_eq!(decode(&data, "").unwrap().0, "журнал\r\nтест\r\n");
        assert_eq!(
            decode(b"\xef\xbb\xbfA\xd0", "").unwrap(),
            ("A".into(), Some("truncated_utf8"))
        );
        assert!(decode(b"\x98", "cp1251").is_err());
        assert!(decode(b"\0\0\xfe\xff\x00\x11\x00\x00", "").is_err());
    }
}
