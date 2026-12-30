//! Stable keys and checksum rules for the identifiers in the first detection layer.
use crate::text::{ascii_digit, decimal, normalize, word};
use regex::Regex;
use std::sync::LazyLock;

pub fn canonical(kind: &str, value: &str) -> String {
    let digits = || value.chars().filter(|&c| decimal(c)).collect::<String>();
    match kind {
        "EMAIL" => value.to_lowercase().replace("%40", "@").replace("%2b", "+"),
        "PHONE" => {
            let digits = digits();
            if !value.trim_start().starts_with('+') {
                match digits.chars().count() {
                    10 => return format!("7{digits}"),
                    11 if digits.starts_with('8') => return format!("7{}", &digits[1..]),
                    _ => (),
                }
            }
            digits
        }
        "PASSPORT" => {
            static SKIP: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"(?i)серия|номер|[^\p{L}\p{N}]").unwrap());
            SKIP.replace_all(value, "")
                .to_uppercase()
                .chars()
                .map(|c| match c {
                    'A' => 'А',
                    'B' => 'В',
                    'E' => 'Е',
                    'K' => 'К',
                    'M' => 'М',
                    'H' => 'Н',
                    'O' => 'О',
                    'P' => 'Р',
                    'C' => 'С',
                    'T' => 'Т',
                    'X' => 'Х',
                    'Y' => 'У',
                    _ => c,
                })
                .collect()
        }
        "INN" | "SNILS" | "OGRN" | "KPP" | "OMS" | "CARD" => digits(),
        "BANK_ACCOUNT" => value
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_uppercase(),
        "ACCOUNT" => value.rsplit('\\').next().unwrap().to_lowercase(),
        "SECRET" | "DN" => value.to_owned(),
        "MAC" => value
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_ascii_lowercase(),
        "ADDRESS" => normalize(value)
            .split(|c| !word(c))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        _ => normalize(value),
    }
}

fn weighted(digits: &[u8], weights: &[u8]) -> u8 {
    (digits
        .iter()
        .zip(weights)
        .map(|(d, w)| u32::from(*d) * u32::from(*w))
        .sum::<u32>()
        % 11
        % 10) as u8
}

fn iban(value: &str) -> bool {
    let compact = value.replace(' ', "").to_uppercase();
    let b = compact.as_bytes();
    if !(15..=34).contains(&b.len())
        || !b[..2].iter().all(u8::is_ascii_alphabetic)
        || !b[2..4].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let mut rem = 0;
    for &c in b[4..].iter().chain(&b[..4]) {
        let n = match c {
            b'0'..=b'9' => rem * 10 + u32::from(c - b'0'),
            b'A'..=b'Z' => rem * 100 + 10 + u32::from(c - b'A'),
            _ => return false,
        };
        rem = n % 97;
    }
    rem == 1
}

pub fn valid(kind: &str, value: &str, bik: &str) -> bool {
    if kind == "iban" {
        return iban(value);
    }
    let compact = value.chars().map(ascii_digit).collect::<String>();
    if !compact.bytes().all(|c| c.is_ascii_digit())
        || (kind != "bank_account" && value.chars().all(|c| c == '0'))
    {
        return false;
    }
    let digits: Vec<u8> = compact.bytes().map(|c| c - b'0').collect();
    let n = digits.len();
    match (kind, n) {
        ("luhn", _) => digits
            .iter()
            .rev()
            .enumerate()
            .map(|(i, &d)| {
                u64::from(if i % 2 == 0 {
                    d
                } else if d > 4 {
                    2 * d - 9
                } else {
                    2 * d
                })
            })
            .sum::<u64>()
            .is_multiple_of(10),
        ("inn", 10) => weighted(&digits, &[2, 4, 10, 3, 5, 9, 4, 6, 8]) == digits[9],
        ("inn", 12) => {
            weighted(&digits, &[7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) == digits[10]
                && weighted(&digits, &[3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) == digits[11]
        }
        ("snils", 11) => {
            let sum = digits
                .iter()
                .zip((1..=9).rev())
                .map(|(&d, w)| u32::from(d) * w)
                .sum::<u32>();
            sum % 101 % 100 == u32::from(10 * digits[9] + digits[10])
        }
        ("ogrn", 13 | 15) => {
            let number = compact[..n - 1].parse::<u64>().unwrap();
            number % (if n == 13 { 11 } else { 13 }) % 10 == u64::from(digits[n - 1])
        }
        ("bank_account", 20) => {
            let bik = bik.chars().map(ascii_digit).collect::<String>();
            if bik.len() != 9 || !bik.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let prefix = if compact.starts_with("30101") || compact.starts_with("30102") {
                format!("0{}", &bik[4..6])
            } else {
                bik[6..].to_owned()
            };
            prefix
                .bytes()
                .map(|c| c - b'0')
                .chain(digits)
                .zip([7, 1, 3].into_iter().cycle())
                .map(|(d, w)| u32::from(d) * w)
                .sum::<u32>()
                .is_multiple_of(10)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checksum_examples() {
        for (kind, number) in [
            ("inn", "7707083893"),
            ("inn", "500100732259"),
            ("snils", "11223344595"),
            ("ogrn", "304500116000157"),
            ("luhn", "4111111111111111"),
            ("iban", "GB82 WEST 1234 5698 7654 32"),
        ] {
            assert!(valid(kind, number, ""));
            assert!(!valid(
                kind,
                &format!("{}0", &number[..number.len() - 1]),
                ""
            ));
        }
        assert!(valid("bank_account", "40702810200000000001", "044525225"));
        assert!(!valid("bank_account", "40702810200000000001", "044525226"));
    }
}
