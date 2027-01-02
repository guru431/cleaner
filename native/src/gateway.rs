//! Protocol rules shared by the gateway and the outgoing request check.
use regex::Regex;
use std::sync::LazyLock;

#[cfg(any(feature = "python", test))]
#[path = "gateway_network.rs"]
mod network;
#[path = "gateway_stream.rs"]
pub mod stream;

/// Signatures and encrypted reasoning can be long base64 strings, never data URLs.
pub fn hold_string(s: &str, signed: bool) -> bool {
    static DATA: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)data:[\pL\pN_.+-]+/[\pL\pN_.+-]+(?:;[\pL\pN_.+-]+=[^;,]*)*;base64,")
            .unwrap()
    });
    if DATA.is_match(s) {
        return true;
    }
    if signed || s.len() < 4096 {
        return false;
    }
    let mut count = 0;
    for b in s.bytes() {
        match b {
            b'\r' | b'\n' => continue,
            b'+' | b'/' | b'_' | b'=' | b'-' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                count += 1
            }
            _ => return false,
        }
    }
    count >= 4096
}

pub fn attribution(s: &str) -> bool {
    static HEADER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\Ax-anthropic-billing-header: cc_version=[A-Za-z0-9._()-]+; cc_entrypoint=[A-Za-z0-9_-]+;(?: cch=[0-9a-f]+;)?\z").unwrap()
    });
    HEADER.is_match(s)
}

/// JSON numbers have no '+' or leading zero. Add detector context without changing
/// the value on the wire when it does not match.
pub fn numeric_text(field: &str, value: &str) -> (&'static str, String) {
    let prefix = match field.to_lowercase().as_str() {
        "kpp" | "кпп" => "КПП ",
        "bik" | "бик" => "БИК ",
        "phone" | "телефон" => "Телефон ",
        "passport" | "паспорт" => "Паспорт ",
        _ => "",
    };
    let plus = value.len() == 11
        && value.starts_with('7')
        && (prefix == "Телефон " || value.starts_with("79"));
    (
        prefix,
        format!("{prefix}{}{value}", if plus { "+" } else { "" }),
    )
}

#[cfg(feature = "python")]
#[path = "gateway_py.rs"]
mod bridge;
#[cfg(feature = "python")]
pub use bridge::register;
#[cfg(feature = "python")]
pub(crate) use bridge::{agent_call, agent_model_names, agent_sent, encode_json};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_media_and_signed_content() {
        let payload = ("Q".repeat(64) + "\r\n").repeat(64);
        assert!(hold_string(&payload, false));
        assert!(!hold_string(&payload, true));
        assert!(!hold_string(&payload[1..], false));
        assert!(hold_string(
            "test DATA:image/svg+xml;charset=UTF-8;base64,A",
            true
        ));
    }

    #[test]
    fn structural_values() {
        let header = "x-anthropic-billing-header: cc_version=1.2; cc_entrypoint=cli; cch=fc;";
        assert!(attribution(header));
        assert!(!attribution(&format!("{header}\n")));
        assert_eq!(
            numeric_text("ТЕЛЕФОН", "70000000000").1,
            "Телефон +70000000000"
        );
        assert_eq!(numeric_text("num", "70000000000").1, "70000000000");
    }
}
