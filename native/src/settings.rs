//! Schema of cleaner.toml, shared by the standalone CLI and the Python host.
use std::net::IpAddr;

pub struct Settings {
    pub host: String,
    pub port: i64,
    pub tls_cert: String,
    pub tls_key: String,
    pub data_dir: String,
    pub models_dir: String,
    pub max_text_chars: i64,
    pub max_file_mb: i64,
    pub utc_offset_hours: i64,
}

pub fn parse(input: &str) -> Result<Settings, String> {
    let mut result = Settings {
        host: "127.0.0.1".into(),
        port: 5464,
        tls_cert: String::new(),
        tls_key: String::new(),
        data_dir: "data".into(),
        models_dir: "models".into(),
        max_text_chars: 500_000,
        max_file_mb: 50,
        utc_offset_hours: 3,
    };
    let raw: toml::Table = toml::from_str(input).map_err(|_| "Недопустимый формат cleaner.toml")?;
    use toml::Value::{Integer, String as Str, Table};
    for (name, section) in raw {
        let section = match section {
            Table(t) if matches!(name.as_str(), "server" | "paths" | "limits" | "ui") => t,
            _ => return Err(format!("Недопустимый раздел cleaner.toml [{name}]")),
        };
        for (key, value) in section {
            match (name.as_str(), key.as_str(), value) {
                ("server", "host", Str(s)) => result.host = s,
                ("server", "port", Integer(i)) => result.port = i,
                ("server", "tls_cert", Str(s)) => result.tls_cert = s,
                ("server", "tls_key", Str(s)) => result.tls_key = s,
                ("paths", "data_dir", Str(s)) => result.data_dir = s,
                ("paths", "models_dir", Str(s)) => result.models_dir = s,
                ("limits", "max_text_chars", Integer(i)) => result.max_text_chars = i,
                ("limits", "max_file_mb", Integer(i)) => result.max_file_mb = i,
                ("ui", "utc_offset_hours", Integer(i)) => result.utc_offset_hours = i,
                _ => return Err(format!("Недопустимый параметр cleaner.toml {name}.{key}")),
            }
        }
    }
    if !(1..=65535).contains(&result.port) || result.max_file_mb <= 0 || result.max_text_chars <= 0
    {
        return Err("Недопустимый порт или ограничение размера в cleaner.toml".into());
    }
    if !(-23..=23).contains(&result.utc_offset_hours) {
        return Err("Недопустимое смещение времени в cleaner.toml".into());
    }
    Ok(result)
}

pub fn check_transport(host: &str, tls: bool) -> Result<(), String> {
    if host == "localhost" {
        return Ok(());
    }
    let address = host
        .parse::<IpAddr>()
        .map_err(|_| "укажите IP-адрес одного интерфейса или localhost")?
        .to_canonical();
    if address.is_unspecified() {
        return Err("привязка ко всем интерфейсам запрещена".into());
    }
    if !address.is_loopback() && !tls {
        return Err(format!(
            "адрес {host} не петлевой: нужны tls_cert и tls_key"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_and_transport() {
        let c = parse("[paths]\nmodels_dir='тест'\n[limits]\nmax_file_mb=7").unwrap();
        assert_eq!(
            (c.host.as_str(), c.models_dir.as_str(), c.max_file_mb),
            ("127.0.0.1", "тест", 7)
        );
        for s in [
            "[ui]\nutc_offset_hours=24",
            "[paths]\nextra='test'",
            "[server]\nport=true",
            "[wrong]",
        ] {
            assert!(parse(s).is_err());
        }
        assert!(check_transport("::ffff:127.0.0.1", false).is_ok());
        assert!(check_transport("::ffff:0.0.0.0", true).is_err());
        assert!(check_transport("192.0.2.1", false).is_err());
    }
}
