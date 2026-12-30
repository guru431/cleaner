"""Настройки запуска из cleaner.toml. Всё остальное хранится в базе и меняется в интерфейсе."""
from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass
from pathlib import Path

from cleaner.native import rust


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 5464
    tls_cert: str = ""
    tls_key: str = ""
    data_dir: Path = Path("data")
    models_dir: Path = Path("models")         # модели слоя 4 и Docling (раздел 15); на сервере /opt/cleaner/models
    max_text_chars: int = 500_000
    max_file_mb: int = 50                     # предел загружаемого файла (FR-2.2)
    utc_offset_hours: int = 3

    @property
    def db_path(self) -> Path:
        return self.data_dir / "cleaner.db"


def load(path: Path) -> Config:
    text = path.read_text(encoding="utf-8")
    if rust is not None:
        host, port, cert, key, data, models, chars, mb, offset = rust.load_config(text)
        return Config(host, port, cert, key, Path(data), Path(models), chars, mb, offset)
    raw = tomllib.loads(text)
    sections = {
        "server": {"host": str, "port": int, "tls_cert": str, "tls_key": str},
        "paths": {"data_dir": str, "models_dir": str},
        "limits": {"max_text_chars": int, "max_file_mb": int},
        "ui": {"utc_offset_hours": int},
    }
    for name, section in raw.items():
        if name not in sections or not isinstance(section, dict):
            raise ValueError(f"Недопустимый раздел cleaner.toml [{name}]")
        for key, value in section.items():
            if type(value) is not sections[name].get(key):
                raise ValueError(f"Недопустимый параметр cleaner.toml {name}.{key}")
    server, paths, limits, ui = (raw.get(name, {}) for name in ("server", "paths", "limits", "ui"))
    defaults = Config()
    config = Config(
        host=str(server.get("host", defaults.host)),
        port=int(server.get("port", defaults.port)),
        tls_cert=str(server.get("tls_cert", "")),
        tls_key=str(server.get("tls_key", "")),
        data_dir=Path(paths.get("data_dir", defaults.data_dir)),
        models_dir=Path(paths.get("models_dir", defaults.models_dir)),
        max_text_chars=int(limits.get("max_text_chars", defaults.max_text_chars)),
        max_file_mb=int(limits.get("max_file_mb", defaults.max_file_mb)),
        utc_offset_hours=int(ui.get("utc_offset_hours", defaults.utc_offset_hours)),
    )
    if not 1 <= config.port <= 65535 or min(config.max_file_mb, config.max_text_chars) <= 0:
        raise ValueError("Недопустимый порт или ограничение размера в cleaner.toml")
    if not -24 < config.utc_offset_hours < 24:
        raise ValueError("Недопустимое смещение времени в cleaner.toml")
    return config


def check_transport(config: Config) -> None:
    """SEC-8: один адрес привязки, TLS обязателен вне петлевого адреса."""
    if rust is not None:
        rust.check_transport(config.host, bool(config.tls_cert and config.tls_key))
        return
    if config.host == "localhost":
        return
    try:
        address = ipaddress.ip_address(config.host)
    except ValueError:
        raise ValueError("укажите IP-адрес одного интерфейса или localhost") from None
    address = getattr(address, "ipv4_mapped", None) or address
    if int(address) == 0:
        raise ValueError("привязка ко всем интерфейсам запрещена")
    if not address.is_loopback and not (config.tls_cert and config.tls_key):
        raise ValueError(f"адрес {config.host} не петлевой: нужны tls_cert и tls_key")
