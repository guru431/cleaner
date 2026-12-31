"""Настройки запуска из cleaner.toml. Всё остальное хранится в базе и меняется в интерфейсе."""
from __future__ import annotations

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
    host, port, cert, key, data, models, chars, mb, offset = rust.load_config(text)
    return Config(host, port, cert, key, Path(data), Path(models), chars, mb, offset)


def check_transport(config: Config) -> None:
    """SEC-8: один адрес привязки, TLS обязателен вне петлевого адреса."""
    rust.check_transport(config.host, bool(config.tls_cert and config.tls_key))
    return
