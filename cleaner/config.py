"""Настройки запуска из cleaner.toml. Всё остальное хранится в базе и меняется в интерфейсе."""
from cleaner.native import rust

Config = rust.Config
load = rust.load_config
check_transport = rust.check_transport
