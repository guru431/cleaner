@AGENTS.md

## Tests

Команды проекта для Claude Code запускаются из корня. В `targeted` подставьте имя файла.
[Проверки по компонентам](docs/development.md#проверки) выбирайте по изменённому коду.

```yaml
tests:
  interpreter: .venv/Scripts/python.exe
  targeted: .venv/Scripts/python.exe -m pytest tests/<файл>.py
  fast: .venv/Scripts/python.exe -m pytest
  full: .venv/Scripts/python.exe -m pytest -n 0 -m "not manual"
  rust: cargo test --release --locked --manifest-path native/Cargo.toml
```

Для [режима Rust](docs/rust.md) сначала выполните `.venv/Scripts/python.exe native/build.py`,
затем задайте `CLEANER_CORE=rust` для тех же команд targeted, fast, full и замеров.
