# Cleaner

Локальная очистка чувствительных данных перед обращением к облачным LLM.
Требования — [TZ.md](TZ.md), устройство — [архитектура](docs/architecture.md).
Установка — [docs/deployment.md](docs/deployment.md), публикация — [docs/publication.md](docs/publication.md),
контроль качества (эталон, `eval`, базовые замеры) — [docs/quality-control.md](docs/quality-control.md).

## Tests

Studio API: [docs/studio-api.md](docs/studio-api.md), `cleaner/integration.py`.
Точечная проверка: `.venv/Scripts/python.exe -m pytest -n 0 tests/test_integration_api.py tests/test_web_api.py`.
Ключ `client` (Studio присылает адрес провайдера в запросе): `.venv/Scripts/python.exe -m pytest -n 0 tests/test_client_key.py tests/test_agent_client.py tests/test_agent_client_restore.py tests/test_client_visibility.py tests/test_egress_pinned.py`;
сквозной сервер для Studio — `tests/studio_server.py --client`, проверка — `-m integration tests/test_studio_server.py`.

```yaml
tests:
  interpreter: .venv/Scripts/python.exe
  targeted: .venv/Scripts/python.exe -m pytest tests/<файл>.py
  fast: .venv/Scripts/python.exe -m pytest
  full: .venv/Scripts/python.exe -m pytest -n 0 -m "not manual"
```

На Windows перед полным прогоном проверьте свободное место через `Get-PSDrive -PSProvider FileSystem`.
Если системный диск заполнен, откройте отдельную сессию PowerShell в корне проекта.
Команды ниже меняют каталог временных файлов только для этой сессии и её дочерних процессов.

```powershell
$env:TEMP = (New-Item -ItemType Directory -Force -Path .tmp).FullName
$env:TMP = $env:TEMP
```

На Linux интерпретатор — `.venv/bin/python`. В тестах только вымышленные данные.
Быстрый набор идёт в четырёх рабочих процессах pytest-xdist (`--dist=loadfile`), бюджет — 60 с,
таймаут теста — 30 с. Аварийное завершение рабочего процесса сразу проваливает прогон,
без перезапуска: восстановление планировщика xdist может зависнуть. Полный набор и замеры времени — с `-n 0`.
После правки слоёв 1–3 и восстановления: `.venv/Scripts/python.exe -m pytest -n 0 tests/test_long_input.py -m integration`.
После правки шлюза агентов: `.venv/Scripts/python.exe -m pytest -n 0 tests/test_gateway_speed.py -m integration -rP`.
Для проверки скорости со штатными весами используйте `.venv/Scripts/python.exe -m pytest -n 0 tests/test_speed_stage2.py -m manual -s`.
Запускайте замеры по одному. В выводе `-rP` или `-s` видны загрузка процессора, реальное время и процессорное время теста.
При конкуренции за процессор повторите замер на той же машине при свободных ядрах, сохранив абсолютные пороги и историю сравнения.
Ручная проверка слоя 5 читает настройки из базы только для чтения. Для отдельной копии задайте `CLEANER_TEST_DB`.
Проверки соседнего серверного периметра включаются явно переменными `CLEANER_SERVER_GUARD`,
`CLEANER_PERIMETER_CONFIG` и `CLEANER_HOST_PROFILE`; пути и сети в Git не записываются.

## Разработка

Команды запуска — в [README.md](README.md). Без `--config` и `CLEANER_CONFIG` служба
слушает 127.0.0.1; данные — `data/`, скачанные модели — `models/`, оба каталога вне Git.
Внешний интерфейс требует TLS. Главный ключ и `CLEANER_GATEWAY_KEY` передаются окружением;
в базе настроек сохраняются адрес и модель локального шлюза, значения ключей туда не копируются.

Слой 5, проверка риска и распознавание сканов обращаются к локальному шлюзу.
Для OCR доступны служба `ocr-ru` или модель зрения, например `tencent/HunyuanOCR`,
на маршруте `/pages/ocr`. Адрес, модель и способ входа облачного подключения задаются в интерфейсе.
Готовые настройки клиентов шлюза агентов показываются на странице выпущенного ключа.
Запись настоящих профилей агентов — только `scripts/agent_capture.py --headers-only`:
тела могут содержать память и личные данные. Синтетические примеры — в `tests/fixtures/agents/`.

## Зависимости

Версии закреплены с хэшами. Для обновления используйте `uv pip compile` с
`--generate-hashes --exclude-newer "14 days"`, сначала `requirements.in`, затем
`requirements-dev.in`; исключения возраста для torch и certifi — в исходных замках.
Серверные замки после Windows-замков собирает `deploy/lock_linux.py`:

```bash
python deploy/lock_linux.py requirements.in requirements-linux.txt requirements.txt
python deploy/lock_linux.py requirements-dev.in requirements-dev-linux.txt requirements-dev.txt requirements.txt
```

Серверные зависимости используют CPU-сборку torch. Модели скачиваются отдельно;
содержимое моделей, база, сертификаты и настоящие тексты не включаются в публикацию.

## Приватность и установка

В публичный Git не входят реальные профили хостов, рабочие планы, журналы и прежние
эксплуатационные инструкции. Они остаются локальными игнорируемыми файлами; `export-ignore`
дополнительно исключает их из архивов. Основная ветка и GitHub имеют общую очищенную историю.
Копии исходных инструкций остаются локально в `docs/private/`.
В публичных требованиях и спецификациях имена узлов и адреса заменены вымышленными примерами.
Профиль хоста задаёт адрес, сети клиентов, внутренние сети и шлюз; `CLIENTS` должны входить в `INTERNAL`.
Установщик сохраняет профиль в `/etc/cleaner/host.env`, откуда его читают экран и проверка.
При обновлении существующие настройки, ключи, сертификат и база сохраняются.
Смена сертификата — только явным `CLEANER_REISSUE_CERT=1`; отпечаток не записывается в документы.


После обновления замков проверяйте загрузку и вывод обеих моделей NER на Linux CPython 3.12 и Windows
CPython 3.14 командой `.venv/Scripts/python.exe -m pytest -n 0 tests/test_ner_integration.py -m integration`.
На Linux используйте .venv/bin/python. На 3.14 импорт GLiNER загружает DeBERTa V2 из Transformers,
где декоратор torch.jit.script вызывает FutureWarning. Не подавляйте его при обновлении зависимостей.

Браузерная проверка с синтетической БД и заглушкой облака требует Playwright и Chromium.
Команда `.venv/Scripts/python.exe -m pytest -n 0 tests/test_browser_review.py -m integration`.
При необходимости задайте путь к установленному Chromium в `CLEANER_TEST_CHROMIUM`.
