# Разработка Cleaner

## Проверки

Соберите [ядро Rust](rust.md) перед тестами и проверьте автономную программу проверки моделей.
После правки исходников Rust, списка моделей или зависимостей Cargo пересоберите расширение.

Запускайте [точечный, быстрый и полный наборы](../CLAUDE.md#tests) из корня после [локальной установки](../README.ru.md#локальная-установка).
Команды ниже даны для Windows. На Linux замените `.venv/Scripts/python.exe` на `.venv/bin/python`.

[pytest.ini](../pytest.ini) задаёт четыре процесса, `--dist=loadfile` и таймаут по умолчанию 30 с на тест.
При потере процесса прогон сразу падает. Оставляйте `--max-worker-restart=0`, иначе планировщик xdist может зависнуть.
Быстрый набор должен уложиться в 60 с на обеих системах. Для диагностики добавьте `--durations=10`.
Тест дольше секунды ускорьте или перенесите в `integration`. Там же проверяйте модели, разбор документов и сеть.
Полный набор включает `integration` и выполняется последовательно. Тесты `manual` запускайте отдельно.

| Область изменений | Что проверить |
| --- | --- |
| Ядро, восстановление и шлюз агентов | После быстрого набора выполните соответствующие [замеры](#замеры). Самопроверка на вымышленных значениях без базы — `.venv/Scripts/python.exe -m cleaner verify`. |
| Studio | [Команды для API, ключа `client` и тестового сервера](studio-api.md#проверки). Для сквозного теста с провайдером-заглушкой нужен режим `--client`. |
| Веб-интерфейс | `.venv/Scripts/python.exe -m pytest -n 0 tests/test_browser_review.py -m integration` проверяет интерфейс на тестовой базе с заглушкой облака. См. [подготовку браузера](#браузер-и-снимки). |
| Зависимости и модели | Проверьте [версии, хеши и обе модели NER](#зависимости). Для тестов NER и Docling веса берутся из `models/` либо каталога `CLEANER_MODELS_DIR`. |
| Локальная модель | Быстрые тесты подменяют модель. Для проверки через настоящий шлюз см. [слой 5](#слой-5). |
| Установка, сеть и откат | `.venv/Scripts/python.exe -m pytest tests/test_deploy.py` и [сверка с внешним экраном](deployment.md#проверки-локального-периметра). Отдельно проверяйте [установку и откат на одноразовой Ubuntu](deployment.md#проверка-установки-на-одноразовой-машине). |
| Ключи и резервные копии | [Репетиция восстановления](deployment.md#репетиция-восстановления) проверяет выгрузку ключа, копию, миграцию и доступ к чату на вымышленных данных. |

### Автоматические ограничения

- [Фикстура `_loopback_only`](../tests/conftest.py) блокирует внешние соединения и DNS в быстрых тестах. Для времени используйте фикстуру `clock`.
- [Тесты импортов](../tests/test_imports.py) проверяют синтаксис Python 3.12, отложенную загрузку тяжёлых библиотек, сетевые импорты и сборку исходящих запросов только в [конвейере](../cleaner/core/pipeline.py).
- [Тесты шаблонов](../tests/test_web_pages.py) запрещают встроенные стили и скрипты. [Тесты переводов](../tests/test_web_locale.py) сверяют строки шаблонов, ошибки и поля подстановки с [английскими словарями JSON](../cleaner/web/locales/).
- [Тест событий интерфейса](../tests/test_web_js.py) требует Node.js в `PATH`. Без него локальный запуск пропускает тест, а при `CI=true` тест завершается ошибкой.
- [GitHub Actions](../.github/workflows/fast.yml) проверяет изменения при push и в PR на Windows и Linux. Установка сверяет хеши, быстрый набор ограничен 60 секундами, неизвестные маркеры pytest запрещены.
- [Тесты установки](../tests/test_deploy.py) читают команду `pip install` в английском README и разделы [инструкции установки](deployment.md), в том числе исполняют команды ротации на временных файлах. При переносе команд обновляйте эти проверки вместе с текстом.

Собственных Git-хуков проект не устанавливает. Для уже подготовленных к коммиту изменений используйте `git diff --cached --check`.

### Браузер и снимки

Установите [Playwright и Chromium](screenshots/README.md#повторная-съёмка). Если браузер уже есть, задайте путь к нему
в `CLEANER_TEST_CHROMIUM`. Без Playwright pytest пропускает браузерные проверки. Полный набор также проверяет
[вход через Studio](../tests/test_studio_login.py) и [управление сетевым доступом](../tests/test_network_access.py).

Чтобы обновить галерею README, меняйте [сценарий съёмки](../scripts/capture_screenshots.py).
Он создаёт PNG и [manifest.json](screenshots/manifest.json) вместе. Параметр `--output .tmp/screenshots` оставит текущую галерею на месте.

### Временные файлы Windows

Когда рабочая копия находится на другом локальном диске, а Python выбрал системный диск для
временных файлов, [сборщик расширения](../native/build.py) и [pytest](../tests/conftest.py) используют
`.tmp` в корне проекта. Настройка действует на время запуска и передаётся дочерним процессам,
включая Cargo и xdist. Если временный каталог уже на другом диске, обе команды сохраняют выбор.
Для каждого прогона pytest создаёт отдельный каталог с номером. Не задавайте общий `--basetemp`
для параллельных запусков, pytest очищает его перед работой.

Перед полным прогоном проверьте свободное место через `Get-PSDrive -PSProvider FileSystem`.
Для прямого вызова Cargo и других команд вне сборщика и pytest можно направить временные файлы на диск проекта
в отдельной сессии PowerShell.

```powershell
$env:TEMP = (New-Item -ItemType Directory -Force -Path .tmp).FullName
$env:TMP = $env:TEMP
$env:TMPDIR = $env:TEMP
```

## Замеры

Запускайте по одному на свободной машине. Ключ `-n 0` отключает параллельный запуск даже для одного файла.
В полном наборе [pytest](../tests/conftest.py) сначала выполняет замеры шлюза и длинного ввода.
Так время обхода объектов ранее загруженных моделей сборщиком мусора не попадает в эти замеры.

| Когда запускать | Команда |
| --- | --- |
| После правок слоёв 1–3 или восстановления | `.venv/Scripts/python.exe -m pytest -n 0 tests/test_long_input.py -m integration` |
| После правок шлюза агентов | `.venv/Scripts/python.exe -m pytest -n 0 tests/test_gateway_speed.py -m integration -rP` |
| Вручную для скорости NER и Docling со штатными весами | `.venv/Scripts/python.exe -m pytest -n 0 tests/test_speed_stage2.py -m manual -s` |

В выводе `-rP` или `-s` видны загрузка процессора, прошедшее время и процессорное время теста.
При конкуренции за ядра повторите замер на той же машине при свободных ядрах.
Если прямой запрос оказался медленнее запроса через шлюз, прогон не сохраняет эту разницу.
Отрицательные и нулевые значения в истории Rust заменяются первым успешным замером.
Сохраняйте абсолютные пороги и историю сравнения шлюза в `data/gateway-speed.json` вне Git.
Для сравнения используются записи `rust:<имя машины>:<сценарий>`. При синхронизации файла замеры каждой машины
сохраняют свой ключ. Прежние записи без имени машины сохраняются как история. Первый успешный замер на данной
машине после проверки абсолютного порога задаёт исходное значение, если для этого сценария ещё нет её записи Rust.
Для оценки полноты и точности на независимом наборе используйте [`eval` и критерии QA-3 и QA-6](quality-control.md).

## Слой 5

Для ручной проверки нужны `CLEANER_MASTER_KEY` от тестовой базы и `CLEANER_GATEWAY_KEY` в окружении процесса.
[Тест](../tests/test_llm_integration.py) открывает `data/cleaner.db` только для чтения, без миграций.
Для отдельной копии задайте `CLEANER_TEST_DB`. Проверьте адрес и модель в настройках базы перед запуском.
На локальный шлюз отправляются вымышленные примеры.

```powershell
.venv/Scripts/python.exe -m pytest -n 0 tests/test_llm_integration.py -m manual
```

## Зависимости

Правьте [requirements.in](../requirements.in) и [requirements-dev.in](../requirements-dev.in). Последний ограничивает версии через `-c requirements.txt`.
При установке указывайте оба файла своей платформы с `--require-hashes`. Один список разработки не устанавливает зависимости приложения, в том числе FastAPI.

Для пересборки нужен `uv` в окружении разработки. Сначала обновите Windows-файлы для CPython 3.14.
Параметры `uv pip compile` записаны в заголовках [основного](../requirements.txt) и [тестового](../requirements-dev.txt) файлов.
Затем [deploy/lock_linux.py](../deploy/lock_linux.py) выбирает из них версии и SHA-256 для Linux x86-64 с CPython 3.12. Генераторам нужен доступ к индексам пакетов.

```powershell
$options = @('--generate-hashes', '--python', '.venv/Scripts/python.exe',
             '--index', 'https://pypi.org/simple', '--index-strategy', 'unsafe-best-match',
             '--exclude-newer', '14 days', '--exclude-newer-package', 'torch=false', '--exclude-newer-package', 'torchvision=false',
             '--exclude-newer-package', 'certifi=false', '--cache-dir', '.cache/uv')
.venv/Scripts/python.exe -m uv pip compile requirements.in --emit-index-url @options -o requirements.txt
.venv/Scripts/python.exe -m uv pip compile requirements-dev.in @options -o requirements-dev.txt
.venv/Scripts/python.exe deploy/lock_linux.py requirements.in requirements-linux.txt requirements.txt
.venv/Scripts/python.exe deploy/lock_linux.py requirements-dev.in requirements-dev-linux.txt requirements-dev.txt requirements.txt
```

Указывайте `--emit-index-url` только для основного файла. Повторный `--index-url` в `requirements-dev.txt` сбрасывает у pip индекс CPU-сборок PyTorch при совместной установке.

Карантин версий составляет 14 дней. Для Linux скрипт сверяет дату той же версии torch на PyPI.
По решению владельца `certifi` исключён из карантина на обеих платформах, чтобы отзыв доверия к корневым сертификатам применялся сразу.
Используйте torch и torchvision для CPU. Модели загружаются отдельно.

В [model-specs.json](../cleaner/data/model-specs.json) зафиксированы ревизии источников и SHA-256 списков файлов. Проверяйте поставку командой `.venv/Scripts/python.exe -m cleaner models verify`. При обновлении модели сверяйте список файлов и хеши с источником. Для Docling сохранена совместимость с прежним набором, включавшим ONNX. Новая установка получает только раскладку страниц и таблиц.

После обновления запустите `.venv/Scripts/python.exe -m pytest tests/test_lock_linux.py tests/test_deploy.py`.
Установите обновлённые версии на обеих платформах и проверьте загрузку и вывод обеих моделей NER.

```powershell
.venv/Scripts/python.exe -m pytest -n 0 tests/test_ner_integration.py -m integration
```

На CPython 3.14 GLiNER импортирует DeBERTa V2 из Transformers. Не подавляйте `FutureWarning` от декоратора `torch.jit.script` при обновлении зависимостей.
