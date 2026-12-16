# Cleaner screenshots · Скриншоты Cleaner

[English overview](../../README.md) · [Русское описание](../../README.ru.md) · [Reproduce](#reproduce) · [Повторная съёмка](#повторная-съёмка)

These browser captures show the English interface in dark mode. The people, contact details, print schedule, configuration, networks and replies are fictional. Open any screen below at full resolution.

На снимках английский интерфейс в тёмной теме. Имена, контакты, график печати, конфигурация, сети и ответы вымышлены. По ссылкам открываются полноразмерные снимки.

## Gallery · Галерея

| Screen / Экран | What to look for / На что обратить внимание |
| --- | --- |
| [Conversation / Переписка](conversation.png) | The four labels in the pickup note and their restored values / Четыре метки в записке для курьера и восстановленные значения |
| [Review / Проверка](review.png) | The highlighted email address and the rule that matched it / Выделенная почта и объяснение замены |
| [Replacement table / Таблица замен](replacements.png) | Links from a name and address to rows in the schedule / Ссылки от имени и почты к строкам графика |
| [Files / Файлы](advanced.png) | A CSV schedule converted into a sanitized Markdown table / График в CSV после очистки и преобразования в таблицу Markdown |
| [Request preview / Проверка запроса](send.png) | System instructions and selected messages before sending / Системная инструкция и выбранные сообщения перед отправкой |
| [.env](config.png) | Labels for comments, words and numbers / Метки вместо комментариев, строк и чисел |
| [Agent log / Журнал агента](agent-ledger.png) | The request and reply as seen by each side / Запрос и ответ со стороны агента и провайдера |
| [Type policies / Политики типов](policies.png) | Masking and restoration options for each data type / Настройка маскирования и восстановления по типам данных |
| [Network access / Сетевой доступ](networks.png) | Allowed and excluded ranges in an example profile / Разрешённые и исключённые сети в демонстрационном профиле |

## Tablet and phone · Планшет и телефон

On a tablet both versions fit side by side. On a phone, switch between the original and the sanitized text. The chat stacks the restored reply and the model’s version vertically.

На планшете обе версии видны рядом. На телефоне при проверке можно переключаться между оригиналом и очищенным текстом. В чате восстановленный ответ и ответ модели расположены друг под другом.

<p align="center">
  <a href="review-tablet.png"><img src="review-tablet.png" alt="Side-by-side review on a tablet / Две панели на планшете" width="344"></a>
  &nbsp;
  <a href="review-mobile.png"><img src="review-mobile.png" alt="Sanitized text on a phone / Очищенный текст на телефоне" width="212"></a>
  &nbsp;
  <a href="conversation-mobile.png"><img src="conversation-mobile.png" alt="Restored reply on a phone / Восстановленный ответ на телефоне" width="212"></a>
</p>

| Viewport / Окно | CSS pixels / Размер | PNG at 2× / Размер PNG |
| --- | --- | --- |
| Desktop / Компьютер | 1440 × 1000 | 2880 × 2000 |
| Tablet / Планшет | 768 × 1024 | 1536 × 2048 |
| Phone / Телефон | 390 × 844 | 780 × 1688 |

[Capture settings / Параметры съёмки](manifest.json) · [Script / Скрипт](../../scripts/capture_screenshots.py)

## Reproduce

Start with the [development dependencies](../../README.md#local-installation). Add Playwright and Chromium, then run these commands from the repository root. No Cleaner initialization, model downloads or provider credentials are needed for the screenshots.

```powershell
.\.venv\Scripts\python.exe -m pip install playwright
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe scripts\capture_screenshots.py
```

On Linux use `.venv/bin/python` and `scripts/capture_screenshots.py`. To use an installed Chromium or Edge, set `CLEANER_TEST_CHROMIUM` to its executable and skip the browser download. Pass `--output .tmp/screenshots` to preview a new set without replacing the gallery.

The script runs the FastAPI app against an in-memory SQLite database. It uses real rules and dictionaries, test substitutes for model inference and a loopback provider for the agent exchange. Browser requests are restricted to the test app. Desktop captures use the larger text and UI settings. Touch input is emulated on the tablet and phone. Build dates, generated IDs and request timings may vary.

## Повторная съёмка

Установите [зависимости разработки](../../README.ru.md#локальная-установка). Для снимков не нужно инициализировать Cleaner, загружать модели или настраивать ключи провайдеров. Добавьте Playwright и Chromium, затем запустите скрипт из корня репозитория.

```powershell
.\.venv\Scripts\python.exe -m pip install playwright
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe scripts\capture_screenshots.py
```

На Linux используйте `.venv/bin/python` и `scripts/capture_screenshots.py`. Если Chromium или Edge уже установлен, укажите путь к исполняемому файлу в `CLEANER_TEST_CHROMIUM` и пропустите загрузку браузера. Параметр `--output .tmp/screenshots` позволяет проверить новую серию, сохранив текущую галерею.

Скрипт запускает приложение FastAPI с базой SQLite в памяти. Для очистки работают штатные правила и словари. Вместо моделей используются тестовые заглушки, а запрос агента проходит через шлюз Cleaner к локальному тестовому провайдеру. Запросы браузера ограничены тестовым приложением. На компьютере включены крупный текст и увеличенный интерфейс. Для планшета и телефона включена эмуляция касаний. Дата сборки, идентификаторы и время выполнения запросов могут отличаться.
