"""Восстановление потока ответа Anthropic для агента (спецификация 2026-10-28, раздел 10). Текст отдаётся по мере
прихода, без правила ссылок (терминал агента ссылок не загружает), секреты в нём — метками (FR-7.7). Аргументы вызова
инструмента копятся до конца блока и уходят одной дельтой, восстановленные точно (10.3): секреты — тоже. Рассуждения,
подписи, ping и незнакомые события — как пришли и сразу. Сам DeltaRestorer держит только неотданный хвост;
обработчики сохраняют исходные и восстановленные блоки для зашифрованного журнала. Их общий объём ограничен
egress: 32 МиБ ответа и 2 МиБ одной строки SSE, включая аргументы инструментов."""
from __future__ import annotations

from cleaner.core.agent import walk
from cleaner.native import rust
from cleaner.core.restore import (
    LinkContext, RestoreLimit, link_spans, open_ends,
    opener_tail, originals, pending_opener,
)

RESTORED_BYTES = 32 * 1024 * 1024
ARGUMENT_BYTES = 2 * 1024 * 1024
LINK_BYTES = 32 * 1024          # удержание незакрытой ссылки в тексте для браузера (ключ client), дальше — без восстановления


# Один бюджет на все части и варианты ответа. Аргументы инструментов
# восстанавливаются точно и не попадают в счётчики обычного текста.
RestorationBudget = rust.RestorationBudget


LINK_OPENERS = 64               # ссылок в удержанном тексте ключа client; больше — как прислала модель
PARSE_FACTOR = 128              # повторный разбор удержанного: не больше PARSE_FACTOR знаков на знак удержанного


# Шлюз браузера не восстанавливает метки внутри ссылки при любом разбиении потока.
# После переполнения буфера до конца ссылки отдаётся текст модели без восстановления.
DeltaRestorer = rust.DeltaRestorer


AnthropicStream = rust.AnthropicStream
anthropic_usage = walk.PROTOCOL.usage
named_sse = walk.PROTOCOL.sse
anthropic_error = walk.PROTOCOL.error_event
map_strings = rust.agent_map
