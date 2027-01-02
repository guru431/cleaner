"""Обход тела запроса Anthropic Messages (спецификация 2026-10-28, разделы 8.3 и 9.1): тело раскладывается на блоки —
единицы журнала отправленного. Каждый блок — текст (очищается), непрозрачный (уходит как есть), изображение или файл
(удерживается, 7.4) или незнакомый (очищается весь, кроме служебных ключей). Служебные строки — для проверки утечек."""
from __future__ import annotations

import re
from collections.abc import Iterator

from cleaner.native import rust
from cleaner.core.agent import ledger

Path = tuple[str | int, ...]
# Рассуждения модели и блоки инструментов, которые исполняет провайдер, — как пришли (7.2.3).
OPAQUE = frozenset({"thinking", "redacted_thinking", "server_tool_use", "web_search_tool_result"})
MEDIA = frozenset({"image", "document", "file"})


Unit = rust.Unit
bare = rust.agent_bare
is_media = rust.agent_is_media


# Изображение и файл на любой глубине (8.3, FR-8.8): части медиа всех трёх протоколов, строка data: с base64 и длинная
# строка целиком из знаков base64. Подписи и шифротекст рассуждений — тоже base64, но их трогать нельзя.
_MEDIA_PARTS = MEDIA | frozenset({"input_image", "input_file", "input_audio", "image_url", "computer_screenshot"})
_DATA_URL = re.compile(r"data:[\w.+-]+/[\w.+-]+(?:;[\w.+-]+=[^;,]*)*;base64,", re.IGNORECASE)
_BASE64 = re.compile(r"[A-Za-z0-9+/_=\r\n-]{4096,}")
_SIGNED = ("signature", "encrypted_content")


def hold_media(node: object, text_type: str = "text") -> tuple[object, bool]:
    """Узел, в котором изображения и файлы на любой глубине заменены пометкой удержания (7.4): часть медиа — частью
    text_type с пометкой, строка data: или base64 — самой пометкой. Второе — было ли что заменить; без замен узел тот же."""
    return rust.agent_hold_media(node, text_type, ledger.placeholder(ledger.REASONS["media"]))


_kind = rust.agent_part
text_block = rust.agent_text_block


PROTOCOL = rust.AgentProtocol("anthropic", rust.AnthropicStream, ledger.REASONS["media"])
anthropic_units = PROTOCOL.units
first_user = PROTOCOL.first_user
structural = PROTOCOL.structural
contains_media = PROTOCOL.contains_media
sanitize_unit = PROTOCOL.sanitize_unit
is_model_block = PROTOCOL.is_model_block
placeholder = PROTOCOL.placeholder
add_instruction = PROTOCOL.add_instruction
rebuild = PROTOCOL.rebuild


def strings_of(value: object, *, keys: bool = True) -> Iterator[str]:
    yield from rust.agent_strings(value, keys)
    return


_SCHEMA_TYPES = ("string", "number", "integer", "boolean", "object", "array", "null")


def parameter_strings(node: object, path: Path = (), *, data: bool = False) -> Iterator[str]:
    """Only protocol-defined schema roots get the JSON Schema exceptions."""
    yield from rust.agent_parameters(node, path, data)


def checked_strings(kind: str, node: object, *, schema: bool = False, names: bool = False) -> Iterator[str]:
    """Строки нового узла для проверки утечек. У описания инструмента — без имён обязательных свойств (required) и типов
    схемы: шлюз их, как и сами имена свойств, не очищает, а совпадение имени свойства с найденной сущностью (учётная
    запись «name» из примера пути «/Users/name/» в описании bash у OpenCode) отказывало бы каждому запросу агента.
    Остальные служебные значения схемы (format, $ref, $schema) уходят как есть и проверяются."""
    yield from rust.agent_checked_strings(kind, node, schema, names)
    return


strings = rust.agent_clean_strings
_fields = rust.agent_unit_fields


def extra_paths(unit: Unit, protocol: str = "anthropic") -> list[Path]:
    """Пути незнакомых полей блока известного вида (относительно блока) — для квитанции: ключи вне известных полей,
    у вызова Chat Completions — и в function, содержимое результата инструмента не строкой и не списком."""
    return rust.agent_extra_paths(protocol, unit.kind, unit.node)


# Отпечаток аргументов строится по объекту, даже если агент заново собрал строку JSON.
parsed_arguments = rust.agent_parsed
