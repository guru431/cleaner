"""Обход тела запроса Anthropic Messages (спецификация 2026-10-28, разделы 8.3 и 9.1): тело раскладывается на блоки —
единицы журнала отправленного. Каждый блок — текст (очищается), непрозрачный (уходит как есть), изображение или файл
(удерживается, 7.4) или незнакомый (очищается весь, кроме служебных ключей). Служебные строки — для проверки утечек."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from cleaner.native import rust
from cleaner.core.agent import ledger

Path = tuple[str | int, ...]
# Рассуждения модели и блоки инструментов, которые исполняет провайдер, — как пришли (7.2.3).
OPAQUE = frozenset({"thinking", "redacted_thinking", "server_tool_use", "web_search_tool_result"})
MEDIA = frozenset({"image", "document", "file"})
# Значения этих ключей схемы инструмента — не текст: тип, формат, ссылка, имена обязательных свойств, адрес схемы.
SCHEMA_KEYS = frozenset({"type", "format", "$ref", "required", "$schema"})
OTHER_KEYS = frozenset({"type", "id", "cache_control"})


@dataclass(frozen=True)
class Unit:
    path: Path                 # где блок в теле; у строкового содержимого — путь самой строки
    role: str                  # system | user | assistant | tools | params
    kind: str                  # text | reasoning | tool_result | tool_use | tool_def | opaque | media | other
    node: object               # блок без cache_control; строковое содержимое — блок text с этой строкой

    @property
    def keyed(self) -> bool:
        return self.kind == "other" and isinstance(self.path[-1], str)


def bare(block: object) -> object:
    return {key: value for key, value in block.items() if key != "cache_control"} if isinstance(block, dict) else block


def is_media(block: object) -> bool:
    if not isinstance(block, dict):
        return False
    source = block.get("source")
    kind = block.get("type")
    return (isinstance(kind, str) and kind in MEDIA) or (
        isinstance(source, dict) and source.get("type") in ("base64", "url")
    )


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


def _kind(block: object) -> str:
    if is_media(block):
        return "media"
    type_ = block.get("type") if isinstance(block, dict) else None
    if type_ == "text" and isinstance(block.get("text"), str):
        return "text"
    if type_ in ("tool_result", "tool_use"):
        return type_
    return "opaque" if isinstance(type_, str) and type_ in OPAQUE else "other"


def text_block(text: str) -> dict:
    return {"type": "text", "text": text}


def anthropic_units(body: dict) -> list[Unit]:
    return [Unit(*row) for row in rust.agent_units("anthropic", body)]


def first_user(body: dict) -> object:
    """Первое сообщение пользователя — для отпечатка разговора (6.3): блоками, без cache_control у каждого."""
    return rust.agent_first(body, False)


def strings_of(value: object, *, keys: bool = True) -> Iterator[str]:
    yield from rust.agent_strings(value, keys)
    return


def structural(body: dict) -> list[str]:
    """Служебные строки: модель, имена инструментов (в описаниях и в вызовах истории), параметры запроса. Уходят как
    есть — проверка утечек их видит (раздел 17, риск 3)."""
    return rust.agent_structural("anthropic", body)


SCHEMA_ROOTS = (("text", "format", "schema"), ("response_format", "json_schema", "schema"),
                ("output_config", "format", "schema"))
_SCHEMA_TYPES = ("string", "number", "integer", "boolean", "object", "array", "null")
_SCHEMA_MAPS = frozenset({"properties", "patternProperties", "definitions", "$defs", "dependentSchemas"})
_TOOL_FIELDS = frozenset({"name", "type", "description", "input_schema", "parameters", "function", "strict", "format", "cache_control"})
_SCHEMA_FIELDS = frozenset({
    "$id", "$schema", "$ref", "$anchor", "$comment", "$defs", "title", "description", "type", "format", "default",
    "examples", "enum", "const", "properties", "patternProperties", "definitions", "dependentSchemas", "required",
    "additionalProperties", "unevaluatedProperties", "propertyNames", "items", "prefixItems", "additionalItems",
    "contains", "minContains", "maxContains", "minItems", "maxItems", "uniqueItems", "minimum", "maximum",
    "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "pattern", "minProperties",
    "maxProperties", "dependentRequired", "allOf", "anyOf", "oneOf", "not", "if", "then", "else", "readOnly", "writeOnly",
})
_UNIT_FIELDS = {
    "text": frozenset({"type", "text", "cache_control"}),
    "tool_use": frozenset({"type", "id", "call_id", "status", "name", "input", "function", "arguments", "action"}),
    "tool_result": frozenset({"type", "id", "call_id", "tool_use_id", "tool_call_id", "status", "role", "content", "output", "is_error"}),
    "reasoning": frozenset({"type", "id", "status", "text", "summary", "content"}),
    "media": frozenset({"type", "text"}),     # withheld placeholders have a text envelope
}
_PARAM_FIELDS = _SCHEMA_FIELDS | _TOOL_FIELDS | frozenset({
    "schema", "json_schema", "metadata", "effort", "summary", "verbosity", "budget_tokens", "display", "enabled",
    "disable_parallel_tool_use", "include_usage", "edits", "trigger", "clear_at_least", "keep", "clear_tool_inputs",
    "exclude_tools", "cache_creation", "scope", "ttl", "value", "container", "skills", "version", "skill_id",
})


def parameter_strings(node: object, path: Path = (), *, data: bool = False) -> Iterator[str]:
    """Only protocol-defined schema roots get the JSON Schema exceptions."""
    if path in SCHEMA_ROOTS:
        yield from checked_strings("tool_def", node, schema=True)
    elif data or not isinstance(node, (dict, list)):
        yield from strings_of(node)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            yield from parameter_strings(item, (*path, index))
    else:
        for key, item in node.items():
            if key not in _PARAM_FIELDS:
                yield key
            yield from parameter_strings(item, (*path, key), data=key == "metadata")


def checked_strings(kind: str, node: object, *, schema: bool = False, names: bool = False) -> Iterator[str]:
    """Строки нового узла для проверки утечек. У описания инструмента — без имён обязательных свойств (required) и типов
    схемы: шлюз их, как и сами имена свойств, не очищает, а совпадение имени свойства с найденной сущностью (учётная
    запись «name» из примера пути «/Users/name/» в описании bash у OpenCode) отказывало бы каждому запросу агента.
    Остальные служебные значения схемы (format, $ref, $schema) уходят как есть и проверяются."""
    yield from rust.agent_checked_strings(kind, node, schema, names)
    return


_NUMBER_FIELDS = {
    "kpp": "КПП ", "кпп": "КПП ", "bik": "БИК ", "бик": "БИК ",
    "phone": "Телефон ", "телефон": "Телефон ", "passport": "Паспорт ", "паспорт": "Паспорт ",
}


def strings(value: object, clean: Callable[[str], str], skip: frozenset[str], field: str = "") -> object:
    """Все строки на любой глубине через clean; ключи не трогаются, значения ключей skip — тоже (кроме объектов: свойство
    схемы по имени «type» — схема, и её описание — текст)."""
    if isinstance(value, str):
        return clean(value)
    if type(value) in (int, float) and abs(value) >= 100_000_000:
        # A JSON number has no leading zeroes or '+'. Keep its type unless a detector replaces it.
        digits = str(int(value)) if isinstance(value, float) and value.is_integer() else str(value)
        prefix = _NUMBER_FIELDS.get(field.lower(), "")
        if len(digits) == 11 and digits.startswith("7") and (prefix == "Телефон " or digits.startswith("79")):
            digits = "+" + digits
        masked = clean(prefix + digits)
        if masked != prefix + digits:
            return masked.removeprefix(prefix)
        return value
    if isinstance(value, list):
        return [strings(item, clean, skip, field) for item in value]
    if isinstance(value, dict):
        return {
            key: item if key in skip and not isinstance(item, dict) else strings(item, clean, skip, key)
            for key, item in value.items()
        }
    return value


def _fields(kind: str, protocol: str, node: dict) -> set[str] | frozenset[str]:
    if kind == "tool_use":
        if protocol == "chat":
            return {"type", "id", "function"}
        if protocol == "function":
            return {"name", "arguments"}
        if protocol == "responses":
            return {"type", "id", "status", "call_id", "name", "arguments" if "arguments" in node else "input"}
        return {"type", "id", "name", "input"}
    if kind == "tool_result":
        if protocol == "chat":
            return {"role", "tool_call_id", "content"}
        if protocol == "responses":
            return {"type", "id", "call_id", "status", "output"}
        return {"type", "tool_use_id", "is_error", "content"}
    return _UNIT_FIELDS[kind]


def extra_paths(unit: Unit, protocol: str = "anthropic") -> list[Path]:
    """Пути незнакомых полей блока известного вида (относительно блока) — для квитанции: ключи вне известных полей,
    у вызова Chat Completions — и в function, содержимое результата инструмента не строкой и не списком."""
    return rust.agent_extra_paths(protocol, unit.kind, unit.node)


def contains_media(unit: Unit) -> bool:
    """Изображение или файл в блоке — удержание с причиной media (7.4)."""
    return rust.agent_contains_media("anthropic", unit.kind, unit.node)


def sanitize_unit(unit: Unit, clean: Callable[[str], str]) -> object:
    """Новый узел с очищенным текстом; строение блока не меняется."""
    return rust.agent_sanitize("anthropic", unit.kind, unit.node, clean, ledger.placeholder(ledger.REASONS["media"]))


def is_model_block(unit: Unit) -> bool:
    """Блок модели в истории — ищется в журнале out по тому, что шлюз отдал агенту (7.2.2)."""
    return unit.role == "assistant" and unit.kind in ("text", "tool_use", "reasoning")


def placeholder(unit: Unit, reason: str) -> object:
    """Пометка удержанного блока того же вида (7.4): у результата инструмента — его содержимым."""
    return rust.agent_placeholder("anthropic", unit.kind, unit.node, ledger.placeholder(reason),
                                  unit.role == "params", len(unit.path) == 2 and unit.path[0] == "input")


def add_instruction(body: dict, text: str) -> dict:
    """Служебная инструкция — последним блоком system (8.8); строка system дополняется через пустую строку. body — уже
    новое тело (rebuild)."""
    return rust.agent_instruction("anthropic", body, text)


def parsed_arguments(raw: object) -> object:
    """Аргументы вызова из истории (строка JSON) разобранными — для отпечатка: агент пишет строку заново. Не объект и не
    список JSON — строка как есть (очищается как текст)."""
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except ValueError:
            return raw
        return value if isinstance(value, (dict, list)) else raw
    return raw


def rebuild(body: dict, replaced: dict[Path, object], keep: tuple[str, ...] = ("cache_control",)) -> dict:
    """Новое тело: узлы по путям заменены, у блоков — поля keep из присланного тела (cache_control); строковое
    содержимое остаётся строкой. Присланное тело не меняется: копируются только контейнеры на путях замен."""
    return rust.agent_rebuild(body, replaced, keep, False)
