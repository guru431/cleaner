"""Обход тела запроса Anthropic Messages (спецификация 2026-10-28, разделы 8.3 и 9.1): тело раскладывается на блоки —
единицы журнала отправленного. Каждый блок — текст (очищается), непрозрачный (уходит как есть), изображение или файл
(удерживается, 7.4) или незнакомый (очищается весь, кроме служебных ключей). Служебные строки — для проверки утечек."""
from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import groupby

from cleaner.native import rust
from cleaner.core.agent import ledger

Path = tuple[str | int, ...]

# Блок атрибуции Claude Code — первый блок system (проверка 18.1b); без CLAUDE_CODE_ATTRIBUTION_HEADER=0 он есть.
ATTRIBUTION = "x-anthropic-billing-header:"
# Рассуждения модели и блоки инструментов, которые исполняет провайдер, — как пришли (7.2.3).
OPAQUE = frozenset({"thinking", "redacted_thinking", "server_tool_use", "web_search_tool_result"})
MEDIA = frozenset({"image", "document", "file"})
# Параметры запроса — служебные строки: уходят как есть и проверяются на утечки (8.3). Поле не из этого списка и не
# system, messages, tools — незнакомое: очищается как текст.
PARAMS = frozenset({
    "metadata", "tool_choice", "max_tokens", "stream", "temperature", "top_p", "top_k", "stop_sequences", "thinking",
    "context_management", "output_config", "service_tier", "container",
})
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
    if rust is not None:
        return rust.agent_hold_media(node, text_type, ledger.placeholder(ledger.REASONS["media"]))
    text = ledger.placeholder(ledger.REASONS["media"])
    if isinstance(node, str):
        return (text, True) if _DATA_URL.search(node) or (
            _BASE64.fullmatch(node) and len(node.replace("\r", "").replace("\n", "")) >= 4096
        ) else (node, False)
    if isinstance(node, dict):
        kind = node.get("type")
        if (isinstance(kind, str) and kind in _MEDIA_PARTS) or is_media(node):
            return {"type": text_type, "text": text}, True
        out, held = {}, False
        for key, value in node.items():
            if key in _SIGNED and isinstance(value, str) and not _DATA_URL.search(value):
                out[key] = value
                continue
            out[key], found = hold_media(value, text_type)
            held = held or found
        return (out, True) if held else (node, False)
    if isinstance(node, list):
        items = [hold_media(item, text_type) for item in node]
        return ([item for item, _ in items], True) if any(found for _, found in items) else (node, False)
    return node, False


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


def _content(units: list[Unit], path: Path, role: str, content: object) -> None:
    """Строка и список блоков — одинаковые единицы: агент пишет одно и то же сообщение то так, то так (18.1d)."""
    if isinstance(content, str):
        units.append(Unit(path, role, "text", text_block(content)))
    elif isinstance(content, list):
        units += [Unit((*path, i), role, _kind(block), bare(block)) for i, block in enumerate(content)]
    else:
        units.append(Unit(path, role, "other", content))


def anthropic_units(body: dict) -> list[Unit]:
    if rust is not None:
        return [Unit(*row) for row in rust.agent_units("anthropic", body)]
    units: list[Unit] = []
    system = body.get("system")
    if isinstance(system, list):
        for i, block in enumerate(system):
            attribution = isinstance(block, dict) and str(block.get("text", "")).startswith(ATTRIBUTION)
            units.append(Unit(("system", i), "system", "opaque" if attribution else _kind(block), bare(block)))
    elif system is not None:
        _content(units, ("system",), "system", system)
    for i, message in enumerate(body.get("messages") or ()):
        if isinstance(message, dict):
            role = str(message.get("role", ""))
            _content(units, ("messages", i, "content"), role, message.get("content"))
            # Строка под незнакомым ключом сообщения — текст (8.3), как в Chat Completions и Responses.
            units += [Unit(("messages", i, key), role, "other", value) for key, value in message.items() if key not in ("role", "content")]
        else:
            units.append(Unit(("messages", i), "user", "other", message))
    units += [Unit(("tools", i), "tools", "tool_def", bare(tool)) for i, tool in enumerate(body.get("tools") or ())]
    units += [
        Unit((key,), "params", "other", value) for key, value in body.items()
        if key not in PARAMS and key not in ("model", "system", "messages", "tools")
    ]
    return units


def first_user(body: dict) -> object:
    """Первое сообщение пользователя — для отпечатка разговора (6.3): блоками, без cache_control у каждого."""
    if rust is not None:
        return rust.agent_first(body, False)
    for message in body.get("messages") or ():
        if isinstance(message, dict) and message.get("role") == "user":
            content = message.get("content")
            blocks = [text_block(content)] if isinstance(content, str) else content if isinstance(content, list) else [content]
            return [bare(block) for block in blocks]
    return None


def strings_of(value: object, *, keys: bool = True) -> Iterator[str]:
    if rust is not None:
        yield from rust.agent_strings(value, keys)
        return
    if type(value) in (float, int):
        yield str(value)
        if isinstance(value, float) and value.is_integer():
            yield str(int(value))
    elif isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings_of(item, keys=keys)
    elif isinstance(value, dict):
        for key, item in value.items():
            if keys:
                yield key
            yield from strings_of(item, keys=keys)


def structural(body: dict) -> list[str]:
    """Служебные строки: модель, имена инструментов (в описаниях и в вызовах истории), параметры запроса. Уходят как
    есть — проверка утечек их видит (раздел 17, риск 3)."""
    if rust is not None:
        return rust.agent_structural("anthropic", body)
    out = [body["model"]] if isinstance(body.get("model"), str) else []
    out += [tool["name"] for tool in body.get("tools") or () if isinstance(tool, dict) and isinstance(tool.get("name"), str)]
    for message in body.get("messages") or ():
        content = message.get("content") if isinstance(message, dict) else None
        for block in content if isinstance(content, list) else ():
            if isinstance(block, dict) and block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                out.append(block["name"])
    for key, value in body.items():
        if key in PARAMS:
            out += parameter_strings(value, (key,), data=key == "metadata")
    return out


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
    if rust is not None:
        yield from rust.agent_checked_strings(kind, node, schema, names)
        return
    if kind != "tool_def":
        if not isinstance(node, dict):
            yield from strings_of(node)
            return
        for key, item in node.items():
            if key not in _UNIT_FIELDS.get(kind, ()):
                yield key
            if kind == "tool_use" and key == "function":
                yield from checked_strings("tool_use", item)
            elif kind == "tool_result" and key in ("content", "output") and isinstance(item, list):
                for _, texts in text_runs(item):
                    yield "".join(texts)
                for part in item:
                    nested = "text" if isinstance(part, dict) and part.get("type") in ("text", "input_text", "output_text") else "other"
                    yield from checked_strings(nested, part)
            else:
                yield from strings_of(item)
    elif not isinstance(node, (list, dict)):
        yield from strings_of(node)
    elif isinstance(node, list):
        for item in node:
            yield from checked_strings(kind, item, schema=schema)
    elif isinstance(node, dict):
        for key, item in node.items():
            fields = _SCHEMA_FIELDS if schema else _TOOL_FIELDS
            if not names and key not in fields:
                yield key
            if key == "metadata" and not names:
                yield from strings_of(item)
                continue
            if schema and not names:
                if key == "required" and isinstance(item, list) and all(isinstance(s, str) for s in item):
                    continue
                if key == "type" and (item in _SCHEMA_TYPES or isinstance(item, list) and all(t in _SCHEMA_TYPES for t in item)):
                    continue
            yield from checked_strings(kind, item, schema=schema or key in ("input_schema", "parameters"),
                                       names=schema and not names and key in _SCHEMA_MAPS)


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


def extra_fields(kind: str, node: dict, clean: Callable[[str], str], protocol: str = "anthropic") -> dict:
    """Блок, в котором значения ключей вне известных полей вида очищены как текст (8.3, риск 7): строка под незнакомым
    ключом — текст. Служебные значения skip (type, id…) не трогаются; без незнакомых ключей — тот же блок копией."""
    fields = _fields(kind, protocol, node)
    return {key: value if key in fields else strings(value, clean, frozenset()) for key, value in node.items()}


def known_fields(kind: str, node: dict, protocol: str = "anthropic") -> dict:
    """Блок без ключей вне известных полей вида — основа пометки удержания: значение под незнакомым ключом не уходит."""
    keep = _fields(kind, protocol, node) - {"content", "input", "arguments", "output", "function"}
    return {key: value for key, value in node.items() if key in keep and isinstance(value, (str, bool))}


def extra_paths(unit: Unit, protocol: str = "anthropic") -> list[Path]:
    """Пути незнакомых полей блока известного вида (относительно блока) — для квитанции: ключи вне известных полей,
    у вызова Chat Completions — и в function, содержимое результата инструмента не строкой и не списком."""
    if rust is not None:
        return rust.agent_extra_paths(protocol, unit.kind, unit.node)
    node = unit.node
    if unit.kind not in ("text", "tool_result", "tool_use") or not isinstance(node, dict):
        return []
    fields = _fields(unit.kind, protocol, node)
    out: list[Path] = [(key,) for key in node if key not in fields]
    if protocol == "chat" and unit.kind == "tool_use" and isinstance(node.get("function"), dict):
        fields = _fields("tool_use", "function", node)
        out += [("function", key) for key in node["function"] if key not in fields]
    if unit.kind == "tool_result":
        key = "output" if protocol == "responses" else "content"
        parts = node.get(key)
        if isinstance(parts, list):
            for i, part in enumerate(parts):
                if isinstance(part, dict) and part.get("type") in ("text", "input_text", "output_text"):
                    out += [(key, i, name) for name in part if name not in _UNIT_FIELDS["text"]]
        elif parts is not None and not isinstance(parts, str):
            out.append((key,))
    return out


def adjacent_user_text(units: list[Unit]) -> Iterator[list[Unit]]:
    """Keep distinct messages, tool calls and signed model history separate."""
    def parent(unit: Unit):
        if (unit.role == "user" and unit.kind == "text" and len(unit.path) >= 2
                and unit.path[-2] == "content" and isinstance(unit.path[-1], int)):
            return unit.path[:-1]
        return None

    for path, group in groupby(units, parent):
        if path is not None and len(run := list(group)) > 1:
            yield run


def text_runs(parts: list) -> Iterator[tuple[int, list[str]]]:
    """Adjacent text parts of one result. A file or another structured part ends the run."""
    if rust is not None:
        yield from rust.agent_text_runs(parts)
        return
    texts = []
    for i, part in enumerate(parts):
        if (isinstance(part, dict) and part.get("type") in (None, "text", "input_text", "output_text")
                and isinstance(part.get("text"), str)):
            texts.append(part["text"])
        else:
            if len(texts) > 1:
                yield i - len(texts), texts
            texts = []
    if len(texts) > 1:
        yield len(parts) - len(texts), texts


def _result_part(part: object, clean: Callable[[str], str]) -> object:
    if is_media(part):
        return text_block(ledger.placeholder(ledger.REASONS["media"]))       # снимок экрана в результате инструмента (7.4)
    if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
        return dict(extra_fields("text", part, clean), text=clean(part["text"]))
    return strings(part, clean, OTHER_KEYS)


def contains_media(unit: Unit) -> bool:
    """Изображение или файл в блоке — удержание с причиной media (7.4)."""
    if rust is not None:
        return rust.agent_contains_media("anthropic", unit.kind, unit.node)
    if unit.kind == "media":
        return True
    content = unit.node.get("content") if unit.kind == "tool_result" and isinstance(unit.node, dict) else None
    return isinstance(content, list) and any(is_media(part) for part in content)


def sanitize_unit(unit: Unit, clean: Callable[[str], str]) -> object:
    """Новый узел с очищенным текстом; строение блока не меняется."""
    if rust is not None:
        return rust.agent_sanitize("anthropic", unit.kind, unit.node, clean, ledger.placeholder(ledger.REASONS["media"]))
    node = unit.node
    if unit.kind in ("text", "tool_result", "tool_use"):
        node = extra_fields(unit.kind, node, clean)
    if unit.kind == "text":
        return dict(node, text=clean(node["text"]))
    if unit.kind == "tool_result":
        content = node.get("content")
        if isinstance(content, str):
            return dict(node, content=clean(content))
        if isinstance(content, list):
            return dict(node, content=[_result_part(part, clean) for part in content])
        return dict(node, content=strings(content, clean, OTHER_KEYS)) if "content" in node else node
    if unit.kind == "tool_use":
        return dict(node, input=strings(node["input"], clean, frozenset())) if "input" in node else node
    if unit.kind == "tool_def":
        return {
            key: value if key in ("name", "type") else strings(value, clean, SCHEMA_KEYS if key == "input_schema" else OTHER_KEYS)
            for key, value in node.items()
        }
    if unit.kind == "other":
        return strings(node, clean, OTHER_KEYS)
    return copy.deepcopy(node)          # непрозрачный и удерживаемый — как есть


def is_model_block(unit: Unit) -> bool:
    """Блок модели в истории — ищется в журнале out по тому, что шлюз отдал агенту (7.2.2)."""
    return unit.role == "assistant" and unit.kind in ("text", "tool_use", "reasoning")


def placeholder(unit: Unit, reason: str) -> object:
    """Пометка удержанного блока того же вида (7.4): у результата инструмента — его содержимым."""
    if rust is not None:
        return rust.agent_placeholder("anthropic", unit.kind, unit.node, ledger.placeholder(reason),
                                      unit.role == "params", len(unit.path) == 2 and unit.path[0] == "input")
    text = ledger.placeholder(reason)
    node = unit.node if isinstance(unit.node, dict) else {}     # описание инструмента не объектом («tools»: ["x"])
    if unit.kind == "tool_result":
        return dict(known_fields(unit.kind, node), content=text)
    if unit.kind == "tool_use":     # вызов остаётся вызовом: на его id ссылается результат
        return dict(known_fields(unit.kind, node), input={"cleaner": text})
    if unit.kind == "tool_def":     # удерживается целиком: прочие ключи описания уходили бы с удержанным значением
        return {**{key: value for key, value in node.items() if key in ("name", "type")}, "description": text,
                "input_schema": {"type": "object"}}
    return {"type": "text", "text": text}


def add_instruction(body: dict, text: str) -> dict:
    """Служебная инструкция — последним блоком system (8.8); строка system дополняется через пустую строку. body — уже
    новое тело (rebuild)."""
    if rust is not None:
        return rust.agent_instruction("anthropic", body, text)
    system = body.get("system")
    if isinstance(system, list):
        body["system"] = [*system, {"type": "text", "text": text}]
    else:
        body["system"] = f"{system}\n\n{text}" if system else text
    return body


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
    if rust is not None:
        return rust.agent_rebuild(body, replaced, keep, False)
    out = dict(body)
    copied = {id(out)}
    # У узла Responses reasoning может быть отдельная замена summary: она применяется после замены всего узла.
    for path in sorted(replaced, key=len):
        node = replaced[path]
        parent: dict | list = out
        for step in path[:-1]:
            child = parent[step]
            if id(child) not in copied:
                child = list(child) if isinstance(child, list) else dict(child)
                parent[step] = child
                copied.add(id(child))
            parent = child
        old = parent[path[-1]]
        if isinstance(old, str) and isinstance(node, dict) and node.get("type") == "text":
            parent[path[-1]] = node["text"]
            continue
        new = dict(node) if isinstance(node, dict) else node
        if isinstance(old, dict) and isinstance(new, dict):
            new.update((key, old[key]) for key in keep if key in old)
        parent[path[-1]] = new
    return out
