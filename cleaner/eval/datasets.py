"""Открытые русские наборы для сравнения (QA-4) в формат eval: {"text", "spans": [{start, end, type, entity}]}.

Снимок набора — файл JSONL и манифест рядом (<имя>.manifest.json): источник, ревизия, sha256 файла, версия
конвертера, число примеров. Повторная загрузка не подменяет принятый снимок незаметно: прежний сохраняется рядом
под именем с началом своего sha256 (write_snapshot)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from cleaner.core.detect.merge import NAME_WORDS
from cleaner.core.detect.ner import ADDRESS_GAP_MAX
from cleaner.native import rust

# Версия преобразования разметки: другой номер — другие сущности, и замер с прежним несопоставим.
# 1 — каждое упоминание отдельной сущностью; 2 — одинаковое значение одного типа в примере — одна сущность (QA-2).
# Правила 25.10.2026 (I-метка после O начинает новый фрагмент, части имени через точку сводятся только после инициала)
# номер не меняют: снимки всех трёх наборов с ними совпали байт в байт. 3 — ряд частей имени длиннее NAME_WORDS слов —
# список людей, как в слое 4 (ревью 26.10.2026): в pii_benchmark так разошёлся один пример из 2139, hivetrace и jayguard
# совпали байт в байт.
# 4 — пересекающиеся аннотации одного имени объединяются до разбора соседних частей.
CONVERTER = 4
PUBLIC_SOURCES = {
    "pii_benchmark": "redmadrobot-rnd/pii_benchmark",
    "hivetrace": "hivetrace/pii-bench",
    "jayguard": "just-ai/jayguard-ner-benchmark",
}

# Метка набора -> тип ТЗ или часть: person — часть имени, street — улица, дом или весь адрес, place — город, регион, страна.
LABELS = {
    "FIRST_NAME": "person", "LAST_NAME": "person", "MIDDLE_NAME": "person", "PERSON": "person", "PER": "person", "NAME": "person",
    "ORG": "ORG", "ORGANIZATION": "ORG",
    "ADDRESS": "street", "STREET_ADDRESS": "street", "STREET": "street", "HOUSE": "street",
    "CITY": "place", "COUNTRY": "place", "REGION": "place", "DISTRICT": "place", "GPE": "place", "LOC": "place",
    "LOCATION": "place",
    "EMAIL": "EMAIL", "PHONE": "PHONE", "PHONE_NUMBER": "PHONE", "INN": "INN", "SNILS": "SNILS", "OMS": "OMS",
    "PASSPORT": "PASSPORT", "DRIVER_LICENSE": "PASSPORT", "MILITARY_ID": "PASSPORT", "BIRTH_CERTIFICATE": "PASSPORT",
    "PASSPORT_NUMBER": "PASSPORT", "KPP": "KPP", "OGRN": "OGRN", "OGRNIP": "OGRN",
    "CREDIT_CARD": "CARD", "CARD": "CARD", "BANK_CARD_NUMBER": "CARD", "IP_ADDRESS": "IP", "IP": "IP",
    # Токен — секрет по FR-4.1. Адрес целиком и CVC типа в ТЗ не имеют и не измеряются.
    "TOKEN": "SECRET",
}


def bio_to_spans(
    tokens: Sequence[str], tags: Sequence[str], text: str | None = None,
) -> tuple[str, list[tuple[int, int, str]]] | None:
    """Токены с метками BIO -> (текст, [(начало, конец, метка)]). Без текста он собирается через пробел. I-метка
    продолжает только фрагмент предыдущего токена; после O или другой метки она начинает новый, как в conlleval: иначе
    «Иванов/I-PER и/O Петров/I-PER» было бы одним человеком вместе с «и» (ревью 24.10.2026)."""
    return rust.bio_tokens(tokens, tags, text)


def convert(text: str, spans: Sequence[tuple[int, int, str]], unmapped: Counter) -> dict:
    """Части имени рядом — один фрагмент PERSON; части адреса — один ADDRESS, если есть улица или дом (как слой 4).
    Имя, как в слое 4 (merge._join_names), — не длиннее NAME_WORDS слов: ряд длиннее — список людей, части врозь.

    Упоминания одного значения одного типа в разных местах примера — одна сущность: по QA-2 она защищена, только
    если скрыты все. Значение сравнивается без учёта регистра и пробелов; разные формы имени («Иванов», «Иванову»)
    остаются разными сущностями — у открытых наборов нет разметки, что это один человек."""
    return rust.dataset_record(text, spans, LABELS, unmapped, NAME_WORDS, ADDRESS_GAP_MAX)


def manifest_path(path: Path) -> Path:
    return path.with_name(path.stem + ".manifest.json")


def file_sha256(path: Path) -> str:
    return rust.snapshot_hash(path.read_bytes())


def write_snapshot(out: Path, name: str, records: Sequence[dict], source: str, revision: str, pinned: bool) -> Path:
    """Примеры с разметкой — в <имя>.jsonl с манифестом. Если там уже другой снимок, он переносится рядом
    (<имя>-<начало его sha256>.jsonl, с манифестом, если он был): основное имя — у нового снимка, иначе снимок до
    манифестов или прежнего конвертера оставался по пути, который документирован, и проверка отправляла скачивать
    заново по кругу. Базовый замер привязан к отпечатку набора: сравнение с новым снимком скажет, что набор другой."""
    return rust.write_snapshot(out, name, records, source, revision, pinned, CONVERTER)


def check_snapshot(path: Path, *, sha256: str | None = None) -> tuple[str, dict | None, list[str]]:
    """Имя набора (для базового замера и паспорта), манифест и расхождения снимка с ним."""
    return rust.inspect_snapshot(path, sha256, CONVERTER)


def read_snapshot(path: Path) -> tuple[str, bytes, dict]:
    """Контрольная сумма и разметка получаются из одних прочитанных байтов."""
    return rust.read_snapshot(path, PUBLIC_SOURCES, CONVERTER)


def snapshot_metadata(raw: dict) -> dict:
    """Паспорт содержит только диагностику и идентификаторы известных открытых наборов."""
    return rust.snapshot_metadata(raw, PUBLIC_SOURCES, CONVERTER)
