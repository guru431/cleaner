"""Открытые русские наборы для сравнения (QA-4) в формат eval: {"text", "spans": [{start, end, type, entity}]}.

Снимок набора — файл JSONL и манифест рядом (<имя>.manifest.json): источник, ревизия, sha256 файла, версия
конвертера, число примеров. Повторная загрузка не подменяет принятый снимок незаметно: прежний сохраняется рядом
под именем с началом своего sha256 (write_snapshot)."""

from cleaner.native import rust

# Версия преобразования разметки: другой номер — другие сущности, и замер с прежним несопоставим.
# 1 — каждое упоминание отдельной сущностью; 2 — одинаковое значение одного типа в примере — одна сущность (QA-2).
# Правила 25.10.2026 (I-метка после O начинает новый фрагмент, части имени через точку сводятся только после инициала)
# номер не меняют: снимки всех трёх наборов с ними совпали байт в байт. 3 — ряд частей имени длиннее NAME_WORDS слов —
# список людей, как в слое 4 (ревью 26.10.2026): в pii_benchmark так разошёлся один пример из 2139, hivetrace и jayguard
# совпали байт в байт.
# 4 — пересекающиеся аннотации одного имени объединяются до разбора соседних частей.
CONVERTER = rust.DATASET_CONVERTER
PUBLIC_SOURCES = rust.PUBLIC_SOURCES
LABELS = rust.DATASET_LABELS
bio_to_spans = rust.bio_tokens
convert = rust.dataset_record
convert_rows = rust.dataset_rows
manifest_path = rust.manifest_path
file_sha256 = rust.file_sha256
write_snapshot = rust.write_snapshot
check_snapshot = rust.inspect_snapshot
read_snapshot = rust.read_snapshot
snapshot_metadata = rust.snapshot_metadata
