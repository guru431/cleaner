"""Скачать открытые русские наборы (QA-4) и записать их в формате eval (JSONL). Нужен интернет; только для разработки.

  python scripts/fetch_open_sets.py data/open-sets
  python -m cleaner eval --jsonl data/open-sets/pii_benchmark.jsonl --layers 1-3 1-4
Каталог data/ — в .gitignore: наборы в репозиторий не попадают. Рядом с каждым набором — манифест (источник, ревизия,
sha256, версия конвертера, число примеров); eval --jsonl сверяет с ним файл. Изменившийся снимок занимает основное
имя, а прежний (с манифестом, если был) сохраняется рядом под именем с началом своего sha256.
"""
from __future__ import annotations

import csv
import io
import json
import sys
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cleaner.eval.datasets import PUBLIC_SOURCES, convert_rows, write_snapshot  # noqa: E402

PII_BENCHMARK_REPO = PUBLIC_SOURCES["pii_benchmark"]
PII_BENCHMARK_REVISION = "f77ea831274daf980cc45c61a93c226be9d978d6"
PII_BENCHMARK = f"https://huggingface.co/datasets/{PII_BENCHMARK_REPO}/resolve/{PII_BENCHMARK_REVISION}/test.csv"
ROWS = "https://datasets-server.huggingface.co/rows"
API = "https://huggingface.co/api/datasets/"


def rows(dataset: str, split: str) -> Iterator[dict]:
    offset = 0
    while True:
        query = urllib.parse.urlencode({"dataset": dataset, "config": "default", "split": split, "offset": offset, "length": 100})
        with urllib.request.urlopen(f"{ROWS}?{query}", timeout=60) as response:
            page = json.load(response).get("rows", [])
        if not page:
            return
        for row in page:
            yield row["row"]
        offset += len(page)


def revision(dataset: str) -> str:
    """Ревизия набора на момент загрузки: datasets-server отдаёт последнюю и закрепить её не даёт —
    воспроизводимость держит sha256 снимка в манифесте."""
    with urllib.request.urlopen(API + dataset, timeout=60) as response:
        return str(json.load(response).get("sha", ""))


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    unmapped: Counter = Counter()
    with urllib.request.urlopen(PII_BENCHMARK, timeout=120) as response:
        raw = response.read().decode("utf-8")
    benchmark, skipped = convert_rows("pii_benchmark", csv.DictReader(io.StringIO(raw)), unmapped)
    written = [write_snapshot(out, "pii_benchmark", benchmark, PII_BENCHMARK_REPO, PII_BENCHMARK_REVISION, True)]

    source = PUBLIC_SOURCES["hivetrace"]
    current = revision(source)
    parts = (row for split in ("entity", "domain") for row in rows(source, split))
    hivetrace, _ = convert_rows("hivetrace", parts, unmapped)
    written.append(write_snapshot(out, "hivetrace", hivetrace, source, current, False))

    source = PUBLIC_SOURCES["jayguard"]
    current = revision(source)
    jayguard, jayguard_skipped = convert_rows("jayguard", rows(source, "train"), unmapped)
    written.append(write_snapshot(out, "jayguard", jayguard, source, current, False))
    print(f"pii_benchmark: {len(benchmark)} примеров (пропущено {skipped}), hivetrace: {len(hivetrace)}, jayguard: {len(jayguard)} (пропущено {jayguard_skipped})")
    print("Записано:", ", ".join(path.name for path in written))
    print("Метки, не вошедшие в измерение:", ", ".join(f"{label} ({count})" for label, count in unmapped.most_common()) or "нет")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]))
