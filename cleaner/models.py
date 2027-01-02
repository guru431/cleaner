"""Модели слоя 4 и разбора документов в models_dir (раздел 15): единственная команда, которой нужен интернет.

Порядок — как у весов на сервере (vLLM, CURRENT-STATE.md, «Жизненный цикл весов»): загрузка в отдельный временный каталог,
манифест sha256 каждого файла, перенос готовым каталогом; поверх существующего каталога не пишет. models verify
сверяет файлы с манифестом. Служба читает каталог только для чтения (ProtectSystem=strict).
"""
from __future__ import annotations

import os
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp

from cleaner.native import rust

MANIFEST = ".cleaner-manifest.json"
RUBERT_DIR = "rubert-base-pii-ner"
GLINER_DIR = "gliner-pii-base-v1.0"
DOCLING_DIR = "docling"
CACHE = ".hf-download"


@dataclass(frozen=True)
class ModelSpec:
    directory: str                        # каталог внутри models_dir
    source: str                           # репозиторий Hugging Face или «docling»
    revision: Callable[[], str]           # ревизия поставки, у Docling — версия совместимого пакета
    fetch: Callable[[Path], None]         # загрузка в пустой каталог
    required: tuple[str, ...] = ()
    hashes: tuple[str, ...] = ()


def _download(directory: str, target: Path) -> None:
    from huggingface_hub import snapshot_download

    rust.model_fetch(directory, target, snapshot_download, _convert_gliner)


def _fetch_rubert(target: Path) -> None:
    _download(RUBERT_DIR, target)


def _convert_gliner(source: str, target: str) -> None:
    """Rust вызывает конвертер после сверки контрольной суммы весов."""
    from gliner import GLiNER

    GLiNER.from_pretrained(source, local_files_only=True).save_pretrained(Path(target), safe_serialization=True)


def _fetch_gliner(target: Path) -> None:
    _download(GLINER_DIR, target)


def _fetch_docling(target: Path) -> None:
    """Только раскладка страниц и таблицы. Сканы идут в ocr-ru."""
    _download(DOCLING_DIR, target)


SPECS = rust.model_catalog(ModelSpec, {RUBERT_DIR: _fetch_rubert, GLINER_DIR: _fetch_gliner, DOCLING_DIR: _fetch_docling})


def prepare_download(models_dir: Path) -> Path:
    """Окружение этой команды: обращение к Hugging Face разрешено, кэш — во временном каталоге рядом с моделями.

    Вызывается до первого импорта huggingface_hub: библиотека читает переменные при импорте.
    """
    models_dir.mkdir(parents=True, exist_ok=True)
    cache = Path(mkdtemp(prefix=CACHE + "-", dir=models_dir))
    rust.model_download_env(os.environ, cache)
    return cache


@contextmanager
def download_cache(models_dir: Path):
    models_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=CACHE + "-", dir=models_dir, ignore_cleanup_errors=True) as directory:
        previous = rust.model_download_env(os.environ, Path(directory))
        try:
            yield
        finally:
            rust.model_reset_download(os.environ, previous)


def install(models_dir: Path, spec: ModelSpec, fetch: Callable[[Path], None] | None = None) -> Path:
    return Path(rust.model_install(models_dir, spec, fetch))


def verify(models_dir: Path, spec: ModelSpec) -> list[str]:
    """Каталог — та поставка, которую закрепляет spec: источник и ревизия манифеста, обязательные файлы, sha256
    каждого файла. Самосогласованный каталог прежней ревизии или пустой манифест — тоже провал: это проверка полноты
    и версии поставки. Для штатных моделей корневые хеши закреплены в SPECS."""
    return rust.verify_spec(models_dir, spec)
