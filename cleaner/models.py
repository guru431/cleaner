"""Модели слоя 4 и разбора документов в models_dir (раздел 15): единственная команда, которой нужен интернет.

Порядок — как у весов на сервере (vLLM, CURRENT-STATE.md, «Жизненный цикл весов»): загрузка в отдельный временный каталог,
манифест sha256 каждого файла, перенос готовым каталогом; поверх существующего каталога не пишет. models verify
сверяет файлы с манифестом. Служба читает каталог только для чтения (ProtectSystem=strict).
"""
from __future__ import annotations

import importlib.metadata
import os
import shutil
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
_PINNED = rust.model_specs()
CACHE = ".hf-download"
_DOWNLOAD_CACHES = {"HF_HOME": "", "HF_HUB_CACHE": "hub", "HUGGINGFACE_HUB_CACHE": "hub", "HF_XET_CACHE": "xet"}
_DOWNLOAD_ENV = (*_DOWNLOAD_CACHES, "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_HUB_DISABLE_TELEMETRY")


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

    for source, revision, folder, patterns in rust.model_downloads(directory, target):
        snapshot_download(source, revision=revision, local_dir=Path(folder), allow_patterns=patterns)


def _fetch_rubert(target: Path) -> None:
    _download(RUBERT_DIR, target)


def _fetch_gliner(target: Path) -> None:
    """Весам GLiNER нужна конвертация в safetensors после сверки контрольной суммы."""
    from gliner import GLiNER

    with TemporaryDirectory(prefix=".gliner-source-", dir=target.parent) as work:
        source = Path(work)
        _download(GLINER_DIR, source)

        def convert() -> None:
            GLiNER.from_pretrained(str(source), local_files_only=True).save_pretrained(target, safe_serialization=True)

        rust.model_gliner(source, target, convert)


def _fetch_docling(target: Path) -> None:
    """Только раскладка страниц и таблицы. Сканы идут в ocr-ru."""
    _download(DOCLING_DIR, target)


def _spec(directory: str, fetch: Callable[[Path], None]) -> ModelSpec:
    pinned = _PINNED[directory]

    def revision() -> str:
        return importlib.metadata.version("docling-slim") if directory == DOCLING_DIR else pinned["revision"]

    return ModelSpec(directory, pinned["source"], revision, fetch, tuple(pinned["required"]), tuple(pinned["hashes"]))


SPECS = (_spec(RUBERT_DIR, _fetch_rubert), _spec(GLINER_DIR, _fetch_gliner), _spec(DOCLING_DIR, _fetch_docling))


def prepare_download(models_dir: Path) -> Path:
    """Окружение этой команды: обращение к Hugging Face разрешено, кэш — во временном каталоге рядом с моделями.

    Вызывается до первого импорта huggingface_hub: библиотека читает переменные при импорте.
    """
    for name in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE"):
        os.environ.pop(name, None)
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    models_dir.mkdir(parents=True, exist_ok=True)
    cache = Path(mkdtemp(prefix=CACHE + "-", dir=models_dir))
    os.environ.update({name: str(cache / subdir) for name, subdir in _DOWNLOAD_CACHES.items()})
    return cache


@contextmanager
def download_cache(models_dir: Path):
    previous = {name: os.environ.get(name) for name in _DOWNLOAD_ENV}
    cache = prepare_download(models_dir)
    try:
        yield
    finally:
        shutil.rmtree(cache, ignore_errors=True)
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def install(models_dir: Path, spec: ModelSpec, fetch: Callable[[Path], None] | None = None) -> Path:
    return Path(rust.model_install(models_dir, spec, fetch or spec.fetch))


def verify(models_dir: Path, spec: ModelSpec) -> list[str]:
    """Каталог — та поставка, которую закрепляет spec: источник и ревизия манифеста, обязательные файлы, sha256
    каждого файла. Самосогласованный каталог прежней ревизии или пустой манифест — тоже провал: это проверка полноты
    и версии поставки. Для штатных моделей корневые хеши закреплены в SPECS."""
    return rust.model_issues(models_dir, spec.directory, spec.source, spec.revision(), spec.required, spec.hashes)
