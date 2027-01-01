"""Слои 4 и 5, распознавание страниц и разбор документов для службы.

Настройки локальной модели — в таблице settings; ключ шлюза — только из окружения службы
(CLEANER_GATEWAY_KEY в /etc/cleaner/cleaner.env), в базе и файлах репозитория его нет.
"""
from __future__ import annotations

import os
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from cleaner import models
from cleaner.config import Config
from cleaner.core import risk
from cleaner.core.detect.base import DetectorError
from cleaner.core.detect.llm import LlmLayer
from cleaner.core.detect.ner_models import NerModels
from cleaner.ingest.documents import Docling
from cleaner.ingest.extract import Extractor
from cleaner.local_llm import LocalLLM, LocalLLMConfig, check_address
from cleaner.native import rust
from cleaner.storage.db import transaction
from cleaner.storage.repo import Repository

GATEWAY_KEY_ENV = "CLEANER_GATEWAY_KEY"


@dataclass(frozen=True)
class LocalSettings:
    url: str = "http://127.0.0.1:30000/v1"     # шлюз LiteLLM сервера по петле (раздел 11)
    model: str = "qwen-27b-fast"               # qwen-27b рассуждает и упирается в 2048 токенов ответа слоя 5
    trusted: frozenset[str] = frozenset()      # узлы вне частных сетей, которым администратор доверяет явно
    schema: bool = True                        # схема JSON параметром response_format; False — только в тексте запроса
    ocr_model: str = ""                        # модель зрения для сканов (local-gateway: tencent/HunyuanOCR); пусто — ocr-ru


def local_settings(repo: Repository) -> LocalSettings:
    with repo.lock:
        return rust.storage.local_settings(repo, LocalSettings)


def save_local_settings(repo: Repository, settings: LocalSettings) -> None:
    """ValueError, если адрес не петлевой, не частный и не доверенный (SEC-12): тогда ничего не записано."""
    check_address(settings.url, settings.trusted)
    with repo.lock, transaction(repo.conn):
        rust.storage.save_local_settings(repo, settings)


class Engines:
    def __init__(
        self, repo: Repository, models_dir: Path, environ: Mapping[str, str] = os.environ, transport: object = None,
        max_text_chars: int = 500_000, max_file_mb: int = Config.max_file_mb,
    ):
        self.repo = repo
        self.models_dir = models_dir
        self.max_text_chars = max_text_chars    # таблицу, текст которой заведомо длиннее, разбор отклоняет до Docling
        self.max_file_mb = max_file_mb
        self.key = environ.get(GATEWAY_KEY_ENV, "")
        self._transport = transport          # только для тестов: httpx.MockTransport
        self._client: LocalLLM | None = None
        self._lock = threading.Lock()
        self._documents = Docling(models_dir / models.DOCLING_DIR)
        self._ner = NerModels(models_dir)

    def status(self) -> dict[str, object]:
        """Для страницы настроек: задан ли ключ (значение не показывается) и какие модели на диске."""
        return rust.model_status(self.models_dir, models.SPECS, bool(self.key))

    def client(self, settings: LocalSettings | None = None) -> LocalLLM:
        return rust.local_client(self, settings)

    def extractor(self) -> Extractor:
        """Разбор файлов; страницы сканов — через шлюз в ocr-ru или в модель распознавания из настроек (раздел 9)."""
        return Extractor(self._documents, lambda image, mime: self.client().ocr_page(image, mime), self.max_text_chars,
                         self.max_file_mb)

    def ner(self):
        """Слой 4: модели грузятся при первом обращении (несколько секунд), дальше — из памяти."""
        return self._ner.layer()

    def llm(self) -> LlmLayer:
        """Слой 5 через шлюз; схема ответа — параметром или текстом запроса, по настройке (проверка E задачи 3)."""
        return rust.local_layer(self, False)

    def risk(self) -> Callable[[str], list[risk.Guess]]:
        return rust.local_layer(self, True)
