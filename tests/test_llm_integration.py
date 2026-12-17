"""Слой 5 с настоящей локальной моделью через шлюз (раздел 5.6). Ручной запуск — см. docs/development.md#слой-5.

В окружении нужны главный ключ базы и ключ шлюза. Файл с ключами хранится отдельно от базы и репозитория.
Адрес и модель — из настроек базы разработки (страница «Локальная модель»), тексты — вымышленные.
Для другой базы задан путь CLEANER_TEST_DB. Тест не пишет в базу и не применяет миграции.
"""
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from cleaner.clock import SystemClock
from cleaner.core.pipeline import Layers, sanitize
from cleaner.core.types import ChatState, Settings
from cleaner.engines import GATEWAY_KEY_ENV, Engines
from cleaner.storage import crypto, db
from cleaner.storage.repo import Repository

pytestmark = pytest.mark.manual
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def layer():
    if not os.environ.get(GATEWAY_KEY_ENV):
        pytest.fail(f"нет {GATEWAY_KEY_ENV} в окружении. См. docs/development.md#слой-5.")

    path = Path(os.environ.get("CLEANER_TEST_DB", ROOT / "data" / "cleaner.db"))
    with closing(db.connect(path, read_only=True)) as conn:
        try:
            db.schema_version(conn)
            repo = Repository(conn, crypto.master_key_from_env(), SystemClock(), read_only=True)
            model = Engines(repo, ROOT / "models").llm()
        except (sqlite3.OperationalError, db.SchemaError) as exc:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            pytest.fail(f"База версии {version}: {exc}. Укажите совместимую копию в CLEANER_TEST_DB.")
        yield model


@pytest.mark.parametrize(("text", "expected"), [
    ("Для общего ящика на стикере записано: sunflower77, отвечает Сидоров", "Для общего ящика на стикере записано: <SECRET_1>, отвечает <PERSON_1>"),
    ("Сервер host-2 перезагружен, логи смотрел Михайлов, ошибок нет.", "Сервер host-2 перезагружен, логи смотрел <PERSON_1>, ошибок нет."),
    ("Сегодня обсудили бюджет, следующая встреча в четверг.", "Сегодня обсудили бюджет, следующая встреча в четверг."),
])
def test_layer_5_names_values_not_whole_sentences(layer, text, expected):
    """AC-4.1: пароль без ключевого слова и фамилия без имени находит только слой 5 — и только их."""
    result = sanitize(ChatState(chat_id="manual", net_key=bytes(32)), text, Settings(), Layers(llm=layer))
    assert result.sanitized == expected
