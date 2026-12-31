"""Rust core contracts and compatibility with data written before the migration."""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from cleaner import native, selfcheck
from cleaner._rust_source import PACKAGE
from cleaner.core import cache, leakcheck, pipeline, restore
from cleaner.core.agent import ledger
from cleaner.core.types import ChatState, DictEntry, EntityType as T, Settings
from cleaner.storage import crypto, repo as repository

ROOT = Path(__file__).resolve().parents[1]
RUST = native.rust


def test_gateway_comparison_keeps_last_measurable_result_for_this_host(tmp_path, monkeypatch):
    from tests import test_gateway_speed as speed

    history = tmp_path / "history.json"
    monkeypatch.setattr(speed, "HISTORY", history)
    monkeypatch.setattr(socket, "gethostname", lambda: "BENCH-A")
    request = SimpleNamespace(node=SimpleNamespace(name="sample"))
    local_key = "rust:bench-a:sample"
    prior = {"sample": 0.015, "rust:sample": 0.1233, "rust:bench-b:sample": 0.1233, local_key: -0.008}
    history.write_text(json.dumps(prior), encoding="utf-8")
    speed.check_and_record(request, [0.21], 0.02, speed.ADDED)
    expected = prior | {local_key: 0.19}
    assert json.loads(history.read_text(encoding="utf-8")) == expected

    for measurement in (0.01, 0.02, 0.31, 0.4):
        with pytest.raises(AssertionError):
            speed.check_and_record(request, [measurement], 0.02, speed.ADDED)
        assert json.loads(history.read_text(encoding="utf-8")) == expected


def test_docling_pin_matches_both_python_locks():
    specs = json.loads((ROOT / "cleaner/data/model-specs.json").read_text(encoding="utf-8"))
    revision = next(s["revision"] for s in specs if s["directory"] == "docling")
    for filename in ("requirements.txt", "requirements-linux.txt"):
        lines = (ROOT / filename).read_text(encoding="utf-8").splitlines()
        assert next(s.split()[0] for s in lines if s.startswith("docling-slim==")) == f"docling-slim=={revision}"


@pytest.mark.integration
def test_standalone_verifier_rejects_rewritten_manifest_and_uses_config_priority(tmp_path):
    executable = ROOT / "native/target/release" / ("cleaner.exe" if sys.platform == "win32" else "cleaner")
    if not executable.is_file():
        pytest.skip("cargo build --release --locked --manifest-path native/Cargo.toml --bin cleaner")
    config = tmp_path / "cleaner.toml"
    config.write_text('[paths]\nmodels_dir="проверка"\n', encoding="utf-8")
    folder = tmp_path / "проверка/docling"
    folder.mkdir(parents=True)
    spec = next(s for s in json.loads((ROOT / "cleaner/data/model-specs.json").read_text(encoding="utf-8"))
                if s["directory"] == "docling")
    manifest = {"source": spec["source"], "revision": spec["revision"], "files": {"weights": "0"*64}}
    (folder / ".cleaner-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    result = subprocess.run(
        [executable, "--config", config, "models", "verify", "--only", "docling"],
        cwd=tmp_path, env=dict(os.environ, CLEANER_CONFIG=str(tmp_path / "missing.toml")),
        capture_output=True, timeout=10, encoding="utf-8",
    )
    assert result.returncode == 1
    assert "docling: контрольные суммы" in result.stdout and "weights" not in result.stdout


def test_native_extension_is_required(monkeypatch, tmp_path):
    monkeypatch.setattr(native, "BINARY", tmp_path / native.BINARY.name)
    with pytest.raises(RuntimeError, match="native/build.py"):
        native._load()


def test_rust_build_matches_sources_and_all_entity_types(monkeypatch):
    assert set(RUST.TYPES.split("|")) == {t.value for t in T}
    assert native.source_id() == RUST.SOURCE_ID
    monkeypatch.setattr(native, "source_id", lambda: "outdated")
    with pytest.raises(RuntimeError, match="Устаревшее"):
        native._load()


@pytest.mark.integration
def test_installed_package_runs_with_its_native_extension(tmp_path):
    package = tmp_path / "cleaner"
    shutil.copytree(PACKAGE, package, ignore=shutil.ignore_patterns("__pycache__"))
    env = dict(os.environ, PYTHONUTF8="1")
    command = [sys.executable, "-B", "-c", "import sys; from cleaner.native import rust; "
               "assert rust.SOURCE_ID == sys.argv[1]; from cleaner.__main__ import main; "
               "sys.exit(main(['verify']))", RUST.SOURCE_ID]
    subprocess.run(command, cwd=tmp_path, env=env, check=True, capture_output=True, timeout=20)
    (package / "_native" / native.BINARY.name).unlink()
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, timeout=20)
    assert result.returncode != 0
    assert "Ядро Rust не собрано" in result.stderr.decode("utf-8")


def test_agent_history_recognizes_existing_conversations_and_blocks():
    secret = bytes(range(32))
    node = {"text": "пример 🌟", "cache_control": {"type": "ephemeral"}, "part": ["q", 1.0, False]}
    chat = ledger.chat_secret(secret)
    conversation = ledger.conversation_secret(secret)
    assert ledger.block_digest(chat, "anthropic", "user", "text", node) == (
        "c79669e2b45d369dffda0f4e85e50d0bb32e74d8472cb72cf348ed7a4e560959"
    )
    assert [ledger.conversation_id(conversation, "key", node, session=session, epoch=epoch)
            for session, epoch in (("", 0), ("", 3), ("пример", 0), ("пример", 3))] == [
                "272be949c11e824f853cbd1815629d4fa48493396e2dd133cc972af359f54cb5",
                "5e4feb4b036d1899ef4497bc947ac07edfc80891af256a297498b941ad17b5a2",
                "b5c5777ebeb142f18e1129c27a13128c9e00487c64f3d8e2eae70072babc3c02",
                "b5c5777ebeb142f18e1129c27a13128c9e00487c64f3d8e2eae70072babc3c02",
            ]


def test_chat_round_trip_preserves_labels_across_writes(repo):
    user = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(user, "Тема")
    state, version = repo.load_state(chat)
    result = pipeline.sanitize(state, selfcheck.TEXT, Settings())
    repo.commit_chat(chat, state, version, [repository.Item("old", 0, "input", selfcheck.TEXT, result.sanitized)])
    state, version = repo.load_state(chat)
    assert repo.item(chat, "old").original == selfcheck.TEXT
    assert result.sanitized == pipeline.sanitize(state, selfcheck.TEXT, Settings()).sanitized
    repo.rename_chat(chat, "Тема 2")
    second = pipeline.sanitize(state, "phone: 89161234567", Settings())
    repo.commit_chat(chat, state, version, [repository.Item("new", 0, "input", "пример", second.sanitized)])
    assert repo.item(chat, "new").sanitized == second.sanitized
    state, _ = repo.load_state(chat)
    assert repo.chats(user)[0].title == "Тема 2"
    assert restore.restore(state, second.sanitized, Settings()).text == "phone: 89161234567"


@pytest.mark.integration
def test_imports_key_export_written_by_the_previous_engine():
    key, phrase = bytes(range(32)), "длинная тестовая фраза 🔑"
    existing = base64.b64decode(
        "Q0xFQU5FUktFWTKOjyLqi21RaaNw5jkouuETSZQGt+0q5agoZ3ynxuy/ygPItOlAg"
        "JMzzWW0VuJb3LG8a/g3dEiOdgGkSgdee/wonDfBruUSBzOZUX4H"
    )
    assert crypto.import_key(existing, phrase) == key


def test_native_restoration_stops_at_byte_limit(state, settings):
    cleaned = pipeline.sanitize(state, "письмо проба@тест.рф", settings)
    token = cleaned.spans[0].surrogate
    with pytest.raises(restore.RestoreLimit):
        restore.originals(state, settings, max_bytes=len("проба@тест.рф".encode()))(token * 10)


@pytest.mark.parametrize("style", ["angle", "square"])
def test_pipeline_restores_each_turn_and_protects_unknown_labels(style):
    state = ChatState(f"native-test-{style}", bytes(range(32)), label_style=style)
    settings = Settings(always=(DictEntry(T.TERM, "Проект Сёмга", ("Иван Иван",)),))
    try:
        for text, strict in (
            (selfcheck.TEXT, False),
            ("🌱 Проект Се\u0308мга;\u200b Иван Иван Иван. Повторно 10.20.30.40, 89005550102", False),
            ("export SAMPLE='Пример#1'\r\nFLAG=1 #комментарий", True),
            ("srv1.corp.contoso.ru 2a00:1450:4010::65 10.0.0.1/16 00:11:22:33:44:55", False),
        ):
            result = pipeline.sanitize(state, text, settings, strict_config=strict)
            assert result.deliverable and result.sanitized != text
            expected = text.replace("89005550102", "+7 (900) 555-01-02")
            assert restore.originals(state, settings, exact=True)(result.sanitized) == expected
        assert restore.restore(state, "<TERM_987>", settings).text == "<TERM_987>"
        assert leakcheck.check("Письмо p.sidorov%40kontora-test.ru 010.020.030.040", state, settings)
    finally:
        cache.forget_chat(state.chat_id)
