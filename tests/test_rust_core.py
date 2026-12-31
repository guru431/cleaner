"""Equivalence across the native boundary. No live models, providers or keys."""
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from cleaner import native, selfcheck
from cleaner.core import cache, leakcheck, pipeline, restore, surrogates
from cleaner.core.agent import ledger
from cleaner.core.detect import merge
from cleaner.core.types import ChatState, DictEntry, EntityType as T, Policy, Settings, Surrogate
from cleaner.ingest import textfiles
from cleaner.storage import codec, crypto, repo as repository

ROOT = Path(__file__).resolve().parents[1]
RUST = native.rust
requires_rust = pytest.mark.skipif(RUST is None, reason="CLEANER_CORE=rust")


def test_gateway_comparison_keeps_last_measurable_result(tmp_path, monkeypatch):
    from tests import test_gateway_speed as speed

    history = tmp_path / "history.json"
    monkeypatch.setattr(speed, "HISTORY", history)
    request = SimpleNamespace(node=SimpleNamespace(name="sample"))
    history.write_text('{"sample": 0.015, "rust:sample": -0.008}', encoding="utf-8")
    monkeypatch.setattr(native, "rust", object())
    speed.check_and_record(request, [0.03], 0.02, 0.3)
    monkeypatch.setattr(native, "rust", None)
    speed.check_and_record(request, [0.09], 0.02, 0.3)
    for measurement in (0.01, 0.02, 0.26, 0.4):
        with pytest.raises(AssertionError):
            speed.check_and_record(request, [measurement], 0.02, 0.3)
        assert json.loads(history.read_text(encoding="utf-8")) == {
            "sample": 0.015, "rust:sample": 0.01, "python:sample": 0.07,
        }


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


def test_native_mode_fails_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("CLEANER_CORE", raising=False)
    monkeypatch.setattr(native, "BINARY", tmp_path / native.BINARY.name)
    with pytest.raises(RuntimeError, match="native/build.py"):
        native._load()
    monkeypatch.setenv("CLEANER_CORE", "python")
    assert native._load() is None
    monkeypatch.setenv("CLEANER_CORE", "typo")
    with pytest.raises(RuntimeError, match="CLEANER_CORE"):
        native._load()


@requires_rust
def test_rust_build_matches_sources_and_all_entity_types(monkeypatch):
    assert set(RUST.TYPES.split("|")) == {t.value for t in T}
    assert native.source_id() == RUST.SOURCE_ID
    monkeypatch.setattr(native, "source_id", lambda: "outdated")
    with pytest.raises(RuntimeError, match="Устаревшее"):
        native._load()


@pytest.mark.integration
@requires_rust
def test_installed_package_runs_with_its_native_extension(tmp_path):
    package = tmp_path / "cleaner"
    shutil.copytree(native.PACKAGE, package, ignore=shutil.ignore_patterns("__pycache__"))
    env = {key: value for key, value in os.environ.items() if key != "CLEANER_CORE"}
    env["PYTHONUTF8"] = "1"
    command = [sys.executable, "-B", "-c", "import sys; from cleaner.native import rust; "
               "assert rust.SOURCE_ID == sys.argv[1]; from cleaner.__main__ import main; "
               "sys.exit(main(['verify']))", RUST.SOURCE_ID]
    subprocess.run(command, cwd=tmp_path, env=env, check=True, capture_output=True, timeout=20)
    (package / "_native" / native.BINARY.name).unlink()
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, timeout=20)
    assert result.returncode != 0
    assert "Ядро Rust не собрано" in result.stderr.decode("utf-8")


@requires_rust
def test_agent_history_recognizes_existing_conversations_and_blocks(monkeypatch):
    def fingerprints():
        secret = bytes(range(32))
        node = {"text": "пример 🌟", "cache_control": {"type": "ephemeral"}, "part": ["q", 1.0, False]}
        chat = ledger.chat_secret(secret)
        conversation = ledger.conversation_secret(secret)
        return (
            chat, conversation, ledger.block_digest(chat, "anthropic", "user", "text", node),
            [ledger.conversation_id(conversation, "key", node, session=session, epoch=epoch)
             for session, epoch in (("", 0), ("", 3), ("пример", 0), ("пример", 3))],
        )

    actual = fingerprints()
    monkeypatch.setattr(ledger, "rust", None)
    assert actual == fingerprints()


@requires_rust
def test_chat_round_trip_between_engines(repo, monkeypatch):
    # Existing rows, a subsequent native write and the reverse direction.
    key = bytes(range(32))
    aad = "поле:1"
    with monkeypatch.context() as patch:
        patch.setattr(crypto, "rust", None)
        patch.setattr(codec, "rust", None)
        patch.setattr(repository, "rust", None)
        user = repo.create_user("test", "hash", "user")
        chat = repo.create_chat(user, "Тема")
        state, version = repo.load_state(chat)
        result = pipeline.sanitize(state, selfcheck.TEXT, Settings())
        repo.commit_chat(chat, state, version, [repository.Item("old", 0, "input", selfcheck.TEXT, result.sanitized)])
        token = crypto.seal_token(key, b"example", aad)
    assert crypto.unseal_token(key, token, aad) == b"example"
    state, version = repo.load_state(chat)
    assert repo.item(chat, "old").original == selfcheck.TEXT
    assert result.sanitized == pipeline.sanitize(state, selfcheck.TEXT, Settings()).sanitized
    repo.rename_chat(chat, "Тема 2")
    second = pipeline.sanitize(state, "phone: 89161234567", Settings())
    repo.commit_chat(chat, state, version, [repository.Item("new", 0, "input", "пример", second.sanitized)])
    token = crypto.seal_token(key, b"example", aad)
    with monkeypatch.context() as patch:
        patch.setattr(crypto, "rust", None)
        patch.setattr(codec, "rust", None)
        patch.setattr(repository, "rust", None)
        assert repo.item(chat, "new").sanitized == second.sanitized
        assert crypto.unseal_token(key, token, aad) == b"example"
        state, _ = repo.load_state(chat)
        assert repo.chats(user)[0].title == "Тема 2"
        assert restore.restore(state, second.sanitized, Settings()).text == "phone: 89161234567"


@requires_rust
@pytest.mark.integration
def test_key_exports_interoperate(monkeypatch):
    key, phrase = bytes(range(32)), "длинная тестовая фраза 🔑"
    new = crypto.export_key(key, phrase)
    with monkeypatch.context() as patch:
        patch.setattr(crypto, "rust", None)
        assert crypto.import_key(new, phrase) == key
        existing = crypto.export_key(key, phrase)
    assert crypto.import_key(existing, phrase) == key


@requires_rust
def test_text_decoding_and_warnings_match_python(monkeypatch):
    log = "Письмо теста 🚩\r\n".encode()
    files = [b"", b"\xef\xbb\xbf" + log, log + b"\xd0", b"\xff\xfe\x00", b"\x00"*80, b"\x98",
             b"x" * 4100 + "строка".encode("cp866"), b"\xef\xbb\xbf\xfe", b"\xe8"]
    for codec in ["utf-8", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "cp1251", "cp866"]:
        files.append("текст\r\nсамолёт".encode(codec))
    for codec in ["cp1251", "cp866"]:
        files.extend([log + "ошибка службы\r\n".encode(codec) + log,
                      bytes(i for i in range(128, 256) if codec == "cp866" or i != 0x98)])

    def decode(blob, requested):
        warnings = set()
        try:
            return textfiles.decode(blob, warnings=warnings, encoding=requested), warnings
        except textfiles.NotText as exc:
            return None, str(exc)

    for data in files:
        for selected in ("", "utf-8", "cp866", "cp1251", "other"):
            result = decode(data, selected)
            with monkeypatch.context() as patch:
                patch.setattr(textfiles, "rust", None)
                assert result == decode(data, selected)


@requires_rust
def test_surrogate_boundaries_match_python(state, monkeypatch):
    state.surrogates.update({
        "<TERM_1>": Surrogate("a"),
        "host-1": Surrogate("b", "server", "host"),
        "domain-1.example": Surrogate("c", "office.test", "host"),
        "host-1.domain-1.example": Surrogate("b", "server.office.test", "host"),
        "10.1.2.3": Surrogate("d", "10.0.0.3", "ip"),
        "2001:db8:1::1": Surrogate("e", "fd00::1", "ip6"),
        "02:00:00:00:00:01": Surrogate("f", "00:11:22:33:44:55", "mac"),
    })
    values = [
        "host-1.domain-1.example", r"\bhost-1\.domain-1\.example", r"\\bhost-1\\.domain-1\\.example",
        "HOST-1", "domain-1.example", "10.1.2.3", "10.1.2.3/24", r"10\.1\.2\.3", "2001:0DB8:1::1",
        "02:00:00:00:00:01", "0200.0000.0001", "<TERM_1>",
    ]
    samples = [f"📄 {before}{v}{after}" for v in values
               for before in ("", "user%40", "user@", "Source:", "x", "1.", "%2F", "_", "-")
               for after in ("", ":22", ":", "._", "1", ".com", "/64", "/99x", "x")]

    def hits():
        cache.forget_chat(state.chat_id)
        try:
            return [[(h.start(), h.end(), h.key) for h in finder.finditer(text)]
                    for finder in (surrogates.Finder(state), surrogates.Finder(state, True)) for text in samples]
        finally:
            cache.forget_chat(state.chat_id)

    actual = hits()
    monkeypatch.setattr(surrogates, "rust", None)
    expected = hits()
    differences = [(s, a, b) for s, a, b in zip(samples * 2, actual, expected, strict=True) if a != b]
    assert not differences, differences[:10]


@requires_rust
def test_native_restoration_stops_at_byte_limit(state, settings):
    cleaned = pipeline.sanitize(state, "письмо проба@тест.рф", settings)
    token = cleaned.spans[0].surrogate
    with pytest.raises(restore.RestoreLimit):
        restore.originals(state, settings, max_bytes=len("проба@тест.рф".encode()))(token * 10)


@requires_rust
def test_pipeline_parity_across_turns(monkeypatch):
    def transcript(style):
        state = ChatState(f"native-test-{style}", bytes(range(32)), label_style=style)
        settings = Settings(always=(DictEntry(T.TERM, "Проект Сёмга", ("Иван Иван",)),))
        log = []
        for text, strict in [
            (selfcheck.TEXT, False),
            ("🌱 Проект Се\u0308мга;\u200b Иван Иван Иван. Повторно 10.20.30.40, 89005550102", False),
            ("export SAMPLE='Пример#1'\r\nFLAG=1 #комментарий", True),
            ("srv1.corp.contoso.ru 2a00:1450:4010::65 10.0.0.1/16 00:11:22:33:44:55", False),
        ]:
            result = pipeline.sanitize(state, text, settings, strict_config=strict)
            answer = result.sanitized + " / &lt;email_01&gt; / <TERM_987> / https://example.test/?x=<EMAIL_1>"
            log.append((result.sanitized, result.deliverable, result.notices,
                        [(s.start, s.end, s.surrogate, s.held, s.validated) for s in result.spans],
                        restore.restore(state, answer, settings, raw_marks=True),
                        restore.originals(state, settings, exact=True)(result.sanitized)))
        leaked = "Письмо p.sidorov%40kontora-test.ru 010.020.030.040 (900) 555-01-02"
        log.append([(s.start, s.end) for s in leakcheck.check(leaked, state, settings)])
        cache.forget_chat(state.chat_id)
        return log

    for style in ("angle", "square"):
        actual = transcript(style)
        with monkeypatch.context() as patch:
            for name, module in list(sys.modules.items()):
                if name.startswith("cleaner.core.") and module is not None and vars(module).get("rust") is RUST:
                    patch.setattr(module, "rust", None)
            assert transcript(style) == actual


@requires_rust
def test_random_overlaps_and_policies_match_reference(monkeypatch):
    from cleaner.core.detect.base import DetectContext
    from cleaner.core.types import Span

    rng = random.Random(984)
    text = "a@b.test а б в test"
    kinds = [T.SECRET, T.TERM, T.PHONE, T.EMAIL, T.DOMAIN, T.IP]
    for _ in range(250):
        settings = Settings(policies={k: rng.choice(list(Policy)) for k in kinds})
        ctx = DetectContext(settings, unmask=frozenset({"a", "в", "test"}))
        spans = []
        for _ in range(rng.randrange(1, 15)):
            a, b = sorted(rng.sample(range(len(text) + 1), 2))
            spans.append(Span(a, b, rng.choice(kinds), rng.choice(["manual", "dict", "ner", "rules", "llm"]),
                              validated=rng.choice([True, False]), searchable=rng.choice([True, False])))
        actual = merge.merge(text, spans, ctx)
        with monkeypatch.context() as patch:
            patch.setattr(merge, "rust", None)
            assert actual == merge.merge(text, spans, ctx)
