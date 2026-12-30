"""Differential checks for processing on the server. No external files or clients."""
import io
import random
import re
import zipfile
from collections import Counter
from types import SimpleNamespace

import pytest

from cleaner import native, service
from cleaner.core import pipeline, restore
from cleaner.core.detect import merge, ner_models
from cleaner.core.detect.base import StrictConfigError
from cleaner.core.types import ChatRule, EntityType as T, Span
from cleaner.eval import coverage, datasets, metrics, runner
from cleaner.ingest import extract, visible

pytestmark = pytest.mark.skipif(native.rust is None, reason="CLEANER_CORE=rust")


def test_strict_config_fails_before_second_pass(state, settings):
    state.rules.append(ChatRule("unmask", "SyntheticValue"))
    layers = pipeline.Layers(llm=SimpleNamespace(find=lambda *_: pytest.fail("uncovered .env value")))
    with pytest.raises(StrictConfigError, match="открытым"):
        pipeline.sanitize(state, "TOKEN=SyntheticValue", settings, layers, strict_config=True)


def test_separator_characters_reserve_both_label_styles(state, settings):
    result = pipeline.sanitize(state, "EMAIL\x1c_1 a@b.example", settings)
    assert {"<EMAIL_1>", "[[EMAIL_1]]"} <= state.reserved_names
    assert result.spans[0].surrogate == "<EMAIL_2>"
    assert restore.restore(state, "<EMAIL_\x1f2>", settings).text == "a@b.example"


def test_legacy_unclassified_metadata(monkeypatch, tmp_path):
    row = SimpleNamespace(text="x", metadata={"scenario": None},
                          spans=[{"start": 0, "end": 1, "entity": 1, "type": "SECRET",
                                  "origin": None, "secret_context": None}])
    examples = runner.jsonl_examples(tmp_path / "synthetic.jsonl", data=(
        b'{"text":"x","spans":[{"start":0,"end":1,"entity":1,"type":"SECRET","origin":null,"secret_context":null}]}'
    ))

    def run():
        return metrics.evaluate(examples, lambda _: []), coverage.matrix([row])

    actual = run()
    monkeypatch.setattr(metrics, "rust", None)
    monkeypatch.setattr(coverage, "rust", None)
    assert run() == actual


def test_hidden_style_without_id_is_still_hidden():
    remaining = []
    root = SimpleNamespace(iter=lambda _: iter(remaining))
    run = SimpleNamespace(font=SimpleNamespace(hidden=None, spec_vanish=False))
    remaining.append(SimpleNamespace(style=None, iterancestors=lambda _: iter(()), getparent=lambda: remaining))
    styles = {None: SimpleNamespace(style_id=None, font=SimpleNamespace(hidden=True))}
    assert native.rust.visible_runs(root, styles, lambda *_: run, "r", "p", None, False) == 1
    assert not remaining


def test_office_picture_extensions_follow_host_path_rules(monkeypatch):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path in ["word/media/..png", "word/media/.jpg", "word/media/file.PNG", "word/media/photo.jpeg"]:
            archive.writestr(path, b"example")
    data = buffer.getvalue()
    actual = extract._check_package(data, "docx", 100)
    monkeypatch.setattr(extract, "rust", None)
    assert extract._check_package(data, "docx", 100) == actual


def test_excluded_input_with_invalid_cached_type_is_refused(monkeypatch):
    history = [
        service.Item("a", 1, "input", "Тест", "", meta={"layers": ["ner"]},
                     model_spans=[{"type": "UNKNOWN", "source": "ner", "start": 0, "end": 4}]),
        service.Item("b", 2, "input", "Вопрос", "Вопрос"),
    ]
    chat = SimpleNamespace(_enabled=lambda _: {"ner": True})
    for engine in (None, native.rust):
        monkeypatch.setattr(service, "rust", engine)
        with pytest.raises(ValueError):
            service.ChatService._turns(chat, "c", history, frozenset({1}))


def test_gliner_reuses_windows_without_reusing_character_offsets(monkeypatch):
    text = "🌿 Сад 🌿 Сад"

    def run():
        batches = []

        def inference(batch, *_args, **_kwargs):
            batches.append(batch)
            return [[{"start": 2, "end": 5, "label": "name", "score": .9}] if part.startswith("🌿") else []
                    for part in batch]

        tagger = object.__new__(ner_models.GlinerTagger)
        splitter = lambda s: ((m.group(), *m.span()) for m in re.finditer(r"\S+", s))
        tagger._model = SimpleNamespace(config=SimpleNamespace(max_len=2), inference=inference,
                                        data_processor=SimpleNamespace(words_splitter=splitter))
        return tagger.tag(text), batches

    result, calls = run()
    assert calls == [["🌿 Сад", "Сад 🌿"]]
    assert [row.start for row in result] == [2, 8]
    monkeypatch.setattr(ner_models, "rust", None)
    assert run() == (result, calls)


def test_csv_dialect_and_field_boundaries(monkeypatch):
    rng = random.Random(21)
    samples = ['a;b\r\n"one;""two""";"x\ny"\n', "a,b\n,c", "\r\na\tb\r\n1\t2\n", "a;b\nx;\"bad\"!"]
    samples += ["".join(rng.choices('а🌿١ \n\r\t",;', k=32)) for _ in range(250)]
    expected = [visible.csv_table(s) for s in samples]
    monkeypatch.setattr(visible, "rust", None)
    assert [visible.csv_table(s) for s in samples] == expected


def test_native_name_groups_and_reference_mentions(monkeypatch):
    cases = [
        ("И. И. Север и А. Б. Юг", ["Север", "Юг"]),
        ("Город, ул. Садовая, 12", ["Город", "Садовая", "12"]),
        ("Имя А.\u00a0Б. Имя", ["Имя", "Имя"]),
        ("Иван Иванов Пётр Петров Лев", ["Иван", "Иванов", "Пётр", "Петров", "Лев"]),
        ("😀 И. Иванов. Петров\nЮ. Югов", ["И", "Иванов", "Петров", "Югов"]),
    ]

    def run():
        for text, values in cases:
            start = 0
            pieces = []
            for i, value in enumerate(values):
                start = text.index(value, start)
                pieces.append(merge.MergedSpan(start, start + len(value), T.PERSON, ("ner",), i % 2 == 0, (value,)))
                start += len(value)
            yield merge._join_names(text, pieces)
            labels = ("CITY", "STREET", "HOUSE") if values[0] == "Город" else ["PER"] * len(values)
            yield datasets.convert(text, [(s.start, s.end, label) for s, label in zip(pieces, labels)], Counter())

    actual = list(run())
    monkeypatch.setattr(merge, "rust", None)
    monkeypatch.setattr(datasets, "rust", None)
    assert actual == list(run())


def test_stream_openers_at_every_split(monkeypatch):
    values = [
        '😀 <style>url("a")</style > [з](a(b))',
        ' <a href="x\n<EMAIL_1>" src = "x ',
        '[x]: \r\n > <https://example.test/>\r\n',
        'url(abc) image-set("a", "b") @import /*a*/"url"',
        r'my_url(a) u\72 l(b) @\69 mport/',
    ]

    def run():
        for value in values:
            for i in range(len(value) + 1):
                prefix = value[:i]
                for limit in (1, 256):
                    links = restore.link_spans(prefix, i, limit)
                    yield links, restore.open_ends(prefix, links), restore.pending_opener(prefix)

    actual = list(run())
    monkeypatch.setattr(restore, "rust", None)
    assert actual == list(run())


def test_cached_models_round_trip_and_audit_projection(monkeypatch):
    item = service.Item("e", 1, "input", "Тест", "", meta={"layers": ["ner", "llm"], "kind": "text"},
                        model_spans=[{"start": 0, "end": 4, "type": "PERSON", "source": "ner"},
                                     {"start": 0, "end": 4, "type": "TERM", "source": "llm", "score": "0.91115"}])
    result = pipeline.SanitizeResult("", [], model_spans=[Span(0, 4, T.TERM, "llm", 0.91115)])

    def run():
        return service._cached_layers(item, {"llm": True}), service._model_spans(result)

    actual = run()
    monkeypatch.setattr(service, "rust", None)
    assert actual == run()
    assert "Тест" not in repr(actual)


def test_reports_preserve_order_types_and_dictionary_evidence(monkeypatch):
    row = SimpleNamespace(text="x x y", metadata={"scenario": "agent", "checks": ["repeated"], "source": "doc"},
                          spans=[{"start": 0, "end": 1, "entity": 1, "type": "HOST"},
                                 {"start": 2, "end": 3, "entity": 1, "type": "HOST", "origin": "dictionary"},
                                 {"start": 4, "end": 5, "entity": 2, "type": "SECRET", "secret_context": "free"}])
    example = runner.example_from(row.text, row.spans, row.metadata)

    def run():
        observed = []
        report = metrics.evaluate([example] * 2, lambda _: [(0, 1, T.HOST), (4, 5, T.SECRET)],
                                  lambda titles, closed: observed.append((titles, closed)), identifiers=["d", "d"])
        assert all(isinstance(t, T) for t in report.entities)
        return report, observed, runner.summary(report), coverage.matrix([row])

    actual = run()
    monkeypatch.setattr(metrics, "rust", None)
    monkeypatch.setattr(coverage, "rust", None)
    assert actual == run()
