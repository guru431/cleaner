"""Rust-backed server processing contracts using synthetic input."""
import io
import re
import zipfile
from pathlib import PurePath
from types import SimpleNamespace

import pytest

from cleaner import native, service
from cleaner.core import pipeline, restore
from cleaner.core.detect import ner_models
from cleaner.core.detect.base import StrictConfigError
from cleaner.core.types import ChatRule, EntityType as T, Span
from cleaner.ingest import extract, visible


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


def test_hidden_style_without_id_is_still_hidden():
    remaining = []
    root = SimpleNamespace(iter=lambda _: iter(remaining))
    run = SimpleNamespace(font=SimpleNamespace(hidden=None, spec_vanish=False))
    remaining.append(SimpleNamespace(style=None, iterancestors=lambda _: iter(()), getparent=lambda: remaining))
    styles = {None: SimpleNamespace(style_id=None, font=SimpleNamespace(hidden=True))}
    assert native.rust.visible_runs(root, styles, lambda *_: run, "r", "p", None, False) == 1
    assert not remaining


@pytest.mark.parametrize(("filename", "expected"), [
    ("..png", int(PurePath("..png").suffix == ".png")),
    (".jpg", 0),
    ("file.PNG", 1),
    ("photo.jpeg", 1),
])
def test_office_picture_extensions_follow_host_path_rules(filename, expected):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"word/media/{filename}", b"example")
    _, pictures, _, _ = extract._check_package(buffer.getvalue(), "docx", 100)
    assert pictures == expected


def test_excluded_input_with_invalid_cached_type_is_refused():
    history = [
        service.Item("a", 1, "input", "Тест", "", meta={"layers": ["ner"]},
                     model_spans=[{"type": "UNKNOWN", "source": "ner", "start": 0, "end": 4}]),
        service.Item("b", 2, "input", "Вопрос", "Вопрос"),
    ]
    chat = SimpleNamespace(_enabled=lambda _: {"ner": True})
    with pytest.raises(ValueError):
        service.ChatService._turns(chat, "c", history, frozenset({1}))


def test_gliner_reuses_windows_without_reusing_character_offsets():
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


def test_csv_dialect_and_field_boundaries():
    assert 'one;"two"' in visible.csv_table('a;b\r\n"one;""two""";"x\ny"\n')
    assert "1" in visible.csv_table("\r\na\tb\r\n1\t2\n")


def test_stream_openers_at_every_split():
    values = [
        '😀 <style>url("a")</style > [з](a(b))',
        ' <a href="x\n<EMAIL_1>" src = "x ',
        '[x]: \r\n > <https://example.test/>\r\n',
        'url(abc) image-set("a", "b") @import /*a*/"url"',
        r'my_url(a) u\72 l(b) @\69 mport/',
    ]

    for value in values:
        for i in range(len(value) + 1):
            prefix = value[:i]
            for limit in (1, 256):
                links = restore.link_spans(prefix, i, limit)
                if links is not None:
                    assert all(0 <= start < i and (end is None or start < end <= i) for start, end, _ in links)
                endings = restore.open_ends(prefix, links)
                assert len(endings) == len(set(endings))
                pending = restore.pending_opener(prefix)
                assert pending is None or 0 <= pending[0] < i


def test_cached_models_round_trip_and_audit_projection():
    item = service.Item("e", 1, "input", "Тест", "", meta={"layers": ["ner", "llm"], "kind": "text"},
                        model_spans=[{"start": 0, "end": 4, "type": "PERSON", "source": "ner"},
                                     {"start": 0, "end": 4, "type": "TERM", "source": "llm", "score": "0.91115"}])
    result = pipeline.SanitizeResult("", [], model_spans=[Span(0, 4, T.TERM, "llm", 0.91115)])

    def run():
        return service._cached_layers(item, {"llm": True}), service._model_spans(result)

    actual = run()
    assert "Тест" not in repr(actual)
    assert actual[1][0]["score"] == 0.9112
