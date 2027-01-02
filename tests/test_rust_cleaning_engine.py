"""Synthetic tests for the Rust scanner and the host model boundary."""
import re
from types import SimpleNamespace

import pytest

from cleaner.core import leakcheck
from cleaner.core.detect import ner_models, secrets
from cleaner.core.detect.base import DetectContext
from cleaner.core.types import Entity, EntityType as T


def test_native_spans_keep_type_identity_and_layer_flags(settings):
    from copy import deepcopy

    from cleaner.core.detect import credentials, dictionary, infra, orgs, rules
    from cleaner.core.types import Span

    ctx = DetectContext(settings)
    sample = '🍃 ООО «Пример» example@example.org 10.1.2.3 login=person42'
    for detector in (orgs, rules, infra, credentials):
        hits = detector.detect(sample, ctx)
        assert hits
        for hit in hits:
            assert isinstance(hit, Span) and hit.type is T(hit.type.value)
            assert hit.source == detector.name and hit.score == 1
            assert {deepcopy(hit), hit} == {hit}
    known = DetectContext(settings, known=(("example", T.TERM),), manual=(("sample", T.ORG, "none"),))
    assert set(dictionary.detect("example sample", known)) == {
        Span(0, 7, type=T.TERM, source="dict"), Span(8, 14, T.ORG, "manual"),
    }
    spans = secrets.detect_config("TOKEN=abc # note")
    assert spans == [Span(6, 9, T.SECRET, "secrets", searchable=False),
                     Span(11, 16, T.SECRET, "secrets", searchable=False)]


def test_stream_and_edit_preserve_unicode_marks_and_link_guard(state, settings):
    from cleaner.core import restore
    from cleaner.core.pipeline import sanitize

    email = "sample@example.org"
    label = sanitize(state, email, settings).sanitized
    link = rf'background: u\72 l("https://outside.test/{label}")'
    answer = f"🍃 {email} {link}"
    stream = restore.StreamRestorer(state, settings)
    for chunk in (f"🍃 {label} background: u\\72 ", f'l("https://outside.test/{label}', '")'):
        stream.feed(chunk)
    result = stream.finish()
    assert result.text == answer
    assert result.counters["foreign_links"] == 1
    marks = restore.retained_segments(answer, "Новый " + answer, result.segments)
    assert marks[0] == restore.Segment(8, 8 + len(email), "restored", type=None)
    assert marks[1].kind == "foreign_link"


def test_nested_policy_survives_native_merge_and_cached_replay(state, settings):
    from dataclasses import replace

    from cleaner.core.detect import dictionary
    from cleaner.core.entities import ops
    from cleaner.core.pipeline import Layers, sanitize
    from cleaner.core.types import Policy, Span

    text = "🍃 один два"
    ops.mask(state, "один два", T.TERM)
    settings = replace(settings, policies={**settings.policies, T.PERSON: Policy.BLOCK})
    cached = (Span(2, 6, T.PERSON, "ner", .8),)
    result = sanitize(state, text, settings, Layers(cached=cached), detectors=(dictionary,))
    [hit] = result.spans
    assert not result.deliverable and result.blocked == [hit]
    assert hit.held == (T.PERSON,) and hit.held[0] is T.PERSON
    assert state.surrogate_held[hit.surrogate] == hit.held
    assert not sanitize(state, hit.surrogate, settings).deliverable


def test_plugin_positions_survive_whitespace_compression_and_repeat_limit(settings, monkeypatch):
    pattern = re.compile(r'="synthetic[A-Z]+"')
    monkeypatch.setattr(secrets, "_library_rules", lambda: ((pattern, False),))
    monkeypatch.setattr(secrets, "_REPEATS", 1)
    text = '🍃  ="syntheticA"   ="syntheticB"   syntheticA\r\n  ="syntheticC"'
    hits = secrets.detect(text, DetectContext(settings))
    assert [(text[s.start:s.end], s.validated) for s in hits] == [
        ("syntheticA", True), ("syntheticA", True), ("syntheticB", True), ("syntheticC", True)
    ]


def test_rubert_reuses_identical_inputs_with_original_offsets_only_in_this_document():
    calls, progress = [], []

    def preprocess(*_args, **_kwargs):
        for offset in (0, 3):
            yield {"offset": offset, "input_ids": SimpleNamespace(numpy=lambda: memoryview(b"same"))}

    def forward(chunk):
        calls.append(chunk.pop("offset"))
        return {"logits": "prediction"}

    def postprocess(outputs):
        assert [out["logits"] for out in outputs] == ["prediction", "prediction"]
        return [{"start": row["offset"], "end": row["offset"] + 1, "entity_group": "name", "score": .9}
                for row in outputs]

    tagger = object.__new__(ner_models.RubertTagger)
    tagger._pipe = SimpleNamespace(
        _preprocess_params={}, _postprocess_params={}, tokenizer=SimpleNamespace(model_input_names=("input_ids",)),
        preprocess=preprocess, forward=forward, postprocess=postprocess,
    )
    for _ in range(2):
        hits = tagger.tag("🌿  🌿", progress=lambda *args: progress.append(args))
        assert [hit.start for hit in hits] == [0, 3]
    assert calls == [0, 0]
    assert progress == [("RuBERT", 1, 2), ("RuBERT", 2, 2)] * 2


def test_incomplete_gliner_batch_aborts_before_projection():
    tagger = object.__new__(ner_models.GlinerTagger)
    tagger._model = SimpleNamespace(
        config=SimpleNamespace(max_len=2), data_processor=SimpleNamespace(words_splitter=lambda _: [("x", 0, 1)]),
        inference=lambda *_args, **_kwargs: [],
    )
    with pytest.raises(ValueError, match="GLiNER"):
        tagger.tag("x")


def test_mutating_a_form_invalidates_both_base_and_incremental_leak_index(state, settings):
    state.entities["one"] = Entity("one", T.TERM, 1, "abc", "alpha", "manual", ["alpha"])
    assert leakcheck.check("alpha", state, settings)
    state.entities["two"] = Entity("two", T.TERM, 2, "def", "beta", "manual", ["beta"])
    assert leakcheck.check("beta", state, settings)
    state.entities["one"].forms[:] = ["gamma"]
    assert not leakcheck.check("alpha", state, settings)
    assert [hit.entity_id for hit in leakcheck.check("gamma beta", state, settings)] == ["one", "two"]
