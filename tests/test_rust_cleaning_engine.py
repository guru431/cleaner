"""Synthetic tests for the Rust scanner and the host model boundary."""
import re
from types import SimpleNamespace

import pytest

from cleaner.core import leakcheck
from cleaner.core.detect import ner_models, secrets
from cleaner.core.detect.base import DetectContext
from cleaner.core.types import Entity, EntityType as T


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
