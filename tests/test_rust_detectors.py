"""Rust detector contracts on synthetic server input."""
import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from cleaner.core import pipeline, risk
from cleaner.core.detect import dictionary, llm, ner
from cleaner.core.detect.base import DetectContext
from cleaner.core.detect.merge import MergedSpan
from cleaner.core.types import EntityType as T, Policy, Settings


def test_ner_load_publishes_only_a_complete_pair_and_retries(tmp_path, monkeypatch, caplog):
    from cleaner.core.detect import ner_models
    from cleaner.core.detect.base import DetectorError

    calls = []

    def tagger(path):
        calls.append(path.name)
        if len(calls) == 2:
            raise RuntimeError("synthetic private detail")
        return path.name

    first, second = ner_models.RUBERT_DIR, ner_models.GLINER_DIR
    monkeypatch.setattr(ner_models, "RubertTagger", tagger)
    monkeypatch.setattr(ner_models, "GlinerTagger", tagger)
    models = ner_models.NerModels(tmp_path)
    (tmp_path / first).mkdir()
    with pytest.raises(DetectorError, match="модели не загружены"):
        models.layer()
    assert not calls
    (tmp_path / second).mkdir()
    with pytest.raises(DetectorError, match="models verify") as error:
        models.layer()
    assert "synthetic private detail" not in str(error.value) + caplog.text
    with ThreadPoolExecutor(max_workers=4) as pool:
        layers = list(pool.map(lambda _: models.layer(), range(8)))
    assert all(layer is layers[0] for layer in layers)
    assert layers[0].taggers == (first, second)
    assert calls == [first, second, first, second]


@pytest.mark.parametrize("policy", list(Policy))
def test_composed_policy_offsets_exclude_previously_issued_spans(policy):
    def original(value):
        return value.replace("domain-1.example", "desk.example.test")

    for value, kind in (
        ("ivanov@domain-1.example", T.EMAIL), ("postmaster%40domain-1.example", T.EMAIL),
        (r"mail\.portal\.domain-1.example", T.HOST), ("OU=Ops,DC=domain-1.example", T.DN),
        ("domain-1.example", T.TERM), ("domain-1.example.branch", T.HOST),
    ):
        text = "🍎 " + value
        a = text.index("domain-1.example")
        bounds = [(a, a + len("domain-1.example"))]
        for rule in ((), ((2, 6, T.TERM),)):
            ctx = DetectContext(Settings(policies={T.EMAIL: policy, T.TERM: Policy.BLOCK}))
            span = MergedSpan(2, len(text), kind, ("dict",), ruled=rule, mail=kind is T.EMAIL)
            detected = pipeline._native_outside(text, [span], bounds, ctx, original)
            assert all(2 <= hit.start < hit.end <= len(text) for hit in detected)
            if kind is T.TERM and value == "domain-1.example":
                assert not detected


def test_model_boundaries_and_partial_risk():
    text = "🍓 Тестов, ул. Садовая 12, слово4test"
    tags = [
        ner.Found(-1, 2, "name", 1), ner.Found(2, 8, "LAST_NAME", 0.9),
        ner.Found(11, 22, "STREET", 0.5), ner.Found(22, 24, "HOUSE", 0.95),
        ner.Found(26, 31, "name", 0.62),
    ]
    model = ner.NerLayer([SimpleNamespace(tag=lambda _: tags)])
    reply = json.dumps({"guesses": [
        {"kind": "person", "guess": " Тестов ", "clue": "Тестов"},
        {"kind": "person", "guess": "тестов", "clue": "выдумка"},
        {"kind": "org", "guess": "Ромашка", "clue": 5},
    ]})
    completer = SimpleNamespace(complete=lambda *args, **kwargs: reply)

    def run():
        found = model.detect(text)
        return (found, ner.visible(text, found), ner.windows(text, 3, 1),
                risk.to_dict(risk.check(completer, text)), llm.chunks(text, 18, 3))

    actual = run()
    assert all(0 <= span.start < span.end <= len(text) for span in actual[0])
    assert actual[3]["partial"] and len(actual[3]["guesses"]) == 1


def test_dictionary_gender_and_case_variants():
    phrases = (
        (T.PERSON, "Смирнова Анна Петровна"),
        (T.TERM, "Проект Перечень"),
        (T.ADDRESS, "Красная площадь"),
        (T.ORG, "ООО «Садовый центр»"),
    )
    uncached = dictionary.inflected.__wrapped__
    person, project, address, organization = [set(uncached(*pair)) for pair in phrases]
    assert person and project and address and not organization
    assert "смирновой анны петровны" in {form.casefold() for form in person}
