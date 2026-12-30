"""Detect exactly the same ordered spans as the reference on synthetic server input."""
import json
from types import SimpleNamespace

import pytest

from cleaner import native
from cleaner.core import match, pipeline, risk, validators
from cleaner.core.detect import credentials, dictionary, infra, llm, ner, orgs, rules, secrets
from cleaner.core.detect.base import DetectContext
from cleaner.core.detect.merge import MergedSpan
from cleaner.core.types import EntityType as T, Policy, Settings

pytestmark = pytest.mark.skipif(native.rust is None, reason="CLEANER_CORE=rust")


def test_detector_capture_and_classification_parity(monkeypatch):
    context = DetectContext(
        Settings(never=frozenset({"docs.example.org"})),
        known=(("example.test", T.DOMAIN), ("7707083893", T.INN), ("+7 (900) 555-01-02", T.PHONE)),
        manual=(("проект", T.TERM, "none"),),
        issued_domains=frozenset({"domain-1.example", "<org_1>"}), issued_names=frozenset({"host-1"}),
    )
    cases = (
        "пароль: это " * 12,
        "🌲 пароль от теста — это яблоко; token=token=Zy1.2;User ID=web",
        "🔒 password=Pаss[2])) и --password тест17, затем sshpass -p 'xyz!'",
        "DB_USER=ivanov\ncurl -u petrov:Sample456!\nAccount Name: ivanov\nAccount Domain: BUREAU\n",
        "обычный код 826315, код ошибки 80070005, отказ, пароль 12345678, токен abcd-1234-Efgh-9012-Ijkl",
        "BEGIN PRIVATE KEY\nComment: sample\n\n0123456789ABCDEF\n----END PRIVATE KEY----",
        "tagBEGIN BEGIN PRIVATE KEY\n0123456789ABCDEF\n",
        "----BEGIN PRIVATE KEY----\nabc\nxEND END PRIVATE KEY\nxyz",
        "APİ_KEY=Проверка123\nAPı_key=12345678\nuser=demo.ubuntu",
        "Путь C:\\Users\\Пётр Тестов\\x и example\\ivanov. /personal/ivanov_example_com/",
        r"🌿 https://north.blob.core.windows.net/ host-1\.example\.test, srv02.<ORG_1>.domain-1.example",
        "📒 IP=167838216, IPv6:2a00:1:2::3, 10.77.0.0/16, MAC:0a0b0c0d0e0f, version 1.2.3.4",
        "ОАО «Тестовые сады». Проект, тел. 8—900—555—01—02; ИНН 77 07 08 38 93, born February 29th, 2000",
        "дата рождения 29.02.1900, д.р. 29.02.00, серия 12 34 номер 567890",
        "Почта ivanov%40example.org, карта 4111—1111—1111—1111, СНИЛС 112-233-445 95",
    )
    layers = (rules, secrets, credentials, infra, orgs, dictionary)

    def spans():
        dictionary.clear_cache()
        try:
            return {(layer.__name__, text): layer.detect(text, context) for layer in layers for text in cases}
        finally:
            dictionary.clear_cache()

    actual = spans()
    for module in (*layers, match, validators):
        monkeypatch.setattr(module, "rust", None)
    assert spans() == actual


@pytest.mark.parametrize("policy", list(Policy))
def test_composed_policy_and_position_parity(policy):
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
            expected = pipeline._outside(text, span, bounds, [a], ctx, original)
            assert pipeline._native_outside(text, [span], bounds, ctx, original) == expected


def test_model_boundaries_and_partial_risk(monkeypatch):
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
    for module in (ner, llm, risk):
        monkeypatch.setattr(module, "rust", None)
    assert run() == actual
    assert actual[3]["partial"] and len(actual[3]["guesses"]) == 1


def test_dictionary_gender_and_case_variants(monkeypatch):
    phrases = (
        (T.PERSON, "Смирнова Анна Петровна"),
        (T.TERM, "Проект Перечень"),
        (T.ADDRESS, "Красная площадь"),
        (T.ORG, "ООО «Садовый центр»"),
    )
    uncached = dictionary.inflected.__wrapped__
    actual = [uncached(*pair) for pair in phrases]
    monkeypatch.setattr(dictionary, "rust", None)
    assert [uncached(*pair) for pair in phrases] == actual
