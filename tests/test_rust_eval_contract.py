"""Compatibility with previously persisted, privacy-preserving eval identifiers."""
import hashlib
import hmac
import json

import pytest

from cleaner.core.types import CustomPattern, DictEntry, EntityType, Policy, Settings
from cleaner.eval import runner
from cleaner.eval.metrics import Example, GoldSpan


def test_previous_eval_identifiers_survive_migration():
    key = bytes(range(32))
    derived = hmac.digest(key, b"cleaner eval fingerprint", "sha256")
    text = "🌿\n«Пример»\t"
    sample = Example(text, (GoldSpan(3, 9, EntityType.TERM, 19, "dictionary"),), "document", "test", True)
    record = [text, [[3, 9, "TERM", 19, "dictionary", ""]], "document", "test", True]
    leaf = hashlib.sha256(json.dumps(record, ensure_ascii=False).encode()).hexdigest()
    assert runner.fingerprint([sample], key) == hmac.new(derived, leaf.encode(), "sha256").hexdigest()
    assert runner.fingerprint([sample, sample], key) == hmac.new(derived, f"{leaf}\n{leaf}".encode(), "sha256").hexdigest()

    settings = Settings(
        always=(DictEntry(EntityType.TERM, "Тест", ("Вариант",)),), never=frozenset({"z", "a"}),
        patterns=(CustomPattern("Название", r"\d+", EntityType.ORG),),
        policies={EntityType.PHONE: Policy.BLOCK}, internal_suffixes=("test",),
    )
    old = {"always": [["TERM", "Тест", ["Вариант"]]], "never": ["a", "z"],
           "patterns": [["Название", r"\d+", "ORG"]], "policies": {"PHONE": "block"},
           "internal_suffixes": ["test"]}
    serialized = json.dumps(old, ensure_ascii=False, sort_keys=True).encode()
    assert runner.settings_fingerprint(settings, key) == hmac.new(derived, serialized, "sha256").hexdigest()


def test_jsonl_normalizes_signed_entity_numbers_without_truncating_ids(tmp_path):
    record = {"text": "Я🌿", "spans": [
        {"start": 0, "end": 1, "type": "PERSON", "entity": "+000" + str(2**90)},
        {"start": 1, "end": 2, "type": "PERSON", "entity": 2**90},
    ]}
    path = tmp_path / "synthetic.jsonl"
    row, = runner.jsonl_examples(path, data=json.dumps(record).encode())
    assert [span.entity for span in row.spans] == [2**90, 2**90]
    record["spans"][1]["type"] = "TERM"
    with pytest.raises(ValueError, match="строка JSONL 2: неверный тип") as error:
        runner.jsonl_examples(path, data=b"\n" + json.dumps(record).encode())
    assert record["text"] not in str(error.value)
