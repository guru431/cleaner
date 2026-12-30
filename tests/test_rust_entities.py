"""Cross-mode contracts for a complete chat pass, including retained edits and link protection."""
import random
from copy import deepcopy

import pytest

from cleaner import native
from cleaner.core import restore, surrogates
from cleaner.core.detect.merge import MergedSpan
from cleaner.core.entities import hostmap, labels, macsid, names, netmap, ops, resolve
from cleaner.core.types import ChatRule, ChatState, DictEntry, EntityType as T, Policy, Settings

pytestmark = pytest.mark.skipif(native.rust is None, reason="CLEANER_CORE=rust")


def reference(patch):
    for module in (resolve, hostmap, labels, names, netmap, macsid, ops, restore, surrogates):
        patch.setattr(module, "rust", None)


@pytest.mark.parametrize("written", [False, True])
def test_issued_table_and_link_protection_agree(monkeypatch, written):
    settings = Settings(
        always=(DictEntry(T.HOST, "srv1.sample.local", ("srv2.sample.local",)),),
        policies={T.DOMAIN: Policy.HIDE, T.SECRET: Policy.HIDE},
    )
    batches = [
        [(T.PERSON, "И. Павлов"), (T.HOST, r"srv1\.sample\.local"), (T.MAC, "aa-bb-cc-dd-ee-ff"),
         (T.IP, "010.003.002.004"), (T.IP, "fd00:abc::1"), (T.SID, "S-1-5-21-9-8-7-1000")],
        [(T.PERSON, "Павлов Иван"), (T.HOST, "SRV2.sample.local"), (T.MAC, "aabb.ccdd.eeff"),
         (T.IP, "10.3.2.4"), (T.IP, "fd00:abc::2"), (T.SID, "S-1-5-21-9-8-7-2000"), (T.EMAIL, "a@example.org")],
        [(T.HOST, "SRV2.sample.local"), (T.HOST, "srv3.sample.local"), (T.IP, "10.3.2.4"),
         (T.IP, "fd00:abc::3"), (T.SID, "S-1-5-21-9-8-7-3000"), (T.EMAIL, "a@example.org")],
    ]

    def run():
        state = ChatState("rust-chat", bytes(range(32)), written=written)
        state.rules.append(ChatRule("mask", "srv1", T.TERM))
        log = []
        for batch in batches:
            text = "🌿 host-1 domain-2 &lt;EMAIL_1&gt; "
            spans = []
            for kind, value in batch:
                spans.append(MergedSpan(len(text), len(text) + len(value), kind, ("manual",)))
                text += value + " "
            hits = resolve.Resolver(state, settings, text, frozenset({"www"})).run(text, spans)
            log.append([hit.surrogate for hit in hits])
        ids = {identifier: i for i, identifier in enumerate(state.entities)}
        entities = [(e.type, e.key, e.number, e.forms, e.parts, e.words, e.restore_rank, e.restore_value)
                    for e in state.entities.values()]
        table = [(s, ids[row.entity_id], row.original, row.kind) for s, row in state.surrogates.items()]
        slots = [(ids[k.split("|")[0]], k.split("|")[1], v) for k, v in state.issued.items()]
        answer = " ".join(log[-1]) + f" https&#58;//outside.example/?x={log[-1][-1]}"
        restored = restore.restore(state, answer, settings, raw_marks=True)
        return log, entities, table, slots, state.counters, state.net6, restored

    actual = run()
    reference(monkeypatch)
    assert run() == actual


def test_native_pass_does_not_publish_partial_results_when_a_resource_fails(state, settings, monkeypatch):
    resolver = resolve.Resolver(state, settings, "a b.c", frozenset())

    def unavailable(*_):
        raise RuntimeError("suffix lookup unavailable")

    monkeypatch.setattr(resolver, "split_name", unavailable)
    with pytest.raises(RuntimeError, match="suffix lookup unavailable"):
        resolver.run("a b.c", [MergedSpan(0, 1, T.TERM, ("manual",)), MergedSpan(2, 5, T.HOST, ("manual",))])
    assert not state.entities and not state.surrogates and not state.issued and not state.counters


def test_native_link_readings_and_character_offsets(monkeypatch):
    samples = [
        r"🌿 https\:\/\/host-1\@evil.example/a?f=&ampx=1", r"&#47;&#x002F;&notit;&NotGreaterFullEqual;",
        r"&amp;\&commat; &#x0;&#13;&#127;&#128;&#xD800;&#xFFFF;&#x110000;", "&#" + "0" * 8000 + "47;",
    ]

    def results():
        return [(restore._md_map(text), list(restore._readings(text)), list(restore._readings(text, True)))
                for text in samples]

    actual = results()
    reference(monkeypatch)
    assert results() == actual


def test_native_edit_marks_match_repeated_and_unicode_text(monkeypatch):
    rng = random.Random(812)
    samples = []
    for n in (8, 24, 75, 201, 4098):
        for _ in range(10):
            before = "".join(rng.choices("🌿abcаабб ", k=n))
            after = "X" + before[n//3:] + before[:n//3] + "Y"
            marks = [restore.Segment(i, i + 2, "derived") for i in range(0, n - 1, 3)]
            samples.append((before, after, marks))
    actual = [restore.retained_segments(*s) for s in samples]
    reference(monkeypatch)
    assert [restore.retained_segments(*s) for s in samples] == actual


def test_native_undo_preserves_previously_issued_labels_and_subnets(monkeypatch):
    def run():
        state = ChatState("manual", bytes(range(32)))
        settings = Settings()

        def issue(value, kind, people=None):
            span = MergedSpan(0, len(value), kind, ("manual",))
            return resolve.Resolver(state, settings, value, frozenset()).run(value, [span], people)[0]

        for value in ("Каштан", "Сосна"):
            ops.unmask(state, value.lower())
            ops.mask(state, value, T.TERM)
        assert not ops.unmasked(state)
        first = issue("Каштан", T.TERM)
        second = issue("Сосна", T.TERM)
        original = deepcopy(state)
        ops.merge_entities(state, first.entity_id, second.entity_id)
        ops.set_restore_value(state, first.entity_id, "Берёза")
        ops.retype(state, first.entity_id, T.ORG)
        group = issue("Сосна", T.ORG)
        ops.split_person(state, "item", {"0:6"}, "Кедр", T.ORG)
        split = issue("Каштан", T.ORG, state.person_splits["item"])
        subnet = issue("fd00:1::a", T.IP)
        state.foreign_labels.add("<EMAIL_9>")
        state.surrogate_held[group.surrogate] = None
        ops.revert(state, original)
        assert state.rules == original.rules and not state.person_splits and not state.key_alias
        assert state.foreign_labels == {"<EMAIL_9>"}
        assert state.surrogate_held[group.surrogate] is None
        for hit in (group, split, subnet):
            assert not state.entities[hit.entity_id].forms
        old = " ".join(hit.surrogate for hit in (first, second, group, split, subnet))
        after = (issue("Ива", T.ORG).surrogate, issue("fd00:2::b", T.IP).surrogate)
        return old, restore.restore(state, old, settings).text, after

    actual = run()
    assert actual[1:] == ("Каштан Сосна Берёза Кедр fd00:1::a", ("<ORG_3>", "2001:db8:2::2"))
    reference(monkeypatch)
    assert run() == actual
