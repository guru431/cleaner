"""Entity contracts for atomic passes and retained edits."""
from copy import deepcopy

import pytest

from cleaner.core import restore
from cleaner.core.detect.merge import MergedSpan
from cleaner.core.entities import ops, resolve
from cleaner.core.types import ChatState, EntityType as T, Settings


def test_native_pass_does_not_publish_partial_results_when_a_resource_fails(state, settings, monkeypatch):
    resolver = resolve.Resolver(state, settings, "a b.c", frozenset())

    def unavailable(*_):
        raise RuntimeError("suffix lookup unavailable")

    monkeypatch.setattr(resolver, "split_name", unavailable)
    with pytest.raises(RuntimeError, match="suffix lookup unavailable"):
        resolver.run("a b.c", [MergedSpan(0, 1, T.TERM, ("manual",)), MergedSpan(2, 5, T.HOST, ("manual",))])
    assert not state.entities and not state.surrogates and not state.issued and not state.counters


def test_edits_after_undo_do_not_mutate_the_snapshot(state, settings):
    from cleaner.core.pipeline import sanitize

    for word in ("Каштан", "Сосна"):
        ops.mask(state, word, T.TERM)
    first, second = sanitize(state, "Каштан и Сосна", settings).spans
    ops.split_person(state, "item", {"0:6"}, "Кедр", T.TERM)
    before = deepcopy(state)
    original = deepcopy(before)
    ops.unmask(state, "Каштан")
    ops.revert(state, before)
    ops.unmask(state, "Сосна")
    ops.split_person(state, "item", {"0:6"}, "Липа", T.TERM)
    ops.merge_entities(state, first.entity_id, second.entity_id)
    assert before == original


def test_native_undo_preserves_previously_issued_labels_and_subnets():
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
