"""State shared by answer renderers, stream fragments and entity edits."""
from cleaner.core import restore
from cleaner.core.entities import hostmap, names, ops
from cleaner.core.pipeline import sanitize
from cleaner.core.types import Entity, EntityType as T
from cleaner.native import rust


def test_suffix_override_survives_nested_scope_and_default_change():
    previous = hostmap.extra_suffixes
    try:
        hostmap.set_extra_suffixes(("demo-one",))
        with hostmap.using_suffixes(()):
            assert not hostmap.has_known_suffix("a.demo-one")
            with hostmap.using_suffixes(("demo-two",)):
                assert hostmap.has_known_suffix("a.demo-two")
                assert hostmap.set_extra_suffixes(("demo-three",))
            assert not hostmap.has_known_suffix("a.demo-three")
        assert hostmap.has_known_suffix("a.demo-three")
        assert not hostmap.set_extra_suffixes(("demo-three",))
    finally:
        hostmap.set_extra_suffixes(previous)


def test_pruned_ip_keys_and_suffix_snapshot():
    keys = rust.AddressKeys()
    assert keys.forms("010.001.002.003/24", True, 2) == {"10.1.2.3", "10.1.2.3/24"}
    assert keys.key("no address", True, 2) is None and len(keys) == 2
    assert keys.key("2001:0db8::1", True, 2) == "2001:db8::1" and len(keys) == 1
    keys.clear()
    assert not len(keys)
    with hostmap.using_suffixes(("demo-zone",)):
        assert hostmap.split_name("N1.lab.demo-zone") == (["N1"], "lab.demo-zone")
    with hostmap.using_suffixes(()):
        assert hostmap.split_name("N1.lab.demo-zone") == (["N1", "lab", "demo-zone"], "")


def test_absorbing_a_name_preserves_manual_restore_and_old_object_references(state):
    entity = Entity("one", T.PERSON, 1, "doe", "Doe", "manual", ["Doe"])
    state.entities[entity.id] = entity
    parts, words = entity.parts, entity.words
    names.absorb(entity, names.parse("Avery Doe"), "Avery Doe")
    assert entity.restore_value == "Avery Doe" and words == ["doe", "avery"]
    ops.set_restore_value(state, entity.id, "A. Doe")
    names.absorb(entity, names.parse("Avery Taylor Doe"), "Avery Taylor Doe")
    assert parts is entity.parts and words is entity.words
    assert entity.restore_value == "A. Doe" and "taylor" in words


def test_complete_answers_reset_counts_and_fragments_share_link_context(state, settings):
    address = "synthetic@example.org"
    label = sanitize(state, address, settings).sanitized
    assert label != address
    answers = restore.restore_answers(state, settings, raw_marks=True)
    first, second = answers(label), answers(f"{label} {label}")
    assert first.counters["restored"] == 1 and second.counters["restored"] == 2
    assert first.raw_segments[0].end == len(label) and first.segments[0].end == len(address)
    fragments = restore.originals(state, settings, links=True)
    assert fragments.counters() is None
    assert fragments(label) == address
    previous = fragments.counters()
    fragments('<base href="https://elsewhere.example/">')
    link = f'<img src="local?name={label}">'
    assert fragments(link) == link
    assert fragments.counters()["foreign_links"] == 1 and previous["foreign_links"] == 0
