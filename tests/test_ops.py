from copy import deepcopy

import pytest

from cleaner.core.entities import ops
from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.types import Policy, Settings, default_policies
from cleaner.core.types import EntityType as T


def test_unmask_then_mask_again(state, settings):
    sanitize(state, "узел 10.1.2.5", settings)
    ops.unmask(state, "10.1.2.5")
    assert sanitize(state, "узел 10.1.2.5", settings).sanitized == "узел 10.1.2.5"
    ops.mask(state, "10.1.2.5", T.IP)
    assert sanitize(state, "узел 10.1.2.5", settings).sanitized != "узел 10.1.2.5"
    assert [rule.action for rule in state.rules] == ["mask"]


def test_manual_mask_applies_to_every_occurrence_and_to_later_texts(state, settings):
    ops.mask(state, "Заря", T.TERM)
    first = sanitize(state, "Проект Заря. Сервер Заря-2.", settings)
    assert first.sanitized == "Проект <TERM_1>. Сервер <TERM_1>-2."
    assert sanitize(state, "снова Заря", settings).sanitized == "снова <TERM_1>"


def test_retype_gives_a_label_of_the_new_type_and_keeps_the_old_one_restorable(state, settings):
    ops.mask(state, "Ромашка", T.ORG)
    sanitize(state, "клиент Ромашка", settings)
    organisation = next(iter(state.entities.values()))
    ops.retype(state, organisation.id, T.PERSON)
    assert sanitize(state, "клиент Ромашка", settings).sanitized == "клиент <PERSON_1>"
    assert restore(state, "<ORG_1>", settings).text == "Ромашка"


@pytest.mark.parametrize("text, found", [
    ("звонить +79161234567", T.PHONE), ("почта ivanov@contoso.ru", T.EMAIL), ("пароль: Qwerty123!", T.SECRET),
], ids=["phone", "email", "secret"])
def test_retype_does_not_soften_the_stricter_policy_of_the_found_value(state, text, found):
    """Смена типа при строже политике найденного значения ничего не меняет — для любого типа, а не только для записей
    (5.7, шаг 4): слой снова находит значение, и та же сущность сохраняет свою метку и блокировку. Правило остаётся и
    действует, когда политика типа станет не строже: открыть значение можно правилом «открыть»."""
    blocked = Settings(policies=default_policies() | {found: Policy.BLOCK})
    first = sanitize(state, text, blocked)
    [span] = first.spans
    ops.retype(state, span.entity_id, T.TERM)
    again = sanitize(state, text, blocked)
    assert again.sanitized == first.sanitized and [s.entity_id for s in again.blocked] == [span.entity_id]
    lenient = Settings(policies=default_policies() | {found: Policy.MASK})
    assert sanitize(state, text, lenient).sanitized == text.rsplit(" ", 1)[0] + " <TERM_1>"


@pytest.mark.parametrize("text, expected", [
    ("узел srv01.contoso.ru и srv01", "узел <TERM_1>.domain-1.example и <TERM_1>"),
    ("узел srv01.corp.contoso.ru и srv01", "узел <TERM_1>.sub-2.domain-1.example и <TERM_1>"),
], ids=["host-domain", "host-sub-domain"])
def test_retyping_a_host_part_keeps_the_rest_of_the_name(state, settings, text, expected):
    """Решение владельца 15.10.2026: тип меняется только у части, строение полного имени остаётся (5.7)."""
    sanitize(state, text, settings)
    host = next(e for e in state.entities.values() if e.key == "srv01")
    ops.retype(state, host.id, T.TERM)
    result = sanitize(state, text, settings)
    assert result.sanitized == expected and result.deliverable
    assert sanitize(state, text, settings).sanitized == expected          # тот же оригинал — тот же результат
    assert sanitize(state, expected, settings).sanitized == expected      # повторная вставка (5.10)
    restored = restore(state, expected.split()[1], settings)
    assert (restored.text, [s.kind for s in restored.segments]) == (text.split()[1], ["restored"])  # имя из запроса
    assert restore(state, "<TERM_1>", settings).text == "srv01"


def test_retyping_a_middle_part_of_a_name_takes_effect(state, settings):
    """Средняя часть отдельно не ищется и написаний не имеет: в правило идёт её значение для восстановления."""
    text = "узел srv-01.msk.contoso.ru"
    sanitize(state, text, settings)
    part = next(e for e in state.entities.values() if e.key == "msk")
    ops.retype(state, part.id, T.TERM)
    result = sanitize(state, text, settings)
    assert result.sanitized == "узел host-1.<TERM_1>.domain-1.example" and result.deliverable
    assert sanitize(state, result.sanitized, settings).sanitized == result.sanitized
    assert restore(state, "host-1.<TERM_1>.domain-1.example", settings).text == "srv-01.msk.contoso.ru"
    term = next(e for e in state.entities.values() if e.type is T.TERM)
    ops.set_restore_value(state, term.id, "spb")         # имя целиком — с заданным значением части
    assert restore(state, "host-1.<TERM_1>.domain-1.example", settings).text == "srv-01.spb.contoso.ru"


def test_retyping_a_part_after_editing_its_restore_value_takes_the_value_from_the_text(state, settings):
    """Обзор, Minor 5: значение для восстановления мог задать пользователь. Правило на него оставило бы часть
    своей подменой, а заданное значение скрывалось бы во всём чате."""
    text = "узел srv-01.msk.contoso.ru, офис spb"
    sanitize(state, text, settings)
    part = next(e for e in state.entities.values() if e.key == "msk")
    ops.set_restore_value(state, part.id, "spb")
    ops.retype(state, part.id, T.TERM)
    assert sanitize(state, text, settings).sanitized == "узел host-1.<TERM_1>.domain-1.example, офис spb"


@pytest.mark.parametrize("text, key, probe, expected", [
    ("узел srv01.corp.contoso.ru", "corp",
     "узел srv01.corp.contoso.ru, corp wiki, Corporate policy, узел db-corp-02.contoso.ru",
     "узел host-1.<TERM_1>.domain-1.example, <TERM_1> wiki, Corporate policy, узел host-3.domain-1.example"),
    ("портал intranet.contoso.ru", "intranet",
     "Open the intranet, then the intranets page, intranet.contoso.ru",
     "Open the <TERM_1>, then the intranets page, <TERM_1>.domain-1.example"),
    ("узел srv-01.msk.contoso.ru", "msk",
     "Tomsk, msk, srv-01.msk.contoso.ru", "Tomsk, <TERM_1>, host-1.<TERM_1>.domain-1.example"),
], ids=["middle-part", "leading-part", "short-part"])
def test_a_rule_from_retyping_a_name_part_is_searched_within_bounds(state, settings, text, key, probe, expected):
    """Обзор, Minor 6: правило смены типа ищется с границами имени узла (5.4) — часть находится внутри полного
    имени и отдельно, но не внутри чужого слова и другого имени."""
    sanitize(state, text, settings)
    ops.retype(state, next(e for e in state.entities.values() if e.key == key).id, T.TERM)
    result = sanitize(state, probe, settings)
    assert result.sanitized == expected and result.deliverable


def test_a_rule_from_retyping_keeps_the_bounds_its_values_were_searched_with(state, settings):
    """Написания, найденные выделением, и после смены типа ищутся где угодно; найденные как известные значения —
    с границами своего типа: логин — рядом нет букв (5.4)."""
    ops.mask(state, "Заря", T.ORG)
    sanitize(state, "проект Заря, вход CONTOSO\\ivanov", settings)
    for entity in list(state.entities.values()):
        if entity.type in (T.ORG, T.ACCOUNT):
            ops.retype(state, entity.id, T.TERM)
    result = sanitize(state, "Зарядка, ivanov_backup, ivanova", settings)
    assert result.sanitized == "<TERM_1>дка, <TERM_2>_backup, ivanova"


def test_a_rule_from_a_selection_is_searched_anywhere(state, settings):
    """Выделенное пользователем скрывается и внутри слова (5.4), в отличие от правила смены типа."""
    ops.mask(state, "corp", T.TERM)
    assert sanitize(state, "Corporate policy", settings).sanitized == "<TERM_1>orate policy"


def test_retyping_the_domain_of_a_name_keeps_its_host_part(state, settings):
    text = "узел srv01.contoso.ru и srv01, сайт contoso.ru"
    sanitize(state, text, settings)
    domain = next(e for e in state.entities.values() if e.type is T.DOMAIN)
    ops.retype(state, domain.id, T.ORG)
    result = sanitize(state, text, settings)
    assert result.sanitized == "узел host-1.<ORG_1> и host-1, сайт <ORG_1>" and result.deliverable
    assert sanitize(state, result.sanitized, settings).sanitized == result.sanitized
    assert restore(state, "host-1.<ORG_1>", settings).text == "srv01.contoso.ru"


# Часть имени, которой дан другой тип: первая, средняя, домен — и имя, которое получается после смены типа.
_RETYPED_PARTS = [
    ("узел srv01.contoso.ru", "srv01", "<{}_1>.domain-1.example"),
    ("узел srv-01.msk.contoso.ru", "msk", "host-1.<{}_1>.domain-1.example"),
    ("узел srv01.contoso.ru", "contoso.ru", "host-1.<{}_1>"),
]


def _retype_part(state, settings, text, key, type_):
    sanitize(state, text, settings)
    ops.retype(state, next(e for e in state.entities.values() if e.key == key).id, type_)
    return sanitize(state, text, settings)


@pytest.mark.parametrize("text, key, name", _RETYPED_PARTS, ids=["first", "middle", "domain"])
def test_hidden_part_keeps_the_whole_name_a_surrogate(state, settings, text, key, name):
    """Ревью 15.10.2026: часть с политикой «скрывать без восстановления» не восстанавливается и в составном имени,
    в каком бы месте она ни стояла (FR-7.7); имя остаётся заменой целиком, как отдельная метка."""
    name = name.format("SECRET")
    assert _retype_part(state, settings, text, key, T.SECRET).sanitized == f"узел {name}"
    result = restore(state, f"узел {name}", settings)
    assert (result.text, [s.kind for s in result.segments], result.counters["kept"]) == (
        f"узел {name}", ["kept_by_policy"], 1,
    )
    shown = Settings(policies={**default_policies(), T.SECRET: Policy.MASK})
    assert restore(state, f"узел {name}", shown).text == text           # без политики — имя из запроса


@pytest.mark.parametrize("text, key, name", _RETYPED_PARTS, ids=["first", "middle", "domain"])
def test_blocked_part_blocks_the_whole_name(state, text, key, name):
    """Ревью 15.10.2026: часть с политикой «блокировать» блокирует выдачу и в составном имени (FR-7.7), а сущность
    фрагмента — она: по ней блокировку показывает экран чата."""
    blocking = Settings(policies={**default_policies(), T.TERM: Policy.BLOCK})
    result = _retype_part(state, blocking, text, key, T.TERM)
    assert result.sanitized == f"узел {name.format('TERM')}" and not result.deliverable
    assert [state.entities[span.entity_id].type for span in result.blocked] == [T.TERM]
    assert sanitize(state, text, Settings()).deliverable


def test_values_set_by_the_user_apply_to_each_part_of_a_name_with_a_labelled_domain(state, settings):
    """Ревью 15.10.2026: имя с доменом-меткой (host-1.<ORG_1>) тоже собирается по частям — значение, заданное
    пользователем у части или у домена, меняет только её."""
    text = "узел srv01.contoso.ru и srv01, узел srv02.msk.contoso.ru, сайт contoso.ru"
    sanitize(state, text, settings)
    ops.retype(state, next(e for e in state.entities.values() if e.type is T.DOMAIN).id, T.ORG)
    result = sanitize(state, text, settings)
    assert result.sanitized == "узел host-1.<ORG_1> и host-1, узел host-2.sub-3.<ORG_1>, сайт <ORG_1>"
    answer = "host-1.<ORG_1>, host-2.sub-3.<ORG_1>"
    assert restore(state, answer, settings).text == "srv01.contoso.ru, srv02.msk.contoso.ru"
    entity = {e.key: e for e in state.entities.values()}
    ops.set_restore_value(state, entity["srv01"].id, "srv99")
    ops.set_restore_value(state, entity["msk"].id, "spb")
    assert restore(state, answer, settings).text == "srv99.contoso.ru, srv02.spb.contoso.ru"
    ops.set_restore_value(state, next(e for e in state.entities.values() if e.type is T.ORG).id, "fabrikam.ru")
    assert restore(state, answer, settings).text == "srv99.fabrikam.ru, srv02.spb.fabrikam.ru"
    assert restore(state, "<ORG_1>", settings).text == "fabrikam.ru"


def test_label_of_a_part_inside_a_foreign_name_is_derived(state, settings):
    """Ревью 15.10.2026: метка части в имени, которого не было в запросе, — выведенное имя, как host-1.evil.com;
    имя из запроса и отдельная метка — восстановленные."""
    _retype_part(state, settings, "узел srv01.contoso.ru и srv01", "srv01", T.TERM)
    for answer, expected in (
        ("<TERM_1>.evil.com", ("srv01.evil.com", ["derived"])),
        ("host-1.evil.com", ("srv01.evil.com", ["derived"])),
        ("<TERM_1>.domain-1.example", ("srv01.contoso.ru", ["restored"])),
        ("на <TERM_1>. Затем", ("на srv01. Затем", ["restored"])),
    ):
        result = restore(state, answer, settings)
        assert (result.text, [s.kind for s in result.segments]) == expected, answer


def test_name_assembled_from_a_domain_label_restores_each_part(state, settings):
    """FINDINGS «Retyping a host name part: what it leaves» (4): имя, которого не было в запросе, модель может собрать и
    из метки домена — оно восстанавливается по частям и помечается derived, как собранное из подмен (7, шаг 4)."""
    _retype_part(state, settings, "узел srv01.contoso.ru, сайт contoso.ru, сайт fabrikam.ru", "contoso.ru", T.ORG)
    for answer, expected in (
        ("<ORG_1>.domain-2.example", ("contoso.ru.fabrikam.ru", ["derived", "derived"])),
        ("domain-1.example.domain-2.example", ("contoso.ru.fabrikam.ru", ["derived", "derived"])),
        ("host-1.domain-2.example", ("srv01.fabrikam.ru", ["derived", "derived"])),
        ("host-1.<ORG_1>", ("srv01.contoso.ru", ["restored"])),
    ):
        result = restore(state, answer, settings)
        assert (result.text, [s.kind for s in result.segments]) == expected, answer


@pytest.mark.parametrize("value",["srv0", "contoso", "srv01.contoso", "srv01.contoso.ru"],
                         ids=["inside-part", "half-domain", "two-parts", "whole"])
def test_rule_off_the_part_boundaries_still_takes_the_whole_name(state, settings, value):
    """Не целая часть имени — как прежде: старший тип правила поглощает имя целиком (FR-3.3)."""
    ops.mask(state, value, T.TERM)
    assert sanitize(state, "узел srv01.contoso.ru", settings).sanitized == "узел <TERM_1>"


def test_merged_entities_share_one_label(state, settings):
    ops.mask(state, "Иванов", T.PERSON)
    ops.mask(state, "Ivanov", T.PERSON)
    sanitize(state, "Иванов и Ivanov", settings)
    keep, drop = sorted(state.entities.values(), key=lambda entity: entity.number)
    ops.merge_entities(state, keep.id, drop.id)
    assert sanitize(state, "Иванов и Ivanov", settings).sanitized == "<PERSON_1> и <PERSON_1>"


def test_revert_restores_existing_held_types_and_retains_new_labels(state, settings):
    for word in ("sample-one", "sample-two"):
        ops.mask(state, word, T.TERM)
    first = sanitize(state, "sample-one", settings).sanitized
    state.surrogate_held[first] = (T.PHONE,)
    before = deepcopy(state)

    second = sanitize(state, "sample-two", settings).sanitized
    state.surrogate_held[first] = (T.PHONE, T.SECRET)
    state.surrogate_held[second] = (T.ACCOUNT,)
    ops.revert(state, before)

    assert state.surrogate_held == {first: (T.PHONE,), second: (T.ACCOUNT,)}
    assert second in state.surrogates


def test_chained_merges_end_in_one_label(state, settings):
    """Обзор 1А, P2: после второго объединения все три написания ведут к одной сущности."""
    for name in ("Иванов", "Ivanov", "Сидоров"):
        ops.mask(state, name, T.PERSON)
    sanitize(state, "Иванов, Ivanov, Сидоров", settings)
    first, second, third = sorted(state.entities.values(), key=lambda entity: entity.number)
    ops.merge_entities(state, first.id, second.id)
    ops.merge_entities(state, third.id, first.id)
    result = sanitize(state, "Иванов, Ivanov, Сидоров", settings)
    assert result.sanitized == "<PERSON_3>, <PERSON_3>, <PERSON_3>"


def test_merging_into_an_already_merged_entity_joins_all_three(state, settings):
    """Находка «Merge chains»: объединение со влитой сущностью идёт в ту, куда её уже влили."""
    text = "a@x.example b@x.example c@x.example"
    sanitize(state, text, settings)
    a, b, c = sorted(state.entities.values(), key=lambda entity: entity.number)
    ops.merge_entities(state, a.id, b.id)
    ops.merge_entities(state, b.id, c.id)
    assert sanitize(state, text, settings).sanitized == "<EMAIL_1> <EMAIL_1> <EMAIL_1>"


def test_dropping_an_already_merged_entity_moves_its_whole_group(state, settings):
    text = "a@x.example b@x.example c@x.example"
    sanitize(state, text, settings)
    a, b, c = sorted(state.entities.values(), key=lambda entity: entity.number)
    ops.merge_entities(state, a.id, b.id)
    ops.merge_entities(state, c.id, b.id)
    assert sanitize(state, text, settings).sanitized == "<EMAIL_3> <EMAIL_3> <EMAIL_3>"


def test_merging_two_parts_of_one_group_changes_nothing(state, settings):
    """Сущность не вливается сама в себя: её написания не теряются."""
    text = "a@x.example b@x.example"
    sanitize(state, text, settings)
    a, b = sorted(state.entities.values(), key=lambda entity: entity.number)
    ops.merge_entities(state, a.id, b.id)
    ops.merge_entities(state, b.id, a.id)
    assert a.forms == ["a@x.example", "b@x.example"]
    assert sanitize(state, text, settings).sanitized == "<EMAIL_1> <EMAIL_1>"


def test_merging_different_types_is_refused(state, settings):
    ops.mask(state, "Заря", T.TERM)
    ops.mask(state, "Иванов", T.PERSON)
    sanitize(state, "Заря Иванов", settings)
    first, second = state.entities.values()
    with pytest.raises(ValueError):
        ops.merge_entities(state, first.id, second.id)


def test_restore_value_can_be_edited(state, settings):
    ops.mask(state, "Иванову", T.PERSON)
    result = sanitize(state, "передать Иванову", settings)
    ops.set_restore_value(state, result.spans[0].entity_id, "Иванов")
    assert restore(state, "<PERSON_1> ответит", settings).text == "Иванов ответит"


def test_retype_respects_the_merge_target_and_its_fixed_name(state):
    from cleaner.core.types import Entity
    for name in ("alpha", "beta"):
        state.entities[name] = Entity(name, T.ORG, len(state.entities) + 1, name, name, "manual", [name])
    ops.merge_entities(state, "alpha", "beta")
    ops.set_restore_value(state, "alpha", "Original")
    state.entities["term"] = Entity("term", T.TERM, 1, "beta", "beta", "manual", ["beta"])
    ops.set_restore_value(state, "term", "Other")
    ops.retype(state, "term", T.ORG)
    assert state.key_alias["ORG:beta"] == "alpha"
    assert state.entities["alpha"].restore_value == "Original"


@pytest.mark.parametrize("kind,value,key", [
    (T.IP, "010.001.002.003", "10.1.2.3"), (T.HOST, "Ёлка", "ёлка"), (T.DOMAIN, "Ёлка.рф", "ёлка.рф"),
    (T.SID, "S-1-5-21-1-2-3", "1-2-3"),
])
def test_retyped_alias_matches_resolver_key(state, settings, kind, value, key):
    ops.mask(state, value, T.TERM)
    sanitize(state, value, settings)
    term = next(e for e in state.entities.values() if e.type is T.TERM)
    ops.set_restore_value(state, term.id, "Manual")
    ops.retype(state, term.id, kind)
    target = state.key_alias[f"{kind.value}:{key}"]
    assert sanitize(state, value, settings).spans[0].entity_id == target
