"""Synthetic regressions for the December 12 review."""
import hashlib

import pytest

from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.types import DictEntry, EntityType as T, Policy, Settings, default_policies
from cleaner.service import ChatService


def test_strict_repeat(state, settings):
    sanitize(state, "VALUE=AprilSky41Tealz\nFLAG=on", settings, strict_config=True)
    assert sanitize(state, "Copy AprilSky41Tealz on", settings).sanitized == "Copy <SECRET_1> on"


@pytest.mark.parametrize("prefix", ["4512", "123456", "4512-123456", ""])
def test_number_order(state, prefix):
    entries = [DictEntry(T.PASSPORT, "4512123456")]
    if prefix:
        entries.insert(0, DictEntry(T.PHONE if "-" in prefix else T.TERM, prefix))
    settings = Settings(always=tuple(entries), policies=default_policies() | {T.PASSPORT: Policy.BLOCK})
    assert sanitize(state, "4512 123456", settings).blocked


def test_reserved(state, settings):
    sanitize(state, "<email_1> host-1 domain-1.example", Settings(never=frozenset({"host-1", "domain-1.example"})))
    result = sanitize(state, "sample@example.org server-01.aurora.local", settings)
    assert "<EMAIL_2>" in result.sanitized
    assert "host-1" not in result.sanitized and "domain-1." not in result.sanitized


def test_chat_ownership_and_resave(repo):
    uid = repo.create_user("test", "hash", "user")
    a, b = [repo.create_chat(uid, "test") for _ in range(2)]
    service = ChatService(repo)
    for chat in (a, b):
        item = service.add_input(chat, uid, "Example")
        service.save_gold(chat, uid, item.id, purpose="tuning", source=f"chat:{a}", scenario="log")
    assert len(repo.chat_gold(a)) == 1
    service.delete_chat(a, uid)
    service.replace_manual_text(b, uid, item.id, "new@example.org", hashlib.sha256(b"Example").hexdigest())
    service.save_gold(b, uid, item.id)
    row, = repo.gold()
    assert row.text == "new@example.org" and row.metadata["source"] == f"chat:{a}" and row.metadata["scenario"] == "log"
    service.delete_chat(b, uid, gold=False)
    assert repo.chat_gold(b) == [] and repo.chat_gold(a) == [] and len(repo.gold()) == 1


def test_echo_respects_nested_policy_and_reformatting(state):
    settings = Settings(always=(DictEntry(T.TERM, "00:1A:2B"),), policies={T.TERM: Policy.HIDE})
    fake = sanitize(state, "00:1A:2B:3C:4D:5E", settings).sanitized
    for echo in (fake, fake.replace(":", "-")):
        result = restore(state, echo, settings)
        assert result.text == echo and result.counters["kept"] == 1


def test_restore_override_is_not_an_exception(state):
    from cleaner.core.entities import ops
    settings = Settings(never=frozenset({"open"}), policies={T.EMAIL: Policy.BLOCK})
    result = sanitize(state, "sample@example.org", settings)
    ops.set_restore_value(state, result.spans[0].entity_id, "open")
    assert sanitize(state, result.sanitized, settings).blocked_surrogates


@pytest.mark.parametrize("size", [8, 9, 10])
def test_numeric_boundaries_and_leak_detection(state, size):
    from cleaner.core import leakcheck
    value = "1234567890"[:size]
    formatted = value[:3] + " " + value[3:6] + " " + value[6:]
    settings = Settings(always=(DictEntry(T.PHONE, value),), policies={T.PHONE: Policy.BLOCK})
    assert bool(leakcheck.check(formatted, state, settings)) == (size >= 9)
    assert bool(sanitize(state, formatted, settings).blocked) == (size >= 9)


def test_pasted_answer_is_checked_and_the_edited_version_is_used(repo):
    uid = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(uid, "test")
    svc = ChatService(repo)
    svc.add_input(chat, uid, "First")
    answer = svc.add_answer(chat, uid, "new@example.org")
    svc.add_input(chat, uid, "Next")
    assert svc.manual(chat).outgoing.context.messages[1].text == "<EMAIL_1>"
    repo.set_policy(T.EMAIL, Policy.BLOCK)
    assert not svc.manual(chat).outgoing.sendable
    svc.replace_manual_text(chat, uid, answer.id, "Changed", hashlib.sha256(answer.original.encode()).hexdigest())
    preview = svc.manual(chat)
    assert preview.outgoing.sendable and preview.outgoing.context.messages[1].text == "Changed"
    assert repo.item(chat, answer.id).original == answer.original


def test_retype_rejects_a_policy_change_and_expansion_is_not_disclosure(repo):
    from cleaner.service import EditRefused
    uid = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(uid, "test")
    svc = ChatService(repo)
    item = svc.add_input(chat, uid, "contact sample@example.org")
    change, = svc.mask_value(chat, uid, item.id, item.original, T.TERM, dry=True).texts
    assert change.opened == 0 and change.hidden == 1
    svc.mask_value(chat, uid, item.id, item.original, T.TERM)
    entity = repo.item(chat, item.id).spans[0]["entity_id"]
    preview = svc.retype(chat, uid, entity, T.ORG, dry=True)
    repo.set_policy(T.ORG, Policy.OFF)
    with pytest.raises(EditRefused):
        svc.retype(chat, uid, entity, T.ORG, version=preview.version)


def test_audit_midnight_snapshot(repo, clock):
    for _ in range(10):
        repo.audit("probe")
    clock.advance(days=364, hours=23)
    for _ in range(256):
        repo.audit("probe")
    with repo.audit_export("probe", None, None, None) as (count, pages):
        page = next(pages)
        clock.advance(days=1)
        repo.audit("other")
        assert len(page) + sum(map(len, pages)) == count == 266
    assert repo.audit_count("probe") == 256


def test_settings_preview_of_strict_and_restored_text(repo):
    from cleaner import settings_impact
    uid = repo.create_user("test", "hash", "admin")
    chat = repo.create_chat(uid, "test")
    svc = ChatService(repo)
    svc.add_input(chat, uid, "a@example.org")
    svc.add_answer(chat, uid, "Mail <EMAIL_1>")
    svc.add_input(chat, uid, "VALUE=7", strict_config=True)
    impact = settings_impact.preview(repo, uid, {"kind": "policies", "policies": {"EMAIL": "hide", "SECRET": "off"}})
    assert impact["mine"]["answers"] == 1 and impact["mine"]["unavailable"] == [0, 1]


def test_document_partial_utf8_and_pdf_overlap():
    from cleaner.ingest.extract import Extractor, _merge
    for layer in ("Раздел А\nРаздел", "Раздел\nРаздел А"):
        assert _merge("Раздел А", layer) == "Раздел А\n\nРаздел"
    result = Extractor(None, None).extract("file.txt", "Готов файл Ё".encode()[:-1])
    assert result.text == "Готов файл " and result.truncated_utf8


def test_save_form_is_bound_to_source_and_restores_review_fields(ivan, repo):
    import re
    chat = ivan.chat()
    ivan.post(f"/chats/{chat}/input", text="VALUE=7", strict_config="yes")
    item, = repo.items(chat)
    url = f"/chats/{chat}/items/{item.id}"
    digest = re.search(r'name="gold_digest" value="([^"]+)"', ivan.get(url).text).group(1)
    secret = item.spans[0]["entity_id"]
    assert ivan.post(url + "/gold", gold_digest=digest, source="Synthetic source", purpose="control",
                     scenario="config", repeated="yes", **{"secret-" + secret: "format_key"}).status_code == 303
    form = ivan.get(url).text
    for field in ('value="Synthetic source"', 'value="control" selected', 'value="format_key" selected',
                  'name="repeated" value="yes" checked', 'value="config" selected'):
        assert field in form
    ChatService(repo).replace_manual_text(chat, repo.chat(chat).user_id, item.id, "VALUE=9",
                                          hashlib.sha256(b"VALUE=7").hexdigest())
    assert ivan.post(url + "/gold", gold_digest=digest).status_code == 400
    assert repo.gold()[0].text == "VALUE=7" and repo.gold()[0].metadata["strict_config"]


def test_manual_conversation_keeps_extraction_facts_and_resets_offsets(repo):
    from cleaner.storage.repo import Item
    uid = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(uid, "test")
    svc = ChatService(repo)
    item = repo.add_item(chat, Item("a" * 32, 0, "input", "source", "source", source="file",
                                    meta={"kind": "pdf", "pages": 3, "failed_pages": [2], "page_bounds": [[1, 0, 6]]}))
    svc.replace_manual_text(chat, uid, item.id, "changed", hashlib.sha256(b"source").hexdigest())
    saved = repo.item(chat, item.id)
    assert saved.meta["failed_pages"] == [2] and saved.meta["edited"] and "page_bounds" not in saved.meta
    assert saved.status == "done" and saved.original == "changed"


def test_reloading_local_configuration_requires_new_confirmation(repo, engines):
    uid = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(uid, "test")
    service = ChatService(repo)
    omitted = service.add_input(chat, uid, "Excluded")
    repo.set_item_excluded(chat, omitted.id, True)
    service.add_input(chat, uid, "Included")
    held = []
    service = ChatService(repo, engines=engines, submit=lambda fn, *args: held.append((fn, args)))
    item = service.ask_local(chat, uid)
    fn, args = held.pop()
    assert args[3] == [{"role": "user", "content": "Included"}]
    repo.set_setting("local_llm.model", "changed")
    fn(*args)
    assert repo.item(chat, item.id).status == "failed"
    assert not engines.completer.requests and not repo.audit_events("local_answer")


def test_dictionary_conflicts_without_chats(repo):
    from cleaner import settings_impact
    uid = repo.create_user("test", "hash", "admin")
    rows = [{"id": "", "list": "always", "type": t, "value": v, "aliases": [], "comment": ""}
            for t, v in (("PASSPORT", "4512123456"), ("PHONE", "4512 123456"), ("PASSPORT", "4512-123456"))]
    result = settings_impact.preview(repo, uid, {"kind": "add", "rows": rows})
    title, pairs, hidden = result["conflicts"][0]
    assert title == "Новые пересечения" and len(pairs) == 3 and hidden == 0 and not repo.dictionary()


def test_browser_upload_accounts_only_for_actual_parts(ivan, repo, app):
    chat = ivan.chat()
    user = repo.chat(chat).user_id
    budget = app.state.jobs.budget
    held = budget.reserve(user, 28 * 1024 * 1024, 7)
    try:
        assert ivan.upload(f"/chats/{chat}/upload", "note.txt", b"test").status_code == 303
        files = [("file", ("note.txt", b"test"))] * 10
        result = ivan.client.post(f"/chats/{chat}/upload", data={"csrf": ivan.csrf}, files=files)
        assert result.status_code == 429
        assert len(repo.items(chat)) == 1
    finally:
        held.release()
    assert budget.usage() == (0, 0)
