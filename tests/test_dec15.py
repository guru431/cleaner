"""Regression cases for chat edits, delivery and extraction. Synthetic data only."""
import hashlib

import pytest

from cleaner.core.types import EntityType as T
from cleaner.service import ChatService, EditRefused


def test_preview_preserves_the_original_and_never_appends_a_trial_answer(ivan, repo):
    cid = ivan.chat()
    url = f"/chats/{cid}"
    ivan.post(url + "/input", text="Contact mail@demo.example")
    item, = repo.items(cid)
    address = item.spans[0]["entity_id"]
    path = f"{url}/entities/{address}/restore-value"
    assert ivan.post(path + "/preview").status_code == 400
    assert ivan.post(url + "/mask", type="TERM", value="Contact", repeat_risk="yes").status_code == 400
    preview = ivan.post(path + "/preview", value="Отдел").text
    assert "mail@demo.example" in preview and "data-try-label" in preview
    assert repo.load_state(cid)[0].entities[address].restore_value == "mail@demo.example"
    ivan.post(path, value="Отдел")
    table = ivan.get(url + "/entities").text
    assert "При восстановлении" in table and "mail@demo.example" in table
    assert "#occurrence-8:25" in table and len(repo.items(cid)) == 1


def test_risk_clue_excludes_surrogates_and_rechecks_after_confirm(ivan, repo, engines):
    cid = ivan.chat()
    url = f"/chats/{cid}"
    ivan.post(url + "/input", text="mail@demo.example near the landmark and the landmark")
    item, = repo.items(cid)
    path = f"{url}/items/{item.id}"
    engines.completer.answers = [
        '{"guesses":[{"kind":"place","guess":"City","clue":"landmark"},'
        '{"kind":"person","guess":"Person","clue":"<EMAIL_1>"}]}', '{"guesses":[]}']
    assert ivan.post(path + "/risk").status_code == 303
    page = ivan.get(path).text
    assert page.count("data-original-offset=") == 2 and page.count('name="repeat_risk"') == 1
    fields = dict(item_id=item.id, value="landmark", type="TERM", repeat_risk="yes")
    assert ivan.post(url + "/mask/preview", **fields).status_code == 200
    assert len(engines.completer.requests) == 1
    assert ivan.post(url + "/mask", **fields).status_code == 303
    assert len(engines.completer.requests) == 2
    assert "landmark" not in repo.item(cid, item.id).sanitized


def test_layer_five_setup_reads_older_schema_without_writing(tmp_path, monkeypatch):
    import base64
    from contextlib import closing
    from cleaner.engines import GATEWAY_KEY_ENV
    from cleaner.storage import crypto, db
    from tests.test_llm_integration import layer

    path = tmp_path / "synthetic.db"
    secret = bytes(range(32))
    with closing(db.connect(path)) as conn:
        db.migrate(conn, target=12)
        conn.execute("INSERT INTO settings(key, value) VALUES ('global_dek', ?)",
                     (base64.b64encode(crypto.seal(secret, secret, "global-dek")).decode(),))
    before = path.read_bytes()
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.encode_key(secret))
    monkeypatch.setenv(GATEWAY_KEY_ENV, "synthetic")
    monkeypatch.setenv("CLEANER_TEST_DB", str(path))
    with closing(layer.__wrapped__()) as models:
        assert next(models) is not None
    assert path.read_bytes() == before


def test_new_pattern_disables_download_and_copy_but_unrelated_text_stays_available(ivan, repo):
    cid = ivan.chat()
    url = f"/chats/{cid}"
    ivan.post(url + "/input", text="Проект PRJ-441 уходит на проверку.")
    ivan.post(url + "/input", text="Другое сообщение")
    a, b = repo.items(cid)
    repo.add_pattern("проект", "PRJ-[0-9]{3}", T.TERM)
    assert ivan.get(f"{url}/items/{a.id}/download").status_code == 409
    assert ivan.get(f"{url}/items/{b.id}/download").status_code == 200
    assert f'data-copy="clean-{a.id}"' not in ivan.get(url).text
    assert "Шаблоны изменились" in ivan.get(f"{url}/items/{a.id}").text


def test_no_gateway_key_does_not_allow_enabling_llm(boss, engines, repo):
    cid = boss.chat()
    engines.key = ""
    url = f"/chats/{cid}"
    assert "CLEANER_GATEWAY_KEY" in boss.get(url + "/advanced").text
    assert boss.post(url + "/layers", layer="llm", enabled="yes").status_code == 400
    repo.set_chat_layer(cid, "llm", True)
    assert boss.post(url + "/layers", layer="llm", enabled="no").status_code == 303


def test_provider_usage_is_aggregate_and_respects_model_access(chat):
    from cleaner.storage.repo import Provider
    service, cid, uid = chat
    repo = service.repo
    pid = repo.add_provider(Provider("", "test", "openai", "https://demo.example", "bearer", "", ("x", "y")))
    repo.set_chat_provider(cid, pid, "x")
    for n, models in enumerate((("x",), ())):
        repo.add_api_key(uid, "test", str(n), "test", upstream=f"provider:{pid}", models=models)
    assert repo.provider_usage(repo.provider(pid)) == {"total": (1, 2), "models": {"x": (1, 2), "y": (0, 1)}}



def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def chat(memory_repo):
    user = memory_repo.create_user("test", "hash", "user")
    return ChatService(memory_repo), memory_repo.create_chat(user, "test"), user


def test_pattern_blocks_stale_item_before_refresh(chat):
    service, cid, user = chat
    item = service.add_input(cid, user, "Проект PRJ-441 уходит на проверку.")
    service.repo.add_pattern("проект", "PRJ-[0-9]{3}", T.TERM)
    assert not service.view(cid, item.id).items[0].deliverable
    service.refresh(cid, user)
    current = service.view(cid, item.id).items[0]
    assert current.deliverable and "<TERM_1>" in current.item.sanitized


def test_split_survives_edit_and_unmask(chat):
    service, cid, user = chat
    original = "ООО «Восход» и АО «Восход» — разные организации."
    item = service.add_input(cid, user, original)
    first, second = item.spans
    service.split_person(cid, user, item.id, {f"{second['start']}:{second['end']}"}, "АО «Восход»")
    service.replace_manual_text(cid, user, item.id, original + " Проверить.", digest(original))
    assert service.repo.item(cid, item.id).sanitized.startswith("<ORG_1> и <ORG_2>")
    state, _ = service.repo.load_state(cid)
    service.unmask(cid, user, state.entities[first["entity_id"]].forms)
    assert service.repo.item(cid, item.id).sanitized.startswith("ООО «Восход» и <ORG_2>")


def test_merge_keeps_restore_value_after_retype(chat):
    service, cid, user = chat
    item = service.add_input(cid, user, "Заря и Zarya")
    for value in ("Заря", "Zarya"):
        service.mask_value(cid, user, item.id, value, T.TERM)
    first, second = (s["entity_id"] for s in service.repo.item(cid, item.id).spans)
    service.merge(cid, user, first, second)
    service.set_restore_value(cid, user, first, "Проект Заря")
    service.retype(cid, user, first, T.ORG)
    assert service.add_input(cid, user, "Итоги Заря и Zarya").sanitized == "Итоги <ORG_1> и <ORG_1>"
    service.add_answer(cid, user, "<ORG_1>")
    assert service.view(cid).items[-1].result.text == "Проект Заря"


def test_empty_edits_preserve_revision(chat):
    service, cid, user = chat
    item = service.add_input(cid, user, "Запрос\nmail@demo.example")
    answer = service.add_answer(cid, user, "<EMAIL_1>")
    _, version = service.repo.load_state(cid)
    service.replace_manual_text(cid, user, item.id, item.original.replace("\n", "\r\n"), digest(item.original))
    service.replace_manual_text(cid, user, answer.id, "mail@demo.example", digest("mail@demo.example"))
    assert service.repo.load_state(cid)[1] == version


def test_rebuild_applies_only_changes_from_this_tab(ivan, repo):
    cid = ivan.chat()
    url = f"/chats/{cid}"
    for text in ("internal note", "question"):
        ivan.post(url + "/input", text=text)
    assert 'name="initial" value=""' in ivan.get(url + "/manual").text
    repo.set_item_excluded(cid, repo.items(cid)[0].id, True)
    ivan.post(url + "/request", shown="1,2", initial="", **{"in-1": "yes"})
    assert repo.excluded_seqs(cid) == {1, 2}


def test_card_copy_counts_only_that_card(ivan, repo):
    cid = ivan.chat()
    url = f"/chats/{cid}"
    for address in ("one@demo.example", "two@demo.example"):
        ivan.post(url + "/input", text=address)
    item = repo.items(cid)[1]
    result = ivan.post(url + "/manual/copied", card=item.id, digest=digest(item.sanitized))
    assert result.status_code == 204
    ivan.post(url + "/answer", answer="Ответ <email_2>")
    assert repo.items(cid)[-1].meta["in_request"] == 1
    assert repo.last_request(cid) == {2: item.sanitized}
    assert "Восстановлено 1" in ivan.get(url).text


def test_revised_answer_can_be_kept_when_editing_model_text(chat):
    service, cid, user = chat
    service.add_input(cid, user, "Запрос на demo@example.org")
    item = service.add_answer(cid, user, "Reply")
    service.replace_manual_text(cid, user, item.id, "Редакция", digest("Reply"))
    args = (cid, user, item.id, "New <EMAIL_1>", digest("Редакция"))
    with pytest.raises(EditRefused):
        service.replace_manual_text(*args, raw_digest=digest("Reply"))
    service.replace_manual_text(*args, raw_digest=digest("Reply"), revision="keep")
    result = service.repo.item(cid, item.id)
    assert result.original == "New <EMAIL_1>" and result.sanitized == "Редакция"
    with service.current_view(cid, item.id) as view:
        kept = view.items[0].result
        assert kept.counters["restored"] == 0 and not kept.segments
        [raw] = kept.raw_segments
        assert result.original[raw.start:raw.end] == "<EMAIL_1>"


def test_api_chat_limit_and_browser_item_limit_are_distinct(chat):
    service, cid, user = chat
    service.max_text_chars = 10
    item = service.add_input(cid, user, "123456")
    service.add_input(cid, user, "abcdefg")
    args = (cid, user, item.id, "12345", digest("123456"))
    from cleaner.service import TextTooLong
    with pytest.raises(TextTooLong):
        service.replace_manual_text(*args, limit_chat=True)
    service.replace_manual_text(*args)
    assert service.repo.item(cid, item.id).original == "12345"


def test_different_org_forms_and_amount_are_reviewable(ivan, repo):
    cid = ivan.chat()
    url = f"/chats/{cid}"
    ivan.post(url + "/input", text="ООО «Восход» и АО «Восход». Цена 1500000000 рублей")
    item = repo.items(cid)[0]
    page = ivan.get(url + "/items/" + item.id + "?back=advanced").text
    assert "Разные правовые формы" in page and "Проверьте сумму" in page
    assert f"/advanced#item-{item.id}" in page


def test_import_alias_conflicts_require_a_decision(boss, repo):
    path = "/settings/dictionary/import"
    form = dict(csv="Name,Short\nЕлена Ладова,Е. Ладова\nЕвгения Ладова,Е. Ладова\nАнна Снежная,А. Снежная",
                column_index="0", alias_index="1", list="always", type="PERSON", delimiter="comma")
    assert "Спорные варианты" in boss.post(path, action="preview", **form).text
    assert boss.post(path, action="save", **form).status_code == 400
    assert boss.post(path, action="save", skip_conflicts="yes", **form).status_code == 303
    assert {row.value: row.aliases for row in repo.dictionary()} == {
        "Елена Ладова": (), "Евгения Ладова": (), "Анна Снежная": ("А. Снежная",)}


def test_table_and_legacy_log_decode(engines):
    from cleaner.ingest.extract import Extractor
    extractor = Extractor(engines.documents, None)
    data = "Название;Цена;Примечание\r\nСтул;12;\"2;3\nтекст\"".encode()
    assert "| Стул | 12 | 2;3<br>текст |" in extractor.extract("file.csv", data).text
    assert ";" in extractor.extract("file.csv", data, csv_raw=True).text
    text = "a" * 4350 + "\nОтдел продаж;Сверка за месяц"
    assert extractor.extract("long.log", text.encode("cp866")).text == text


def test_hello_has_no_ambiguous_schema_entry(app):
    assert "/agent/anthropic/api/hello" not in app.openapi()["paths"]
