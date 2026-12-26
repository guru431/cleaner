import hashlib
import uuid

import pytest

from cleaner.core.types import EntityType, Policy
from cleaner.storage.repo import Item, Repository


@pytest.mark.parametrize("upstream", ["chatgpt-subscription", "client", "isolated"])
def test_manual_access_lists_supported_key_modes(api, repo, upstream):
    client = api(role="admin")
    repo.conn.execute("UPDATE api_keys SET upstream = ? WHERE id = ?", (upstream, client.key_id))
    response = client.get("/api/v1/manual/access")
    assert response.status_code == 403
    message = response.json()["error"]["message"]
    assert "Личный API" in message and "Агент через подключение" in message


def create(client):
    chat_id = uuid.uuid4().hex
    url = f"/api/v1/manual/chats/{chat_id}"
    for _ in range(2):
        result = client.client.put("/api/v1/manual/chats", headers=client._headers(None), json={"id": chat_id})
        assert result.status_code == 204
    return url, chat_id


def test_history_and_chat_share_a_legacy_default_title(api, repo, app):
    from cleaner.web.deps import _local

    client = api()
    chat_id = repo.create_chat(client.user_id, "temporary")
    date = _local(repo.chat(chat_id).created_at, app.state.tz)
    repo.rename_chat(chat_id, f"Консультация от {date}")
    expected = client.get("/api/v1/manual/chats").json()["items"][0]["title"]
    assert expected == f"Чат от {date}"
    assert client.get("/api/v1/manual/history").json()["items"][0]["title"] == expected
    assert client.get(f"/api/v1/manual/history/{chat_id}").json()["title"] == expected


def test_manual_api_uses_saved_exclusions_and_unknown_count(api, repo):
    client = api()
    chat_id = client.post("/api/v1/chats", {"title": "Состав запроса"}).json()["id"]
    url = f"/api/v1/manual/chats/{chat_id}"
    first = client.post(url + "/texts", {"text": "Исключённый вопрос.", "previous": None}).json()["item_id"]
    preview = client.get(url).json()["preview"]
    transfer = client.post(url + "/copy", {"digest": preview["digest"]}).json()["transfer"]
    restored = client.post(url + "/restore", {"text": "Исключённый ответ <TERM_4242>", "transfer": transfer}).json()
    assert restored["unknown"] == client.get(f"/api/v1/manual/history/{chat_id}").json()["items"][-1]["unknown"] == 1
    assert client.post(url + "/texts", {"text": "Следующий вопрос.", "previous": transfer}).status_code == 202
    for item in (first, transfer):
        assert repo.set_item_excluded(chat_id, item, True)
    shown = client.get(url).json()["preview"]
    copied = client.post(url + "/copy", {"digest": shown["digest"]}).json()
    assert copied["text"] == shown["text"]
    assert "Следующий вопрос." in copied["text"] and "Исключённый" not in copied["text"]


@pytest.mark.parametrize("status", ["failed", "partial"])
def test_manual_api_continues_after_terminal_answer(api, repo, status):
    client = api()
    url, chat = create(client)
    assert client.post(url + "/texts", {"text": "Первый вопрос.", "previous": None}).status_code == 202
    answer = uuid.uuid4().hex
    repo.add_item(chat, Item(answer, 0, "answer", "Часть ответа." if status == "partial" else "", None,
                             source="api", status=status, meta={"aborted": True}))
    assert client.post(url + "/refresh", {}).status_code == 204
    assert client.post(url + "/texts", {"text": "Следующий вопрос.", "previous": answer}).status_code == 202


def test_manual_transfer_uses_the_copied_snapshot_and_preserves_the_dialogue(api, repo, app, ivan):
    client = api()
    other = api("other")
    url, chat = create(client)
    assert client.get("/api/v1/manual/access").json() == {"owner": client.user_id}
    assert client.get("/api/v1/models").status_code == 403
    assert other.get(url).status_code == other.post(url + "/restore", {}).status_code == 404
    assert client.get("/api/v1/chats").json() == []
    assert ivan.get(f"/chats/{chat}").status_code == 200
    assert f'href="/chats/{chat}"' in ivan.get("/chats", kind="chat").text
    assert client.post(f"/api/v1/chats/{chat}/requests", {}).status_code == 404
    assert client.post(f"/api/v1/chats/{chat}/local-requests", {}).status_code == 404
    app.state.service.cloud_send = lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("provider called"))

    original = "Почта test@example.org. Проект Северное сияние."
    first = client.post(url + "/texts", {"text": original, "previous": None})
    assert first.status_code == 202
    assert client.post(url + "/texts", {"text": original, "previous": None}).status_code == 409
    view = client.get(url).json()
    question = view["items"][0]
    assert question["replacements"][0]["replacement"] == "<EMAIL_1>"
    assert question["text"] == original
    assert "Почта <EMAIL_1>" in question["sanitized"] and "test@example.org" not in question["sanitized"]
    assert "test@example.org" not in view["preview"]["text"]
    rule = {"item_id": first.json()["item_id"], "action": "mask", "value": "Северное сияние", "type": "TERM"}
    assert client.post(url + "/rules", rule).status_code == 200
    assert client.post(url + "/copy", {"digest": view["preview"]["digest"]}).status_code == 409

    shown = client.get(url).json()["preview"]
    assert "<TERM_1>" in shown["text"] and "Северное сияние" not in shown["text"]
    copied = client.post(url + "/copy", {"digest": shown["digest"]}).json()
    assert copied["text"] == shown["text"]
    assert client.post(url + "/copy", {"digest": shown["digest"]}).json() == copied
    token = copied["transfer"]
    assert client.get(url).json()["transfer"] == token
    assert "Северное сияние".encode() not in repo.manual_transfer(chat)["state_enc"]

    assert client.post(url + "/rules", rule | {"action": "unmask"}).status_code == 200
    assert client.get(url).json()["preview"].get("text") is None
    answer = {"text": "Ответ <TERM_1> и <EMAIL_1>", "transfer": token}
    assert ivan.post(f"/chats/{chat}/input", text="Ещё вопрос").status_code == 409
    assert ivan.upload(f"/chats/{chat}/upload", "test.txt", b"sample").status_code == 409
    assert ivan.post(f"/chats/{chat}/ask-local").status_code == 409
    assert ivan.post(f"/chats/{chat}/send").status_code == 409
    assert "Отменить перенос" in ivan.get(f"/chats/{chat}/advanced").text
    assert ivan.post(f"/chats/{chat}/answer", answer=answer["text"], transfer=token).status_code == 303
    response = client.post(url + "/restore", answer)
    assert response.status_code == 200, response.text
    assert response.json()["text"] == "Ответ Северное сияние и test@example.org"
    assert response.json()["raw"] == answer["text"]
    assert client.post(url + "/restore", answer).json() == response.json()
    assert client.post(url + "/restore", answer | {"text": "Другой ответ"}).status_code == 409
    reopened = client.get(url).json()
    assert reopened["transfer"] is None and reopened["items"][-1] == response.json()

    assert client.post(url + "/texts", {"text": "Ещё вопрос test@example.org", "previous": token}).status_code == 202
    again = client.get(url).json()["preview"]["text"]
    assert "=== Ответ модели ===" in again and "<EMAIL_1>" in again and "test@example.org" not in again
    assert client.delete(f"/api/v1/chats/{chat}").status_code == 204
    assert client.get(url).status_code == 404


def test_policy_blocks_preview_and_stale_copy(api, repo):
    client = api()
    url, _ = create(client)
    assert client.post(url + "/texts", {"text": "Почта test@example.org", "previous": None}).status_code == 202
    before = client.get(url).json()["preview"]
    repo.set_policy(EntityType.EMAIL, Policy.BLOCK)
    result = client.get(url).json()
    blocked = result["preview"]
    assert (blocked["blocked"] or blocked["stale"]) and "text" not in blocked
    assert result["items"][0]["blocked"] and "sanitized" not in result["items"][0]
    assert client.post(url + "/copy", {"digest": before["digest"]}).status_code == 409


def test_manual_copy_successive_fragments(api, repo):
    client = api()
    url, chat = create(client)
    first = client.post(url + "/texts", {"text": "Почта test@example.org", "previous": None}).json()["item_id"]
    shown = client.get(url).json()["items"][0]
    first_copy = client.post(url + f"/items/{first}/copy", {"digest": shown["review_digest"]})
    assert first_copy.status_code == 200, first_copy.text
    assert first_copy.json()["text"] == "Почта <EMAIL_1>"
    token = first_copy.json()["transfer"]

    body = {"text": "Резерв backup@example.org", "previous": first}
    assert client.post(url + "/texts", body).status_code == 409
    assert repo.manual_transfer(chat)["id"] == token
    next_text = client.post(url + "/texts", body | {"transfer": token})
    assert next_text.status_code == 202, next_text.text
    second = next_text.json()["item_id"]
    assert client.post(url + "/restore", {"text": "Старый ответ", "transfer": token}).status_code == 409
    shown = client.get(url).json()["items"][-1]
    path = url + f"/items/{second}"
    next_copy = client.post(path + "/copy", {"digest": shown["review_digest"]}).json()
    assert next_copy["text"] == "Резерв <EMAIL_2>" and next_copy["transfer"] != token

    edit = {"text": "Резерв new@example.org", "digest": shown["edit_digest"]}
    assert client.client.patch(path, headers=client._headers(None), json=edit).status_code == 204
    shown = client.get(url).json()["items"][-1]
    body = {"digest": shown["review_digest"]}
    assert client.post(path + "/copy", body).status_code == 409
    recopied = client.post(path + "/copy", body | {"transfer": next_copy["transfer"]}).json()
    assert recopied["text"] == "Резерв <EMAIL_3>" and recopied["transfer"] != next_copy["transfer"]
    answer = client.post(url + "/restore", {"text": "Копия <EMAIL_1> и <EMAIL_3>", "transfer": recopied["transfer"]})
    assert answer.json()["text"] == "Копия test@example.org и new@example.org"

    repo.set_policy(EntityType.EMAIL, Policy.BLOCK)
    assert client.post(path + "/copy", body).status_code == 409


def test_manual_dialogue_accepts_repeated_answers_without_copy_and_inputs_during_cleanup(api, app, repo, monkeypatch):
    client = api()
    url, chat = create(client)
    first = client.post(url + "/restore", {"text": "Первый ответ"})
    assert first.status_code == 200, first.text
    assert first.json()["text"] == "Первый ответ"
    assert client.post(url + "/restore", {"text": "Второй ответ"}).json()["text"] == "Второй ответ"

    jobs = []
    service = app.state.service
    monkeypatch.setattr(service, "_submit", lambda submit, fn, *args: jobs.append((fn, args)))
    tail = client.get(url).json()["items"][-1]["id"]
    one = client.post(url + "/texts", {"text": "Почта test@example.org", "previous": tail}).json()["item_id"]
    two = client.post(url + "/texts", {"text": "Почта backup@example.org", "previous": one})
    assert two.status_code == 202, two.text
    assert client.post(url + "/restore", {"text": "Ответ во время очистки"}).status_code == 200
    assert len(jobs) == 2 and repo.item(chat, one).status == "queued"
    for fn, args in jobs:
        fn(*args)

    for _ in range(2):
        restored = client.post(url + "/restore", {"text": "Ответ <EMAIL_1> и <EMAIL_2>"})
        assert restored.json()["text"] == "Ответ test@example.org и backup@example.org"
    answers = [item for item in client.get(url).json()["items"] if item["role"] == "assistant"]
    assert len(answers) == 5 and answers[-1]["id"] != answers[-2]["id"]


def test_edit_manual_text_rechecks_the_version_and_preserves_the_copied_snapshot(api, repo, ivan):
    client = api()
    url, chat = create(client)
    item = client.post(url + "/texts", {"text": "Почта test@example.org", "previous": None}).json()["item_id"]
    path = url + f"/items/{item}"
    before = client.get(url).json()
    token = client.post(url + "/copy", {"digest": before["preview"]["digest"]}).json()["transfer"]
    edit = {"digest": before["items"][0]["edit_digest"], "text": "Почта new@example.org"}
    other = api("other")
    assert other.client.patch(path, headers=other._headers(None), json=edit).status_code == 404
    assert client.client.patch(path, headers=client._headers(None), json=edit).status_code == 204
    assert client.client.patch(path, headers=client._headers(None), json=edit).status_code == 409
    assert client.get(url).json()["items"][0]["sanitized"] == "Почта <EMAIL_2>"

    answer = client.post(url + "/restore", {"text": "Ответ <EMAIL_1>", "transfer": token}).json()
    assert answer["text"] == "Ответ test@example.org"
    edit = {"digest": answer["edit_digest"], "text": "Уточнённый ответ"}
    response = client.client.patch(url + f"/items/{token}", headers=client._headers(None), json=edit)
    assert response.status_code == 204, response.text
    assert client.get(url).json()["items"][-1]["text"] == edit["text"]
    assert repo.item(chat, token).original == answer["raw"]
    row = repo.conn.execute("SELECT sanitized_enc, meta FROM items WHERE id = ?", (token,)).fetchone()
    assert edit["text"].encode() not in row["sanitized_enc"] and edit["text"] not in row["meta"]

    raw_edit = ivan.post(f"/chats/{chat}/items/{token}/edit", text="Уточнение <EMAIL_2>",
                         digest=hashlib.sha256(edit["text"].encode()).hexdigest(),
                         raw_digest=hashlib.sha256(answer["raw"].encode()).hexdigest())
    assert raw_edit.status_code == 200 and "Уточнённый ответ" in raw_edit.text and "Уточнение new@example.org" in raw_edit.text
    assert client.get(url).json()["items"][-1]["text"] == edit["text"]
    raw_edit = ivan.post(f"/chats/{chat}/items/{token}/edit", text="Уточнение <EMAIL_2>", revision="replace",
                         digest=hashlib.sha256(edit["text"].encode()).hexdigest(),
                         raw_digest=hashlib.sha256(answer["raw"].encode()).hexdigest())
    assert raw_edit.status_code == 303
    retry = client.post(url + "/restore", {"text": answer["raw"], "transfer": token})
    assert retry.status_code == 200 and retry.json()["text"] == "Уточнение new@example.org"
    assert client.post(url + "/restore", {"text": "Уточнение <EMAIL_2>", "transfer": token}).status_code == 409


def test_legacy_manual_transfer_digest_is_protected_without_losing_the_transfer(api, repo):
    client = api()
    url, chat = create(client)
    client.post(url + "/texts", {"text": "Почта test@example.org", "previous": None})
    preview = client.get(url).json()["preview"]
    copied = client.post(url + "/copy", {"digest": preview["digest"]}).json()
    row = repo.manual_transfer(chat)
    assert row["digest"] != preview["digest"]
    repo.conn.execute("UPDATE manual_transfers SET digest = ? WHERE chat_id = ?", (preview["digest"], chat))
    Repository(repo.conn, repo.master, repo.clock)
    assert repo.manual_transfer(chat)["digest"] == row["digest"]
    assert client.post(url + "/copy", {"digest": preview["digest"]}).json() == copied


def test_manual_answer_marks_survive_reload_legacy_rows_and_edits(api, repo, ivan):
    client = api()
    url, chat = create(client)
    client.post(url + "/texts", {"text": "Почта test@example.org", "previous": None})
    answer = client.post(url + "/restore", {"text": "📧 <EMAIL_1> и <TERM_4242>"}).json()

    def marks(entry, field, text):
        return [(entry[text][mark["start"]:mark["end"]], mark["kind"], mark["type"]) for mark in entry[field]]

    raw = [("<EMAIL_1>", "restored", "EMAIL"), ("<TERM_4242>", "unknown", None)]
    restored = [("test@example.org", "restored", "EMAIL"), ("<TERM_4242>", "unknown", None)]
    for entry in (answer, client.get(url).json()["items"][-1]):
        assert marks(entry, "raw_marks", "raw") == raw
        assert marks(entry, "marks", "text") == restored
    html = ivan.get(f"/chats/{chat}").text
    assert '<mark class="r-restored" title="восстановлено" data-result-type="EMAIL">test@example.org</mark>' in html
    assert '<mark class="r-restored" title="восстановлено" data-result-type="EMAIL">&lt;EMAIL_1&gt;</mark>' in html

    repo.conn.execute("UPDATE items SET meta = json_remove(meta, '$.restored_segments', '$.raw_segments') "
                      "WHERE chat_id = ? AND id = ?", (chat, answer["id"]))
    legacy = client.get(url).json()["items"][-1]
    assert marks(legacy, "marks", "text") == restored
    assert marks(legacy, "raw_marks", "raw") == raw

    edit = {"text": "Адрес: test@example.org. Метка удалена.", "digest": legacy["edit_digest"]}
    response = client.client.patch(url + f"/items/{answer['id']}", headers=client._headers(None), json=edit)
    assert response.status_code == 204, response.text
    updated = client.get(url).json()["items"][-1]
    assert marks(updated, "marks", "text") == restored[:1]
    assert marks(updated, "raw_marks", "raw") == raw


def test_refresh_retries_an_earlier_failure_without_touching_later_text(api, repo, engines):
    client = api()
    url, chat = create(client)
    engines.unavailable = "layer unavailable"
    old = client.post(url + "/texts", {"text": "first", "previous": None}).json()["item_id"]
    engines.unavailable = ""
    client.post(url + "/texts", {"text": "second", "previous": old})
    assert [item.status for item in repo.items(chat)] == ["failed", "done"]
    assert client.post(url + "/refresh", {}).status_code == 204
    assert [item.status for item in repo.items(chat)] == ["done", "done"]
