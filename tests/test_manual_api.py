import uuid

import pytest

from cleaner.core.types import EntityType, Policy
from cleaner.storage.repo import Item, Repository


def create(client):
    chat_id = uuid.uuid4().hex
    url = f"/api/v1/manual/chats/{chat_id}"
    for _ in range(2):
        result = client.client.put("/api/v1/manual/chats", headers=client._headers(None), json={"id": chat_id})
        assert result.status_code == 204
    return url, chat_id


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
