"""Application preview/send boundary; synthetic documents and an in-process cloud only."""
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from cleaner.core.types import EntityType, Policy
from cleaner.storage.repo import Provider


@pytest.fixture
def integration(api, repo, app):
    client = api()
    provider = repo.add_provider(Provider("", "Test", "openai", "https://llm.example/v1", "bearer",
                                         "synthetic-test-key", ("test-model",)))
    repo.conn.execute("UPDATE api_keys SET upstream = ?, models = ? WHERE id = ?",
                      (f"provider:{provider}", '["test-model"]', client.key_id))
    calls = []

    def cloud(context, *args, **kwargs):
        kwargs["before_send"]()
        calls.append(context)
        yield "Ответ <EMAIL_1> и [ссылка](https://external.example/?v=<EMAIL_1>)"

    app.state.service.cloud_send = cloud
    cid = client.post("/api/v1/chats", json={"layers": {"ner": False}}).json()["id"]
    return client, cid, calls


def preview(integration, text="Почта ivan@contoso.ru", **fields):
    client, cid, _ = integration
    return client.post(f"/api/v1/chats/{cid}/requests", json={
        "model": "test-model", "messages": [{"role": "user", "content": text}], **fields,
    })


def send(integration, receipt):
    client, cid, _ = integration
    return client.post(f"/api/v1/chats/{cid}/requests/send", json={"receipt": receipt})


def test_preview_has_no_cloud_side_effect_and_send_restores_browser_safely(integration):
    client, cid, calls = integration
    shown = preview(integration)
    assert shown.status_code == 200, shown.text
    body = shown.json()
    assert body["deliverable"] and body["counts"]["EMAIL"] == 1 and calls == []
    assert body["expires_at"].endswith("+00:00")
    assert "ivan@contoso.ru" not in json.dumps(body)
    assert "<EMAIL_1>" in body["messages"][-1]["content"]
    sent = send(integration, body["receipt"])
    assert sent.status_code == 202, sent.text
    assert len(calls) == 1 and "ivan@contoso.ru" not in " ".join(calls[0].texts())
    events = client.get(f'/api/v1/chats/{cid}/answers/{sent.json()["item_id"]}/events')
    done = json.loads([line[6:] for line in events.text.splitlines() if line.startswith("data: ")][-1])
    assert done["status"] == "done" and "Ответ ivan@contoso.ru" in done["text"]
    assert "https://external.example/?v=ivan@contoso.ru" not in done["text"]
    assert done["raw"].startswith("Ответ <EMAIL_1>")
    retry = send(integration, body["receipt"])
    assert retry.status_code == 202 and retry.json() == {"item_id": sent.json()["item_id"], "status": "done"}
    assert len(calls) == 1


def test_queued_answer_events_time_out_without_cancelling_the_request(integration, repo, monkeypatch):
    from cleaner.storage.repo import Item

    client, cid, _ = integration
    repo.add_item(cid, Item("pending", 0, "answer", "", None, source="api", status="queued"))
    monkeypatch.setattr("cleaner.web.routes_api.MAX_WAIT", 0)
    response = client.get(f"/api/v1/chats/{cid}/answers/pending/events")
    assert response.text.startswith("event: done\n")
    done = json.loads(response.text.split("data: ")[1])
    assert done["status"] == "failed" and "очереди" in done["error"]
    assert repo.item_status(cid, "pending") == "queued"


def test_answer_events_end_without_text_on_failed_restoration(integration, monkeypatch):
    from cleaner.core.restore import RestoreLimit

    client, cid, _ = integration
    item = send(integration, preview(integration).json()["receipt"]).json()["item_id"]

    def refuse(*args):
        raise RestoreLimit("synthetic-private-detail")

    monkeypatch.setattr("cleaner.web.routes_api.restore_text", refuse)
    response = client.get(f"/api/v1/chats/{cid}/answers/{item}/events")
    assert response.text.startswith("event: done\n")
    done = json.loads(response.text.split("data: ")[1])
    assert done["status"] == "failed" and done["error"] and not done["text"] and not done["raw"]
    assert "synthetic-private-detail" not in response.text


def test_concurrent_acceptance_of_one_receipt_dispatches_once(integration, monkeypatch):
    from cleaner.integration import IntegrationService

    receipt = preview(integration).json()["receipt"]
    rendezvous = threading.Barrier(2, timeout=3)
    build = IntegrationService._build_request

    def overlap(self, *args, **kwargs):
        result = build(self, *args, **kwargs)
        rendezvous.wait()
        return result

    monkeypatch.setattr(IntegrationService, "_build_request", overlap)
    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(lambda _: send(integration, receipt), range(2))
    assert first.status_code == second.status_code == 202
    assert first.json()["item_id"] == second.json()["item_id"]
    assert len(integration[2]) == 1


def test_queued_studio_request_respects_a_new_block(integration, repo, app):
    jobs = []
    app.state.service.send_submit = lambda fn, *args: jobs.append((fn, args))
    _, cid, calls = integration
    shown = preview(integration, "token=+79161234567abcdef").json()
    assert shown["deliverable"]
    result = send(integration, shown["receipt"])
    assert result.status_code == 202
    repo.set_policy(EntityType.PHONE, Policy.BLOCK)
    fn, args = jobs.pop()
    fn(*args)
    answer = repo.item(cid, result.json()["item_id"])
    assert answer.status == "failed" and "проверьте запрос" in answer.meta["error"]
    assert calls == [] and repo.audit_events("cloud_send") == []


@pytest.mark.parametrize("change", ["disabled", "chat_layer", "default_layer"])
def test_queued_studio_request_rechecks_access_and_layers(integration, repo, app, change):
    client, cid, calls = integration
    jobs = []
    app.state.service.send_submit = lambda fn, *args: jobs.append((fn, args))
    receipt = preview(integration).json()["receipt"]
    sent = send(integration, receipt)
    assert sent.status_code == 202
    if change == "disabled":
        assert repo.set_disabled(repo.api_key(client.key_id).user_id, True)
    elif change == "chat_layer":
        repo.set_chat_layer(cid, "llm", True)
    else:
        repo.set_layer_defaults(repo.layer_defaults() | {"llm": True})
    fn, args = jobs.pop()
    fn(*args)
    assert repo.item(cid, sent.json()["item_id"]).status == "failed"
    assert calls == [] and not repo.audit_events("cloud_send")


def test_oversize_cloud_receipt_does_not_commit_preview(integration, repo, monkeypatch):
    _, cid, _ = integration
    version = repo.chat_version(cid)
    monkeypatch.setattr("cleaner.web.routes_api._RECEIPT_LIMIT", 240)
    assert preview(integration, "Почта ivan@example.test " + "x" * 300).status_code == 413
    assert repo.chat_version(cid) == version
    assert not repo.load_state(cid)[0].entities


def test_accepted_receipt_is_bound_to_the_original_key_and_expiry(integration, api, clock):
    _, cid, calls = integration
    receipt = preview(integration).json()["receipt"]
    assert send(integration, receipt).status_code == 202
    other_key = api()
    assert other_key.post(f"/api/v1/chats/{cid}/requests/send", json={"receipt": receipt}).status_code == 409
    clock.advance(seconds=601)
    expired = send(integration, receipt)
    assert expired.status_code == 409 and expired.json()["error"]["code"] == "receipt_expired"
    assert len(calls) == 1


def test_new_preview_expires_previous_one_and_tampering_never_sends(integration):
    old = preview(integration).json()["receipt"]
    newer = preview(integration, "Ещё ivan@contoso.ru").json()["receipt"]
    assert send(integration, old).status_code == 409
    invalid = send(integration, "!" + newer)
    assert invalid.status_code == 409 and invalid.json()["error"]["code"] == "receipt_invalid"
    assert integration[2] == []
    assert send(integration, newer).status_code == 202


def test_expiry_revocation_and_other_owner_are_enforced(integration, api, clock, repo):
    client, cid, calls = integration
    receipt = preview(integration).json()["receipt"]
    other = api("petr")
    assert other.post(f"/api/v1/chats/{cid}/requests/send", json={"receipt": receipt}).status_code == 404
    clock.advance(seconds=601)
    assert send(integration, receipt).status_code == 409
    repo.disable_api_key(client.key_id)
    assert send(integration, receipt).status_code == 401
    assert calls == []


def test_block_policy_and_unscoped_model_cannot_send(integration, repo):
    repo.set_policy(EntityType.EMAIL, Policy.BLOCK)
    shown = preview(integration).json()
    assert not shown["deliverable"] and shown["blocked"]
    assert shown["messages"] == []
    blocked = send(integration, shown["receipt"])
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == "receipt_blocked"
    assert preview(integration, model="other-model").status_code == 409
    assert integration[2] == []


def test_policy_change_after_preview_is_checked_again(integration, repo):
    shown = preview(integration).json()
    repo.set_policy(EntityType.EMAIL, Policy.BLOCK)
    assert send(integration, shown["receipt"]).status_code == 409
    assert integration[2] == []


def test_model_list_obeys_key_scope_and_binary_content_is_rejected(integration, api):
    assert integration[0].get("/api/v1/models").json() == {"data": [{"id": "test-model"}]}
    assert api().get("/api/v1/models").status_code == 403
    assert preview(integration, messages=[{"role": "user", "content": [{"type": "image_url"}]}]).status_code == 422


@pytest.mark.parametrize("fields", [
    {"tools": [{"type": "function", "function": {"name": "lookup"}}]},
    {"messages": [{"role": "user", "content": "Проверка", "tool_calls": []}]},
])
def test_unsupported_request_fields_are_rejected(integration, fields):
    assert preview(integration, **fields).status_code == 422
    assert integration[2] == []


def test_layer_enabled_during_preview_requires_a_new_preview(integration, repo, engines, monkeypatch):
    from cleaner.integration import IntegrationService

    client, _, calls = integration
    cid = client.post("/api/v1/chats", json={}).json()["id"]
    integration = client, cid, calls
    repo.set_layer_defaults({"ner": False, "llm": False})
    engines.ner_layer.marks["Synthetic Orchard"] = EntityType.PERSON
    build = IntegrationService._build_request

    def toggle(self, *args, **kwargs):
        result = build(self, *args, **kwargs)
        repo.set_layer_defaults({"ner": True, "llm": False})
        return result

    with monkeypatch.context() as patch:
        patch.setattr(IntegrationService, "_build_request", toggle)
        old = preview(integration, "Synthetic Orchard").json()
    assert old["counts"] == {} and engines.ner_layer.calls == 0
    assert send(integration, old["receipt"]).status_code == 409 and calls == []
    new = preview(integration, "Synthetic Orchard").json()
    assert new["counts"] == {"PERSON": 1}
    assert send(integration, new["receipt"]).status_code == 202


def test_manual_rules_are_context_scoped_and_old_receipt_is_invalid(integration, repo):
    old = preview(integration, "Проект Северное сияние").json()
    fixed = preview(integration, "Проект Северное сияние", rules=[
        {"action": "mask", "value": "Северное сияние", "type": "TERM"},
    ])
    assert fixed.status_code == 200, fixed.text
    assert "Северное сияние" not in json.dumps(fixed.json()["messages"], ensure_ascii=False)
    assert send(integration, old["receipt"]).status_code == 409
    next_request = preview(integration, "Снова Северное сияние").json()
    assert "Северное сияние" not in json.dumps(next_request["messages"], ensure_ascii=False)
    client, _, _ = integration
    other_id = client.post("/api/v1/chats", json={"layers": {"ner": False}}).json()["id"]
    assert repo.load_state(other_id)[0].rules == []


def test_manual_mask_cannot_weaken_secret_policy(integration):
    shown = preview(integration, "Пароль: SyntheticSecretABC123", rules=[
        {"action": "mask", "value": "SyntheticSecretABC123", "type": "TERM"},
    ])
    assert shown.status_code == 409, shown.text


def test_failed_required_layer_is_a_closed_boundary(integration, repo, app, monkeypatch):
    from cleaner.core.detect.base import DetectorError

    repo.set_chat_layer(integration[1], "ner", True)

    def unavailable():
        raise DetectorError("synthetic layer failure")

    monkeypatch.setattr(app.state.service.engines, "ner", unavailable)
    response = preview(integration)
    assert response.status_code == 503 and integration[2] == []
    assert "synthetic layer failure" not in response.text


def test_blocked_preview_cannot_be_promoted_and_initial_assistant_is_rejected(integration, repo):
    client, chat_id, calls = integration
    repo.set_policy(EntityType.EMAIL, Policy.BLOCK)
    version = repo.chat_version(chat_id)
    response = preview(integration, messages=[{"role": "assistant", "content": "a@example.org"},
                                              {"role": "user", "content": "ok"}])
    assert response.status_code == 409 and repo.chat_version(chat_id) == version
    shown = preview(integration).json()
    assert not shown["deliverable"]
    repo.set_policy(EntityType.EMAIL, Policy.MASK)
    assert send(integration, shown["receipt"]).status_code == 409
    assert not calls
