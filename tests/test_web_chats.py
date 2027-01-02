import re
import uuid

import pytest

from cleaner import service
from cleaner.core.pipeline import SanitizeResult
from cleaner.core.types import EntityType as T, Policy
from cleaner.storage.repo import Item
from cleaner.web.app import create_app
from cleaner.web.jobs import INTERRUPTED


def test_new_chat_gets_a_dated_title_and_the_list_is_searchable(ivan):
    chat_id = ivan.chat(title="")
    assert "Чат от 14.10.2026 09:00" in ivan.get(f"/chats/{chat_id}").text
    ivan.chat("Сервер почты")
    response = ivan.post("/chats/search", q="ПОЧТЫ")
    assert not response.request.url.query and response.headers["cache-control"] == "no-store"
    found = response.text
    assert "Сервер почты" in found and "Чат от" not in found


def test_legacy_generated_title_is_displayed_as_chat_without_renaming_saved_titles(ivan, repo):
    legacy_title = "Консультация от 14.10.2026 09:00"
    legacy = ivan.chat(legacy_title)
    custom = ivan.chat("Консультация от 01.10.2026 09:00")
    assert "Чат от 14.10.2026 09:00" in ivan.get(f"/chats/{legacy}").text
    assert f'href="/chats/{legacy}"' in ivan.post("/chats/search", q="Чат от").text
    assert "Консультация от 01.10.2026 09:00" in ivan.get(f"/chats/{custom}").text
    assert repo.chat(legacy).title == legacy_title


def test_input_is_shown_cleaned_and_downloadable(ivan):
    chat_id = ivan.chat()
    assert ivan.post(f"/chats/{chat_id}/input", text="почта a@x.example").status_code == 303
    page = ivan.get(f"/chats/{chat_id}/advanced").text
    assert "&lt;EMAIL_1&gt;" in page and "a@x.example" not in page
    item_id = re.search(r'id="item-([0-9a-f]+)"', page).group(1)
    download = ivan.get(f"/chats/{chat_id}/items/{item_id}/download")
    assert download.text == "почта <EMAIL_1>"
    assert download.headers["content-disposition"].startswith("attachment")


def test_text_form_rejects_an_unsupported_source(ivan, repo):
    chat_id = ivan.chat()
    response = ivan.post(f"/chats/{chat_id}/input", text="Пример текста", source="unknown")
    assert response.status_code == 400
    assert not repo.items(chat_id)


@pytest.mark.parametrize("source", ["paste", "upload"])
def test_strict_config_is_applied_to_download_refresh_and_outgoing_request(ivan, repo, source):
    chat_id = ivan.chat()
    base = f"/chats/{chat_id}"
    text = 'X="on"\nY=1'
    if source == "upload":
        response = ivan.client.post(f"{base}/upload", data={"csrf": ivan.csrf, "strict_config": "yes"},
                                    files={"file": (".env", text.encode())})
    else:
        response = ivan.post(f"{base}/input", text=text, strict_config="yes")
    assert response.status_code == 303
    item_path = response.headers["location"]
    expected = 'X="<SECRET_1>"\nY=<SECRET_2>'
    assert ivan.get(f"{item_path}/download").text == expected

    app_service = service.ChatService(repo)
    user_id = repo.chat(chat_id).user_id
    app_service.refresh(chat_id, user_id)
    assert ivan.get(f"{item_path}/download").text == expected
    preview = app_service.manual(chat_id)
    assert preview.outgoing.sendable and not preview.stale
    assert preview.outgoing.context.messages[0].text == expected


def test_answer_is_restored_with_the_view_as_received(ivan):
    chat_id = ivan.chat()
    ivan.post(f"/chats/{chat_id}/input", text="почта a@x.example")
    ivan.post(f"/chats/{chat_id}/answer", answer="Напишите на <EMAIL_1> и <PERSON_7>")
    page = ivan.get(f"/chats/{chat_id}/advanced").text
    assert 'class="r-restored"' in page and "a@x.example</mark>" in page
    assert 'class="r-unknown"' in page
    raw = page.split('<details class="raw">', 1)[1].split('</details>', 1)[0]
    assert '<mark class="r-restored" title="восстановлено" data-result-type="EMAIL">&lt;EMAIL_1&gt;</mark>' in raw
    assert '<mark class="r-unknown" title="неизвестная метка">&lt;PERSON_7&gt;</mark>' in raw
    assert "a@x.example" not in raw                                    # вид «как получено» (FR-7.11)


def test_only_the_owner_can_cancel_the_current_manual_transfer(ivan, boss, repo):
    chat = ivan.chat()
    url = f"/chats/{chat}/manual/cancel"
    state, _ = repo.load_state(chat)
    repo.save_manual_transfer(chat, "current", "digest", 0, state)
    assert boss.post(url, transfer="current").status_code == 404
    assert ivan.post(url, transfer="previous").status_code == 303
    assert repo.manual_transfer(chat)["id"] == "current"
    assert ivan.post(url, transfer="current").status_code == 303
    assert repo.manual_transfer(chat) is None


def test_manual_conversation_adds_both_directions_to_the_same_history(ivan, boss, repo):
    chat_id = ivan.chat()
    base = f"/chats/{chat_id}"
    page = ivan.get(base)
    assert f'href="{base}/advanced">Расширенный режим</a>' in page.text
    assert '<div class="tabs"' not in page.text
    legacy = ivan.get(f"{base}/conversation")
    assert (legacy.status_code, legacy.headers["location"]) == (303, base)
    assert page.headers["cache-control"] == "no-store"
    assert f'action="{base}/input"' in page.text and f'action="{base}/answer"' in page.text
    assert boss.get(base).status_code == boss.get(f"{base}/advanced").status_code == 404

    for number, address in enumerate(("a@x.example", "b@x.example"), 1):
        added = ivan.post(f"{base}/input", text=f"Почта {address}", back="conversation")
        question = repo.items(chat_id)[-1]
        assert (added.status_code, added.headers["location"]) == (303, f"{base}#item-{question.id}")
        added = ivan.post(f"{base}/answer", answer=f"Ответ <EMAIL_{number}>")
        assert (added.status_code, added.headers["location"].split("#")[0]) == (303, base)

    rows = re.findall(r'<article class="conversation-columns conversation-pair"[^>]*>(.*?)</article>',
                      ivan.get(base).text, re.S)
    assert len(rows) == 4
    for index, row in enumerate(rows):
        left, right = row.split('<div class="panel conversation-cell">')[1:]
        turn = index // 2 + 1
        address = ("a@x.example", "b@x.example")[turn - 1]
        assert address in left and address not in right and f"&lt;EMAIL_{turn}&gt;" in right
        if index % 2 == 0:
            assert 'data-copy="clean-' in right
        else:
            assert 'class="r-restored"' in left

    advanced = ivan.get(f"{base}/advanced").text
    assert f'href="{base}">Переписка</a>' in advanced and 'data-tab="file"' in advanced
    assert "Замен в запросе" in advanced and 'data-conversation-feed' not in advanced
    added = ivan.post(f"{base}/answer", answer="Дальше <EMAIL_2>", back="advanced")
    assert (added.status_code, added.headers["location"].split("#")[0]) == (303, f"{base}/advanced")


def test_manual_conversation_polls_and_holds_blocked_output(ivan, app, repo):
    chat_id = ivan.chat()
    base = f"/chats/{chat_id}"
    item = repo.add_item(chat_id, Item(uuid.uuid4().hex, 0, "input", "Почта a@x.example", None, status="queued"))
    poll = f'data-poll="{base}/items/{item.id}/status"'
    page = ivan.get(base).text
    assert poll in page and f'data-copy="clean-{item.id}"' not in page

    app.state.service.process(chat_id, item.id, repo.chat(chat_id).user_id)
    repo.set_policy(T.EMAIL, Policy.BLOCK)
    page = ivan.get(base).text
    assert poll not in page and "Выдача заблокирована" in page
    assert f'data-copy="clean-{item.id}"' not in page and "&lt;EMAIL_1&gt;" not in page
    assert f'href="{base}/items/{item.id}"' in page


def test_answer_shows_the_replacements_of_the_texts_since_the_previous_answer(ivan):
    """FR-7.5: счётчик ответа — замены в его запросе, а не вся таблица замен чата (у второго ответа в ней 3)."""
    chat_id = ivan.chat()
    ivan.post(f"/chats/{chat_id}/input", text="почта a@x.example и b@x.example")
    ivan.post(f"/chats/{chat_id}/answer", answer="Ответ <EMAIL_1>")
    ivan.post(f"/chats/{chat_id}/input", text="ещё c@x.example")
    ivan.post(f"/chats/{chat_id}/answer", answer="Ответ <EMAIL_3>")
    page = ivan.get(f"/chats/{chat_id}/advanced").text
    assert re.findall(r"Замен в запросе: (\d+), восстановлено: (\d+)", page) == [
        ("2", "1"), ("1", "1"),
    ]


def test_markup_in_title_text_and_answer_is_shown_as_text(ivan):
    chat_id = ivan.chat("<img src=x onerror=alert(1)>")
    ivan.post(f"/chats/{chat_id}/input", text="<script>alert(1)</script> a@x.example")
    ivan.post(
        f"/chats/{chat_id}/answer",
        answer='<img src="https://evil.example.org/p.png"> [ссылка](https://evil.example.org/?q=<EMAIL_1>)',
    )
    page = ivan.get(f"/chats/{chat_id}/advanced").text
    assert "<script>alert" not in page and "<img" not in page and 'href="https://evil' not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "a@x.example" not in page            # метка в посторонней ссылке не восстановлена (FR-7.8)


def test_empty_and_oversized_input_are_refused(ivan, repo):
    chat_id = ivan.chat()
    for text in ("", "   \r\n  "):
        assert ivan.post(f"/chats/{chat_id}/input", text=text).status_code == 400
    response = ivan.post(f"/chats/{chat_id}/input", text="x" * 500_001)
    assert response.status_code == 413 and "500000" in response.text
    assert repo.items(chat_id) == []


def test_rename_and_delete_with_confirmation(ivan):
    chat_id = ivan.chat()
    ivan.post(f"/chats/{chat_id}/rename", title="Новое имя")
    assert "Новое имя" in ivan.get("/chats").text
    assert ivan.post(f"/chats/{chat_id}/delete").status_code == 400
    assert ivan.post(f"/chats/{chat_id}/delete", confirm="yes").headers["location"] == "/chats"
    assert ivan.get(f"/chats/{chat_id}").status_code == 404


def gold_chat(ivan, repo, source: str = "") -> str:
    chat_id = ivan.chat()
    ivan.post(f"/chats/{chat_id}/input", text="почта a@x.example")
    ivan.post(f"/chats/{chat_id}/items/{repo.items(chat_id)[0].id}/gold", purpose="tuning", source=source)
    return chat_id


def test_chat_is_deleted_with_its_gold_examples_unless_the_owner_keeps_them(ivan, repo):
    """Находка «Удаление чата «безвозвратно», а пример эталона из него остаётся»: форма называет число примеров эталона
    из чата и по умолчанию удаляет их той же операцией — и тех, что сохранены под другим источником документа; снятая
    отметка оставляет их под общим ключом, и форма говорит это заранее. В журнал — только числа."""
    other = gold_chat(ivan, repo, source="Договор 7")
    chat_id = gold_chat(ivan, repo, source="Договор 9")
    ivan.post(f"/chats/{chat_id}/input", text="почта b@x.example")
    ivan.post(f"/chats/{chat_id}/items/{repo.items(chat_id)[-1].id}/gold", purpose="tuning", source="Договор 9")
    page = ivan.get(f"/chats/{chat_id}/advanced").text
    assert re.search(r'<input type="checkbox" name="gold" value="yes" checked> Удалить и примеры эталона из этого чата — 2', page)
    assert "останутся в эталонном наборе под общим ключом" in page
    assert ivan.post(f"/chats/{chat_id}/delete", confirm="yes", gold_shown="yes", gold="yes").status_code == 303
    assert [row.metadata["source"] for row in repo.gold()] == ["Договор 7"]
    assert [e.details for e in repo.audit_events("chat_deleted")] == [{"gold": 2}]
    assert "примеры эталона" not in ivan.get(f"/chats/{ivan.chat()}/advanced").text           # без примеров — без отметки
    ivan.post(f"/chats/{other}/delete", confirm="yes", gold_shown="yes")              # отметка снята
    assert [row.metadata["source"] for row in repo.gold()] == ["Договор 7"]
    assert repo.audit_events("chat_deleted")[0].details == {"gold_kept": 1}


def test_copy_and_download_are_blocked_while_a_leak_is_found(ivan, repo):
    chat_id = ivan.chat()
    ivan.post(f"/chats/{chat_id}/input", text="клиент Ромашка")
    repo.add_dictionary("always", "Ромашка", T.ORG)
    item_id = repo.items(chat_id)[0].id
    page = ivan.get(f"/chats/{chat_id}/advanced").text
    assert "data-copy" not in page and "Выдача заблокирована" in page       # SEC-2
    assert ivan.get(f"/chats/{chat_id}/items/{item_id}/download").status_code == 409


@pytest.mark.parametrize("multipart", [True, pytest.param(False, marks=pytest.mark.integration)])
def test_largest_allowed_text_is_accepted(ivan, repo, monkeypatch, multipart):
    """FR-2.1, финальный обзор 1В: 500 000 знаков, даже четырёхбайтных, принимаются целиком — без отказа
    библиотеки форм (Starlette по умолчанию ограничивает поле одним мегабайтом). Очистка подменена:
    здесь проверяется приём формы, скорость очистки длинного текста — тесты NFR-4."""
    monkeypatch.setattr(service, "sanitize", lambda state, text, settings, layers, **kwargs: SanitizeResult(text, []))
    chat_id = ivan.chat()
    path = f"/chats/{chat_id}/input"
    text = "😀" * 500_000
    if multipart:
        response = ivan.client.post(path, data={"csrf": ivan.csrf}, files={"text": (None, text)})
    else:
        response = ivan.post(path, text=text)
    assert response.status_code == 303, response.text[:200]
    [item] = repo.items(chat_id)
    assert item.status == "done"
    assert item.original == item.sanitized == text


def test_status_of_a_text_is_served_as_json_without_its_content(ivan, repo):
    chat_id = ivan.chat()
    ivan.post(f"/chats/{chat_id}/input", text="почта a@x.example")
    item_id = repo.items(chat_id)[0].id
    response = ivan.get(f"/chats/{chat_id}/items/{item_id}/status")
    assert response.json() == {"status": "done", "risk": "", "progress": ""}
    assert "a@x.example" not in response.text
    assert ivan.get(f"/chats/{chat_id}/items/{'0' * 32}/status").status_code == 404


def test_text_in_progress_is_polled_and_not_shown(ivan, repo):
    chat_id = ivan.chat()
    item = repo.add_item(chat_id, Item(uuid.uuid4().hex, 0, "input", "почта a@x.example", None, status="queued"))
    poll = f'data-poll="/chats/{chat_id}/items/{item.id}/status"'
    for path in (f"/chats/{chat_id}/advanced", f"/chats/{chat_id}/items/{item.id}"):
        page = ivan.get(path).text
        assert poll in page and "a@x.example" not in page, path
    assert ivan.get(f"/chats/{chat_id}/items/{item.id}/download").status_code == 409


def test_text_left_running_fails_at_start_and_can_be_run_again(ivan, repo, clock, engines, jobs):
    """Обзор плана 2+4, пункт 1 (NFR-6)."""
    chat_id = ivan.chat()
    item = repo.add_item(chat_id, Item(uuid.uuid4().hex, 0, "input", "почта a@x.example", None, status="running"))
    create_app(repo, clock, secure_cookies=False, engines=engines, jobs=jobs)          # перезапуск службы
    stored = repo.item(chat_id, item.id)
    assert (stored.status, stored.meta["error"]) == ("failed", INTERRUPTED)
    assert [e.details for e in repo.audit_events("jobs_interrupted")] == [{"count": 1}]
    page = ivan.get(f"/chats/{chat_id}/advanced").text
    assert INTERRUPTED in page and f"/items/{item.id}/retry" in page
    ivan.post(f"/chats/{chat_id}/items/{item.id}/retry")
    assert repo.item(chat_id, item.id).sanitized == "почта <EMAIL_1>"
    assert ivan.post(f"/chats/{chat_id}/items/{'0' * 32}/retry").status_code == 404


def test_chat_deleted_while_the_wal_is_held_is_gone_and_the_error_is_logged(ivan, repo, wal_reader):
    """Обзор 1В: журнал WAL не усечён — администратор видит это в журнале событий, удаление всё равно состоялось."""
    chat_id = ivan.chat()
    response = ivan.post(f"/chats/{chat_id}/delete", confirm="yes")
    assert response.headers["location"] == "/chats"
    assert ivan.get(f"/chats/{chat_id}").status_code == 404
    assert [e.details for e in repo.audit_events("error")] == [{"kind": "CheckpointBusy", "stage": "delete"}]
    assert len(repo.audit_events("chat_deleted")) == 1


def flat(html: str) -> str:
    return " ".join(html.split())


def test_layer_is_switched_off_for_a_chat_shown_on_the_review_and_logged(ivan, repo):
    """FR-3.8: отключение — явным действием, видно на экране проверки, записано в журнал."""
    chat_id = ivan.chat()
    assert "Слой 4 — модели распознавания имён: включён" in flat(ivan.get(f"/chats/{chat_id}/advanced").text)
    ivan.post(f"/chats/{chat_id}/layers", layer="ner", enabled="no")
    assert "Слой 4 — модели распознавания имён: выключен" in flat(ivan.get(f"/chats/{chat_id}/advanced").text)
    ivan.post(f"/chats/{chat_id}/input", text="почта a@x.example")
    item_id = repo.items(chat_id)[0].id
    page = flat(ivan.get(f"/chats/{chat_id}/items/{item_id}").text)
    assert ("Переключатель «Имена и организации» (слой 4 — модели распознавания имён) был выключен: для этого текста "
            "слой не выполнялся") in page
    assert [e.details for e in repo.audit_events("layer_changed")] == [{"layer": "ner", "enabled": False}]
    assert ivan.post(f"/chats/{chat_id}/layers", layer="rules", enabled="no").status_code == 400


def test_chat_mode_filter_survives_return_and_searches_only_owned_key_names(ivan, boss, repo):
    normal = ivan.chat("Обычный вопрос")
    user_id = repo.user_by_login("ivan").id
    agent = repo.create_chat(user_id, "Автоматический разговор", kind="agent")
    key_id = repo.add_api_key(user_id, "Мой сборщик", "synthetic-hash", "1234")
    repo.add_conversation("a" * 64, agent, key_id, "synthetic-session")
    repo.create_chat(repo.user_by_login("boss").id, "Чужой чат")
    filtered = ivan.get("/chats", kind="agent")
    assert f'href="/chats/{agent}"' in filtered.text and f'href="/chats/{normal}"' not in filtered.text
    assert "Мой сборщик" in filtered.text and "Последний запрос:" in filtered.text
    returned = ivan.get(f"/chats/{agent}").text
    assert 'aria-current="page">Агенты</a>' in returned and f'href="/chats/{normal}"' not in returned
    found = ivan.post("/chats/search?kind=agent", q="СБОРЩИК").text
    assert "Автоматический разговор" in found and "/chats/search?kind=chat" in found
    ordinary = ivan.get("/chats", kind="chat").text
    assert f'href="/chats/{normal}"' in ordinary and f'href="/chats/{agent}"' not in ordinary
    all_chats = ivan.get("/chats", kind="all").text
    assert f'href="/chats/{normal}"' in all_chats and f'href="/chats/{agent}"' in all_chats
    assert "Чужой чат" not in all_chats


def test_chat_list_batches_agent_conversations(ivan, boss, repo):
    for login, titles in (("ivan", ("Первый агент", "Второй агент")), ("boss", ("Чужой агент",))):
        user = repo.user_by_login(login)
        key = repo.add_api_key(user.id, f"Ключ {login}", login, "1234")
        for title in titles:
            chat_id = repo.create_chat(user.id, title, kind="agent")
            repo.add_conversation(chat_id, chat_id, key, "synthetic-session")
    statements = []
    repo.conn.set_trace_callback(statements.append)
    try:
        page = ivan.get("/chats", kind="agent")
    finally:
        repo.conn.set_trace_callback(None)
    assert "Первый агент" in page.text and "Второй агент" in page.text and "Ключ ivan" in page.text
    assert "Чужой агент" not in page.text and "Ключ boss" not in page.text
    assert sum("FROM agent_conversations" in sql or "JOIN agent_conversations" in sql for sql in statements) == 1
