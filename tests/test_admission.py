"""Регрессии допуска очереди, очистки RAM multipart и отмены без хранения исходных файлов."""
import asyncio
import io
import json
from concurrent.futures import Executor, Future
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from pdfgen import make_pdf
from starlette.datastructures import Headers

from cleaner.queueing import Budget, QueueFull
from cleaner.service import ChatService
from cleaner.storage.repo import Item, Provider
from cleaner.web import app as app_module
from cleaner.web import deps
from cleaner.web.app import BodyLimit
from cleaner.web.jobs import CANCELLED, EXPIRED, FILE_CANCELLED, Jobs

TEXT_PAGE = "Contact petrov.test@kontora-test.ru for access"


class Deferred(Executor):
    def __init__(self):
        self.tasks = []

    def submit(self, fn, /, *args, **kwargs):
        future = Future()
        self.tasks.append((future, fn, args))
        return future

    def run(self):
        future, fn, args = self.tasks.pop(0)
        if future.set_running_or_notify_cancel():
            future.set_result(fn(*args))


def test_budget_checks_both_users_and_shared_capacity_and_releases():
    budget = Budget(jobs=2, bytes_=20, user_jobs=1, user_bytes=15)
    first = budget.reserve("a", 8)
    with pytest.raises(QueueFull) as personal:
        budget.reserve("a", 1)
    assert personal.value.status == 429
    second = budget.reserve("b", 10)
    with pytest.raises(QueueFull) as shared:
        budget.reserve("c", 3)
    assert shared.value.status == 503
    first.release()
    first.release()
    second.release()
    assert budget.usage() == (0, 0)


def test_request_body_admission_refuses_before_receive(app):
    app.state.jobs.budget.max_bytes = 1
    scope = {"type": "http", "method": "POST", "path": "/api/v1/chats", "app": app, "headers": []}
    sent = []

    async def refuse(*args):
        pytest.fail("overloaded body was consumed or routed")

    async def send(message):
        sent.append(message)

    asyncio.run(BodyLimit(refuse)(scope, refuse, send))
    assert sent[0]["status"] == 503
    assert (b"retry-after", b"5") in sent[0]["headers"]
    assert app.state.jobs.budget.usage() == (0, 0)


async def _call(app, inner, method, path, body=b"", headers=()):
    """Запрос через настоящий BodyLimit к заглушке приложения; возвращает (статус, тело ответа)."""
    scope = {"type": "http", "method": method, "path": path, "app": app, "headers": list(headers)}
    sent = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent.append(message)

    await BodyLimit(inner)(scope, receive, send)
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])


def test_hanging_agent_streams_neither_hold_budget_nor_block_login_and_api(app):
    """16 потоков ответа агентам по минуте: резерв тела отпущен по приёму, сверх AGENT_WORKERS — 429 в виде протокола
    агента, а вход и /api/v1 принимаются (раньше — 503 «Служба занята»)."""
    budget, slots = app.state.jobs.budget, app.state.agent_slots
    answering = asyncio.Event()

    async def inner(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        if scope["path"].startswith("/agent/"):
            await answering.wait()                  # поток ответа агенту
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def scenario():
        held = [asyncio.create_task(_call(app, inner, "POST", "/agent/anthropic/v1/messages", b"{}"))
                for _ in range(slots.limit)]
        await asyncio.sleep(0)
        refused = [await _call(app, inner, "POST", path, b"{}") for path in (
            *["/agent/anthropic/v1/messages"] * 4, *["/agent/openai/v1/chat/completions"] * 4)]
        assert budget.usage() == (0, 0) and slots.busy == slots.limit
        login = await _call(app, inner, "POST", "/login", b"login=ivan")
        api = await _call(app, inner, "POST", "/api/v1/chats", b"{}")
        answering.set()
        return refused, login, api, await asyncio.gather(*held)

    refused, login, api, held = asyncio.run(scenario())
    assert login == api == (200, b"ok") and all(reply == (200, b"ok") for reply in held)
    anthropic, openai = json.loads(refused[0][1]), json.loads(refused[-1][1])
    assert {status for status, _ in refused} == {429}
    assert anthropic["type"] == "error" and anthropic["error"]["type"] == "rate_limit_error"
    assert openai["error"]["type"] == "rate_limit_error" and openai["error"]["message"].startswith("Cleaner:")
    assert slots.busy == 0 and slots.refused == 8 and budget.usage() == (0, 0)


def test_body_reservation_is_the_declared_length_and_bounds_the_body(app):
    budget = app.state.jobs.budget
    seen = []

    async def inner(scope, receive, send):
        seen.append(budget.usage())
        try:
            await receive()
        except Exception as exc:
            seen.append(exc.status_code)
        await send({"type": "http.response.start", "status": 200, "headers": []})

    declared = [(b"content-length", b"2")]
    asyncio.run(_call(app, inner, "POST", "/api/v1/chats", b"{}", declared))
    asyncio.run(_call(app, inner, "POST", "/api/v1/chats", b"{}"))
    asyncio.run(_call(app, inner, "POST", "/api/v1/chats", b"{} and more", declared))
    assert seen == [(0, 2), (0, deps.MAX_BODY_BYTES), (0, 2), 413]
    assert budget.usage() == (0, 0)


def test_hanging_unauthenticated_bodies_of_one_address_leave_login_api_and_other_addresses(app):
    """64 соединения с одного узла заявляют по 8 МиБ и тела не шлют: под адресом — не больше четверти бюджета
    (дальше 429), а вход, /api/v1 с другого узла и вход при занятом бюджете принимаются (раньше — 503 всем)."""
    budget = app.state.jobs.budget
    stalled = asyncio.Event()

    async def inner(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def call(path, client, body=b"{}", headers=()):
        scope = {"type": "http", "method": "POST", "path": path, "app": app, "headers": list(headers), "client": client}
        sent = []

        async def receive():
            if not body:
                await stalled.wait()
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)

        await BodyLimit(inner)(scope, receive, send)
        return sent[0]["status"]

    async def scenario():
        eight = [(b"content-length", str(deps.MAX_BODY_BYTES).encode())]
        attacker = ("10.0.0.66", 4000)
        held = [asyncio.create_task(call("/api/v1/chats", attacker, b"", eight)) for _ in range(64)]
        await asyncio.sleep(0)
        busy = budget.usage()[1]
        other = await call("/api/v1/chats", ("10.0.0.7", 4000))
        login = await call("/login", ("10.0.0.7", 4000), b"login=ivan")
        stalled.set()
        return busy, other, login, await asyncio.gather(*held)

    busy, other, login, held = asyncio.run(scenario())
    assert busy == 16 * deps.MAX_BODY_BYTES == app_module.ADDRESS_BODY_BYTES
    assert other == login == 200
    assert held.count(200) == 16 and held.count(429) == 48
    assert budget.usage() == (0, 0)
    budget.max_bytes = 0                            # бюджет занят целиком: вход его не резервирует
    assert asyncio.run(call("/login", ("10.0.0.7", 4000), b"login=ivan")) == 200
    assert asyncio.run(call("/api/v1/chats", ("10.0.0.7", 4000))) == 503


def _asgi(app, path, receive, headers=()):
    """Запрос через всё приложение (обработчики ошибок, guard); возвращает (статус, тело ответа)."""
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
        "path": path, "raw_path": path.encode(), "root_path": "", "query_string": b"",
        "headers": [(b"content-type", b"application/json"), *headers],
        "client": ("10.0.0.66", 4000), "server": ("cleaner.test", 80),
    }
    sent = []

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])


def test_stalled_body_gets_408_and_frees_the_reservation(app, monkeypatch):
    """Тело не идёт дольше паузы BODY_PAUSE — 408 вместо вечного резерва. Срок подменён: без реального ожидания."""
    monkeypatch.setattr(app_module, "BODY_PAUSE", 0)
    held = []

    async def stalled():
        held.append(app.state.jobs.budget.usage())
        await asyncio.Event().wait()

    status, body = _asgi(app, "/api/v1/chats", stalled, [(b"content-length", b"100")])
    assert status == 408 and json.loads(body)["error"]["message"] == "Тело запроса не пришло вовремя"
    assert held == [(0, 100)] and app.state.jobs.budget.usage() == (0, 0)


def test_body_pause_bounds_each_wait_not_the_whole_body_or_the_reply(monkeypatch):
    """Медленное, но идущее тело принимается, хотя всё вместе дольше паузы; после тела ожидание разрыва без срока
    (поток ответа агенту и SSE идут минутами)."""
    monkeypatch.setattr(app_module, "BODY_PAUSE", 5)
    app = SimpleNamespace(state=SimpleNamespace(agent_slots=None, jobs=SimpleNamespace(budget=Budget())))
    chunks = [{"type": "http.request", "body": b"x", "more_body": True}] * 5 + [{"type": "http.request", "body": b""}]
    seen = []
    elapsed = 0
    deadline = None
    waits = 0

    @asynccontextmanager
    async def timeout(pause):
        nonlocal deadline, waits
        deadline = elapsed + pause
        waits += 1
        try:
            yield
        finally:
            deadline = None

    monkeypatch.setattr(app_module, "asyncio", SimpleNamespace(timeout=timeout))

    async def receive():
        nonlocal elapsed
        elapsed += 1 if chunks else 6
        if deadline is not None and elapsed >= deadline:
            raise TimeoutError
        return chunks.pop(0) if chunks else {"type": "http.disconnect"}

    async def inner(scope, receive_, send):
        while (await receive_()).get("more_body"):
            seen.append("chunk")
        seen.append(await receive_())

    scope = {"type": "http", "method": "POST", "path": "/api/v1/chats", "app": app, "headers": [], "client": None}
    asyncio.run(BodyLimit(inner)(scope, receive, None))
    assert seen == ["chunk"] * 5 + [{"type": "http.disconnect"}]
    assert waits == 6


def test_upload_admission_refuses_before_streaming_raw_bytes(app):
    app.state.jobs.budget.user_jobs = 0

    async def stream():
        pytest.fail("file body consumed without admission")
        yield b""

    request = SimpleNamespace(app=app, headers=Headers({"content-type": "multipart/form-data; boundary=b"}), stream=stream)
    with pytest.raises(QueueFull):
        asyncio.run(deps._read_upload(request, None, "owner"))


def test_keyword_admission_precedes_materializing_a_rule(repo):
    service = ChatService(repo, budget=Budget(user_jobs=0))

    def values():
        pytest.fail("the rule was read without admission")
        yield "synthetic"

    with pytest.raises(QueueFull):
        service.unmask(values=values(), user_id="user", chat_id="chat")
    assert service.budget.usage() == (0, 0)


def test_admission_precedes_database_write_and_cancel_frees_raw_arguments(repo, clock, engines):
    user = repo.create_user("owner", "hash", "user")
    chat = repo.create_chat(user, "Чат")
    executor = Deferred()
    budget = Budget(user_jobs=1)
    jobs = Jobs(executor, budget=budget)
    service = ChatService(repo, engines=engines, file_submit=jobs.submit, budget=budget)
    item = service.add_file(chat, user, "report.txt", b"private synthetic bytes")
    with pytest.raises(QueueFull):
        service.add_file(chat, user, "extra.txt", b"extra")
    assert len(repo.items(chat)) == 1
    task = next(iter(jobs._tasks.values()))
    assert task.args[3] == b"private synthetic bytes"
    assert jobs.cancel(task.id, "other") is None
    assert jobs.cancel(task.id, user)
    assert task.args == () and task.fn is None
    assert budget.usage() == (0, 0)
    stored = repo.item(chat, item.id)
    assert stored.status == "failed" and stored.meta["error"] == FILE_CANCELLED
    executor.run()
    assert repo.item(chat, item.id).original == ""


def test_deadline_cancels_queued_and_failure_returns_its_budget(repo, engines, monkeypatch):
    timers = []

    class Timer:
        def __init__(self, delay, fn, args):
            timers.append(lambda: fn(*args))

        def start(self):
            pass

        def cancel(self):
            pass

    monkeypatch.setattr("cleaner.web.jobs.threading.Timer", Timer)
    user = repo.create_user("owner", "hash", "user")
    chat = repo.create_chat(user, "Чат")
    executor = Deferred()
    jobs = Jobs(executor)
    service = ChatService(repo, engines=engines, submit=jobs.submit, file_submit=jobs.submit, budget=jobs.budget)
    first = service.add_input(chat, user, "текст")
    timers[0]()
    assert repo.item(chat, first.id).meta["error"] == EXPIRED
    assert jobs.budget.usage() == (0, 0)
    second = service.add_file(chat, user, "report.bin", b"\x00\x01\xff")
    assert len(timers) == 1                         # у разбора файла срока нет: хвост пакета сканов не истекает
    executor.run()  # cancelled first
    executor.run()  # unsupported second
    assert repo.item(chat, second.id).status == "failed"
    assert jobs.budget.usage() == (0, 0)


def test_cancel_reason_depends_on_what_can_be_repeated(repo, engines):
    """Отменённый файл — «загрузите файл ещё раз» (файл не хранится); отменённый текст можно запустить ещё раз."""
    user = repo.create_user("owner", "hash", "user")
    chat = repo.create_chat(user, "Чат")
    jobs = Jobs(Deferred())
    service = ChatService(repo, engines=engines, submit=jobs.submit, file_submit=jobs.submit, budget=jobs.budget)
    text = service.add_input(chat, user, "текст")
    file = service.add_file(chat, user, "report.txt", b"a")
    for task in list(jobs._tasks.values()):
        jobs.cancel(task.id, user)
    assert repo.item(chat, text.id).meta["error"] == CANCELLED and "исходный файл" not in CANCELLED
    assert repo.item(chat, file.id).meta["error"] == FILE_CANCELLED and "загрузите файл ещё раз" in FILE_CANCELLED


def test_cloud_send_taken_off_the_queue_ends_the_wait_and_is_not_logged_as_sent(repo):
    """Отправка снята с очереди: ответ закрыт для страницы (/stream выходит), события cloud_send нет — запрос не ушёл.
    Ушедший запрос пишет его, когда задание начинается."""
    user = repo.create_user("owner", "hash", "user")
    chat = repo.create_chat(user, "Чат")
    provider = repo.add_provider(Provider("", "Облако", "openai", "https://llm.example/v1", "bearer", "invented", ("m-1",), 512))
    executor = Deferred()
    sends = Jobs(executor)

    def cloud_send(*args, before_send, **kwargs):
        before_send()
        yield "Ответ"

    service = ChatService(repo, send_submit=sends.submit, budget=sends.budget, cloud_send=cloud_send)
    service.add_input(chat, user, "Вопрос")
    service.set_provider(chat, provider, "m-1")

    def send():
        item = service.send(chat, user, service.outgoing(chat).outgoing.context.digest())
        return item, service.live.get(item.id), next(iter(sends._tasks.values()))

    item, live, task = send()
    service.stop(chat, item.id)
    assert sends.budget.usage() == (0, 0)
    assert live.finished and service.live.get(item.id) is None
    assert repo.item(chat, item.id).status == "failed" and repo.audit_events("cloud_send") == []
    executor.run()
    item, live, task = send()
    executor.run()
    assert repo.item(chat, item.id).status == "done" and len(repo.audit_events("cloud_send")) == 1


def test_cloud_send_taken_off_the_queue_is_failed_before_the_wait_ends(repo, monkeypatch):
    """Опрос SSE /api/v1, увидев finished, читает элемент и отдаёт окончательное done: к этому моменту элемент уже
    failed, а не running (как в run_send)."""
    user = repo.create_user("owner", "hash", "user")
    chat = repo.create_chat(user, "Чат")
    provider = repo.add_provider(Provider("", "Облако", "openai", "https://llm.example/v1", "bearer", "invented", ("m-1",), 512))
    sends = Jobs(Deferred())
    service = ChatService(repo, send_submit=sends.submit, budget=sends.budget, cloud_send=lambda *a, **kw: iter(["Ответ"]))
    service.add_input(chat, user, "Вопрос")
    service.set_provider(chat, provider, "m-1")
    item = service.send(chat, user, service.outgoing(chat).outgoing.context.digest())
    seen = []
    finish = service.live.finish

    def watched(item_id):
        seen.append(repo.item(chat, item_id).status)
        finish(item_id)

    monkeypatch.setattr(service.live, "finish", watched)
    assert sends.cancel(next(iter(sends._tasks.values())).id, user)
    assert seen == ["failed"] and service.live.get(item.id) is None


def test_local_answer_taken_off_the_queue_is_not_logged_as_answered(repo, engines):
    """Как у cloud_send: событие local_answer пишется, когда задание началось; снятый с очереди вопрос локальной
    модели не дошёл до неё."""
    user = repo.create_user("owner", "hash", "user")
    chat = repo.create_chat(user, "Чат")
    executor = Deferred()
    jobs = Jobs(executor)
    service = ChatService(repo, engines=engines, submit=jobs.submit, budget=jobs.budget)
    repo.add_item(chat, Item("q" * 32, 0, "input", "Вопрос", "Вопрос"))
    item = service.ask_local(chat, user)
    assert jobs.cancel(next(iter(jobs._tasks.values())).id, user)
    assert repo.item(chat, item.id).status == "failed" and repo.audit_events("local_answer") == []
    executor.run()
    item = service.ask_local(chat, user)
    assert repo.audit_events("local_answer") == []                 # в очереди: модель ещё не спрошена
    executor.run()
    assert repo.item(chat, item.id).status == "done"
    assert [e.details for e in repo.audit_events("local_answer")] == [{"messages": 1}]


def test_chat_deletion_cancels_queued_work_and_releases_budget(repo, engines):
    user = repo.create_user("owner", "hash", "user")
    chat = repo.create_chat(user, "Чат")
    executor = Deferred()
    jobs = Jobs(executor)
    service = ChatService(repo, engines=engines, file_submit=jobs.submit, budget=jobs.budget)
    service.add_file(chat, user, "report.txt", b"sample")
    service.delete_chat(chat, user)
    assert jobs.budget.usage() == (0, 0)
    assert jobs.owned(user) == []
    executor.run()
    assert repo.chat(chat) is None


@pytest.mark.parametrize(("personal", "status"), [(True, 429), (False, 503)])
def test_api_overload_is_retryable_without_queued_item(api, app, repo, personal, status):
    program = api()
    chat = program.post("/api/v1/chats", json={}).json()["id"]
    budget = app.state.jobs.budget
    if personal:
        budget.user_jobs = 1
        ticket = budget.reserve(program.user_id)
    else:
        budget.max_jobs = 1
        ticket = budget.reserve("other")
    try:
        refused = program.post(f"/api/v1/chats/{chat}/texts", json={"text": "test", "wait": 0})
        assert refused.status_code == status and refused.headers["retry-after"] == "5"
        assert repo.items(chat) == []
        restored = program.post(f"/api/v1/chats/{chat}/restore", json={"text": "test"})
        assert restored.status_code == status and repo.items(chat) == []
    finally:
        ticket.release()


def test_personal_queue_hides_other_users_and_cancellation_needs_csrf(ivan, browser, app, repo):
    executor = Deferred()
    pool = Jobs(executor, budget=app.state.jobs.budget)
    app.state.job_pools += (pool,)
    app.state.service.file_submit = pool.submit
    chat = ivan.chat()
    ivan.upload(f"/chats/{chat}/upload", "report.txt", b"a")
    snapshot = ivan.get("/jobs/status").json()
    [job] = snapshot["jobs"]
    assert snapshot["queued_jobs"] == 1 and snapshot["active"]
    assert "html" not in ivan.get("/jobs/status?since=" + snapshot["version"]).json()
    assert job["cancellable"] and job["position"] == 1
    assert "Извлечение файла" in ivan.get("/jobs").text
    other = browser()
    other.user("other")
    other.login("other")
    assert other.get("/jobs/status").json()["jobs"] == []
    assert other.post(f"/jobs/{job['id']}/cancel").status_code == 404
    assert ivan.client.post(f"/jobs/{job['id']}/cancel", data={"csrf": "bad"}).status_code == 403
    assert ivan.post(f"/jobs/{job['id']}/cancel").status_code == 303
    assert repo.items(chat)[0].status == "failed"
    final = ivan.get("/jobs/status?since=" + snapshot["version"]).json()
    assert not final["active"] and not final["jobs"] and final["html"]
    assert pool.budget.usage() == (0, 0)


def test_pdf_estimate_is_shown_in_the_queue_and_a_too_long_pdf_never_queues(ivan, api, app, repo):
    """Идея аудита 09.11.2026: страниц, сканов и минут распознавания — до очереди; заведомо длинный PDF — отказ сразу."""
    executor = Deferred()
    pool = Jobs(executor, budget=app.state.jobs.budget)
    app.state.service.file_submit = pool.submit
    chat = ivan.chat()
    data = make_pdf([TEXT_PAGE, None])
    ivan.upload(f"/chats/{chat}/upload", "report.pdf", data)
    [item] = repo.items(chat)
    assert item.status == "queued" and item.meta["progress"] == "страниц 2, из них сканов 1, ≈2 мин распознавания"
    assert "страниц 2, из них сканов 1, ≈2 мин распознавания" in ivan.get(f"/chats/{chat}").text
    answer = api().post(f"/api/v1/chats/{chat}/files", files={"file": ("report.pdf", data)})
    assert answer.json()["estimate"] == {"pages": 2, "ocr_pages": 1, "minutes": 2}
    app.state.service.max_text_chars = 10
    ivan.upload(f"/chats/{chat}/upload", "long.pdf", data)
    refused = repo.items(chat)[-1]
    assert refused.status == "failed" and "заведомо длиннее 10 знаков" in refused.meta["error"]
    assert len(executor.tasks) == 2


@pytest.mark.parametrize("csrf", ["correct", "bad"])
def test_large_multipart_never_rolls_to_disk_and_closes_every_file(ivan, app, monkeypatch, csrf):
    observed = []
    original = deps.MemoryMultipart.on_headers_finished

    def track(parser):
        original(parser)
        if parser._current_part.file:
            observed.append(parser._current_part.file.file)

    monkeypatch.setattr(deps.MemoryMultipart, "on_headers_finished", track)
    chat = ivan.chat()
    response = ivan.client.post(f"/chats/{chat}/upload", data={"csrf": ivan.csrf if csrf == "correct" else "bad"},
                                files=[("file", ("scan.png", b"\x89PNG\r\n\x1a\n" + b"x" * (2**20 + 1))),
                                       ("file", ("a.txt", b"text"))])
    assert response.status_code == (303 if csrf == "correct" else 403)
    assert len(observed) == 2 and all(isinstance(f, io.BytesIO) and f.closed for f in observed)
    assert app.state.jobs.budget.usage() == (0, 0)


def test_multipart_cancellation_closes_unfinished_buffer_and_releases_budget(app, monkeypatch):
    observed = []
    original = deps.MemoryMultipart.on_headers_finished

    def track(parser):
        original(parser)
        if parser._current_part.file:
            observed.append(parser._current_part.file.file)

    monkeypatch.setattr(deps.MemoryMultipart, "on_headers_finished", track)

    async def stream():
        yield b'--boundary\r\nContent-Disposition: form-data; name="file"; filename="report.txt"\r\n\r\nbody'
        raise asyncio.CancelledError()

    request = SimpleNamespace(app=app, headers=Headers({"content-type": "multipart/form-data; boundary=boundary"}), stream=stream)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(deps._read_upload(request, None, "owner"))
    assert observed and all(f.closed for f in observed)
    assert app.state.jobs.budget.usage() == (0, 0)


def test_batch_has_independent_results_consistent_labels_and_rejects_whole_oversize(ivan, repo, app):
    chat = ivan.chat()
    result = ivan.client.post(f"/chats/{chat}/upload", data={"csrf": ivan.csrf}, files=[
        ("file", ("one.txt", b"email a@example.test")),
        ("file", ("broken.bin", b"\x00\xff\x01")),
        ("file", ("two.txt", b"email a@example.test")),
    ])
    assert result.status_code == 303 and result.headers["location"] == f"/chats/{chat}/advanced"
    one, broken, two = repo.items(chat)
    assert one.status == two.status == "done" and broken.status == "failed"
    assert one.sanitized == two.sanitized == "email <EMAIL_1>"
    before = len(repo.items(chat))
    app.state.max_file_bytes = 100
    refused = ivan.client.post(f"/chats/{chat}/upload", data={"csrf": ivan.csrf}, files=[
        ("file", ("one.txt", b"x" * 60)), ("file", ("two.txt", b"x" * 60)),
    ])
    assert refused.status_code == 413 and len(repo.items(chat)) == before
    assert app.state.jobs.budget.usage() == (0, 0)


def test_expiration_without_timer_and_cancelled_retry_return_budget(repo, monkeypatch):
    user = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(user, "test")
    executor = Deferred()
    jobs = Jobs(executor)
    service = ChatService(repo, submit=jobs.submit, budget=jobs.budget)
    item = service.add_input(chat, user, "a@example.org")
    executor.run()
    original = repo.item(chat, item.id)
    service.retry(chat, user, item.id)
    task, = jobs._tasks.values()
    monkeypatch.setattr("cleaner.web.jobs.time.monotonic", lambda: task.deadline + 1)
    executor.run()
    assert repo.item(chat, item.id).meta["error"] == EXPIRED
    assert jobs.budget.usage() == (0, 0)
    service.resume_previous(chat, user, item.id)
    assert repo.item(chat, item.id).status == "done"
    assert repo.item(chat, item.id).sanitized == original.sanitized


def test_cancel_one_batch_keeps_next_upload_to_same_chat(ivan, repo, app):
    queue = Jobs(Deferred(), budget=app.state.jobs.budget)
    app.state.job_pools += (queue,)
    app.state.service.file_submit = queue.submit
    chat = ivan.chat()
    for _ in range(2):
        result = ivan.client.post(f"/chats/{chat}/upload", data={"csrf": ivan.csrf, "strict-0": "yes"},
                                  files=[("file", ("config.env", b"VALUE=7")), ("file", ("note.txt", b"ok"))])
        assert result.status_code == 303
    first, second, third, fourth = repo.items(chat)
    assert first.strict_config and not second.strict_config
    assert first.meta["batch"] == second.meta["batch"] != third.meta["batch"] == fourth.meta["batch"]
    assert third.meta["position"] == 1
    assert ivan.post(f"/jobs/batch/{first.meta['batch']}/cancel").status_code == 303
    assert [i.status for i in repo.items(chat)] == ["failed", "failed", "queued", "queued"]
    page = ivan.get("/jobs").text
    assert "Снято с очереди 2" in page and "note.txt" not in page
    queue.cancel_chat(chat)
    assert queue.budget.usage() == (0, 0)
