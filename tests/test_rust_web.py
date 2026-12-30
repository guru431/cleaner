"""Parity of server-side web projections, admission and temporary state."""
import csv
import io
import json
import random
from urllib.parse import urlencode

import pytest
from starlette.requests import Request

from cleaner import native, service
from cleaner.core import pipeline
from cleaner.core.restore import RestoreResult, Segment
from cleaner.core.types import Entity, EntityType, Policy, Surrogate
from cleaner.storage.repo import DictionaryRow, Item
from cleaner.web import deps, i18n, render, routes_chats, routes_keys, routes_manual, routes_review, routes_send, routes_settings

pytestmark = pytest.mark.skipif(native.rust is None, reason="CLEANER_CORE=rust")


def test_csv_dialect_and_physical_line_numbers():
    rng = random.Random(812)
    for delimiter in (",", ";", "\t"):
        alphabet = 'аБ"\n\r🌟 ' + delimiter
        docs = [
            '\ufeff\ufeffx\r\n"Север\r\n""Два"""\rВИД\nвид\n\n',
            'x\n"\nне закрыта\r\n', 'x\n"кавычки" вне поля\n', 'x\r\n""\r\n\n',
        ]
        docs.extend("x\r\n" + "".join(rng.choices(alphabet, k=54)) for _ in range(120))
        for text in docs:
            try:
                expected = routes_settings._csv_column(text, delimiter, "", "x", {"вид"})
            except ValueError as exc:
                with pytest.raises(ValueError) as failure:
                    native.rust.dictionary_csv(text, delimiter, ("", "x"), {"вид"}, csv.field_size_limit())
                assert str(failure.value) == str(exc)
            else:
                result, _, _ = native.rust.dictionary_csv(text, delimiter, ("", "x"), {"вид"}, csv.field_size_limit())
                assert result == expected


def test_csv_owner_conflicts_and_audit_injection():
    data = 'V;A\nОдин;abc\nДва;ABC\nтри;один\nОДИН;test\nТРИ;Straße\n'
    column, aliases, conflicts = native.rust.dictionary_csv(data, ";", ("0", ""), set(), 100, (1, {"strasse"}))
    assert column[2] == ["Один", "Два", "три"]
    assert aliases == {"Один": ["test"]}
    assert conflicts == [("abc", ["Один", "Два"]), ("один", ["три"]), ("Straße", ["ТРИ"])]
    rows = [('=1+1', None, '@x,"q"', '\rnew\nline', '🌟'), ('no', '\t42', '', '+7', '-8')]
    out = io.StringIO()
    csv.writer(out).writerows([routes_settings._cell(v) for v in row] for row in rows)
    assert native.rust.audit_csv(rows) == out.getvalue()


def test_dictionary_page_includes_aliases_and_focus_overrides_page():
    rows = [DictionaryRow("a", "never", None, "Мёд", (), ""),
            DictionaryRow("b", "always", EntityType.ORG, "Пчела", ("МЁД",), ""),
            DictionaryRow("c", "always", EntityType.ORG, "Медок", (), "")]
    page, lists, kinds, total, number, pages = native.rust.dictionary_page(rows, "", "", " мед ", "a", "0", 2)
    assert (page, lists, kinds, total, number, pages) == (
        rows[:1], {"never": 1, "always": 2}, {"ORG": 2}, 3, 2, 2,
    )


def test_stages_match_when_answers_are_skipped_or_pending(state, settings, monkeypatch):
    rng = random.Random(203)
    snapshots = []
    for _ in range(80):
        entries = []
        states = []
        for n in range(rng.randrange(9)):
            kind = rng.choice(("input", "answer"))
            status = rng.choice(("done", "partial", "failed", "queued", "running"))
            item = Item(str(n), n, kind, rng.choice(("", "пример")), "", excluded=rng.choice((False, True)),
                        source=rng.choice(("paste", "instruction", "local")), status=status, meta={"aborted": n == 4})
            states.append((kind, status, n % 2 == 0))
            entries.append(service.InputView(item, [], [], stale=n == 2) if kind == "input"
                           else service.AnswerView(item, RestoreResult("ответ", [], {})))
        snapshots.append((service.ChatView(state, settings, entries), states))

    def run():
        return [(routes_chats.route(view, "demo", True), routes_chats.list_state(rows)) for view, rows in snapshots]

    actual = run()
    monkeypatch.setattr(routes_chats, "rust", None)
    assert actual == run()


def test_review_table_and_unicode_offsets(state, monkeypatch):
    state.entities = {
        str(i): Entity(str(i), EntityType.PERSON, i, f"occurrence:{i}", name, "manual", [name])
        for i, name in enumerate(("Аня", "Коля"))
    }
    state.surrogates = {"<PERSON_1>": Surrogate("0"), "<PERSON_2>": Surrogate("1")}
    state.person_splits = {"i": {"2:5": "0"}}
    item = Item("i", 1, "input", "🌿 АНЯ и Коля!", "<PERSON_1> и <PERSON_2>", [
        {"start": 2, "end": 5, "entity_id": "0", "surrogate": "<PERSON_1>"},
        {"start": 8, "end": 12, "entity_id": "1", "surrogate": "<PERSON_2>"},
    ])
    item.notices = [{"start": 12, "end": 13}]
    blocked = frozenset({(2, 5), (12, 13)})

    def run():
        return (routes_review._entity_page(state, [item], EntityType.PERSON, "аня", "7"),
                render.original_marks(item, state, blocked, tr=i18n.english),
                render.sanitized_marks(item, state, [], blocked, tr=i18n.english),
                render.restored_marks([Segment(0, 3, "altered", "PERSON"), Segment(5, 6, "unknown")]),
                render.summary(item, state))

    actual = run()
    monkeypatch.setattr(routes_review, "rust", None)
    monkeypatch.setattr(render, "rust", None)
    assert actual == run()


def test_pdf_and_clues_distinguish_utf16_from_normalized_scalars():
    original = "🌿\r\nЯ имя Я"
    meta = {"pages": 3, "page_bounds": [(1, 0, 4), (3, 5, 10)], "ocr_pages": [1, 2, 3],
            "unread_pages": [2], "doubtful_pages": [3]}
    pages, gaps = native.rust.pdf_navigation(original, meta)
    assert [(p["number"], p["offset"], p["ocr"]) for p in pages] == [(3, 6, True), (2, None, False), (1, 0, True)]
    assert gaps == [6, 6]
    assert native.rust.risk_clues(original, "🌿\r\nЯ <X> Я", [(5, 8, 3)], ["Я", "имя", "Я имя"]) == {
        "Я": [3, 9], "имя": [], "Я имя": [],
    }


def test_confirmation_fragments_blocked_and_excluded(monkeypatch):
    candidates = [(1, "user", 1), (2, "assistant", 5), (3, "system", 3), (4, "assistant", 4), (5, "user", 1)]
    outgoing = pipeline.Outgoing(pipeline.OutgoingContext("c", "p", "m", "s", ()), [], 0, [])
    preview = service.Preview(outgoing, None, [], candidates, [2, 4], elements={1: "🌿" * 250})
    items = [Item("id", 1, "input", "a", "b")]

    def run():
        return routes_send._request(preview, items)

    accepted = run()
    assert accepted["glued"] == [2, 4]
    assert accepted["picks"][1]["fragment"] == "🌿" * 240
    outgoing.blocked = 1
    blocked = run()
    assert all(not pick["fragment"] for pick in blocked["picks"])
    monkeypatch.setattr(routes_send, "rust", None)
    assert blocked == run()
    outgoing.blocked = 0
    assert accepted == run()


def test_tickets_and_copy_receipts_are_bound_and_expire(clock):
    issued = routes_keys.IssuedKeys(clock, bytes(range(32)))
    copies = routes_send.ManualCopies(clock)
    copies.remember("A", "chat", "receipt")
    assert copies.receipt("B", "chat") == copies.receipt("A", "other") == ""
    ticket = issued.put("A", "id", "example", user_id="user")
    assert issued.take("B", ticket) is None
    assert issued.take("A", ticket) == ("id", "example")
    assert issued.take("A", ticket) is None
    ticket = issued.put("A", "id", "example", user_id="user")
    clock.advance(minutes=5)
    assert issued.take("A", ticket) is None and not issued.pending
    assert copies.receipt("A", "chat") == "receipt"
    clock.advance(hours=23, minutes=55)
    assert copies.receipt("A", "chat") == ""


def test_review_reasons_preserve_order_and_blocked_inner_types(state, monkeypatch):
    state.entities = {"e": Entity("e", EntityType.ORG, 1, "demo", "Пример", "manual")}
    item = Item("i", 1, "input", "Один Два", "<ORG_1> <ORG_1>", [
        {"start": 0, "end": 4, "entity_id": "e", "surrogate": "<ORG_1>", "sources": ["dict", "infra", "rules"],
         "held": ["CARD", "IP"], "validated": True},
        {"start": 5, "end": 8, "entity_id": "e", "surrogate": "<ORG_1>", "sources": ["dict"]},
    ])
    policies = {EntityType.CARD: Policy.BLOCK, EntityType.IP: Policy.BLOCK}

    def run():
        return [routes_review._why(item, state, policies, tr=tr) for tr in (i18n.english, i18n.identity)]

    actual = run()
    assert actual[1]["0:4"]["sources"] == ["rules", "infra", "dict"]
    monkeypatch.setattr(routes_review, "rust", None)
    assert actual == run()


def test_manual_api_omits_blocked_text_and_local_raw_output(state, monkeypatch):
    state.entities = {"e": Entity("e", EntityType.ORG, 1, "demo", "Пример", "manual")}
    prompt = Item("i", 1, "input", "Пример", "<ORG_1>",
                  [{"start": 0, "end": 6, "entity_id": "e", "surrogate": "<ORG_1>"}], source="instruction")
    answer = Item("r", 2, "answer", "<ORG_1>", "Пример", meta={
        "restored_segments": [{"start": 0, "end": 6, "type": "ORG", "kind": "restored"}],
        "raw_segments": [{"start": 0, "end": 7, "kind": "unknown"}],
    })

    def run():
        answer.source = "api"
        remote = routes_manual._answer_output(answer)
        answer.source = "local"
        local = routes_manual._answer_output(answer, service.AnswerView(answer, RestoreResult("Ответ", [], {"unknown": 2})))
        return (routes_manual._input_output(service.InputView(prompt, [], []), state),
                routes_manual._input_output(service.InputView(prompt, [], prompt.spans), state), remote, local)

    actual = run()
    assert actual[1]["blocked"] and "sanitized" not in actual[1]
    assert "raw_marks" in actual[2] and "raw" not in actual[3] and "raw_marks" not in actual[3]
    monkeypatch.setattr(routes_manual, "rust", None)
    monkeypatch.setattr(render, "rust", None)
    assert actual == run()


def test_header_priority_and_duplicate_bearer_are_distinct(monkeypatch):
    examples = [
        [(b"authorization", b"Bearer demo"), (b"x-api-key", b"ck_synthetic")],
        [(b"authorization", b"BEARER ck_demo"), (b"x-cleaner-key", b" ck_local ")],
        [(b"authorization", b"Bearer first"), (b"authorization", b"Bearer second")],
        [(b"authorization", b"  bearer   demo  "), (b"x-cleaner-key", b"")],
        [(b"authorization", b"Basic ignored"), (b"x-api-key", b"demo")],
    ]

    def run():
        requests = [Request({"type": "http", "headers": headers}) for headers in examples]
        return [(deps.bearer_token(request), deps._presented_key(request)) for request in requests]

    actual = run()
    assert actual[:3] == [("demo", "ck_synthetic"), ("ck_demo", "ck_local"), ("", "first")]
    monkeypatch.setattr(deps, "rust", None)
    assert run() == actual


def test_upload_plan_checks_declared_and_received_sizes_before_allocation():
    plan = native.rust.UploadBudget("20", 100, 8, 24, 200)
    assert plan.cost(10, 1) == (False, 64)
    assert plan.cost(60, 3) == (False, 192)
    assert plan.cost(60, 4) == (False, None)
    assert plan.cost(109, 1) == (True, None)
    assert plan.allocations([7, 10]) == [38, 44]
    with pytest.raises(ValueError):
        native.rust.UploadBudget("１２", 100, 8, 24, 200)
    fields = {"ocr": "all", "ocr-1": "none", "strict-1": "yes", "encoding-1": "cp866", "csv-raw-1": "yes"}
    assert native.rust.upload_options(fields, 2) == [(True, False, "", False), (False, True, "cp866", True)]


def test_studio_cookie_field_compatibility_and_legacy_refusal():
    fields = ["s" * 43, "n" * 44, "v" * 128, "2026-03-01T10:00:00+00:00"]
    code = "c" * 43
    for data in (fields, fields + [""]):
        assert native.rust.studio_flow(json.dumps(data).encode(), code) == tuple(fields)
    for data in (fields + ["extra"], fields + ["", ""], fields[:-1], ["?", *fields[1:]], [0, *fields[1:]]):
        with pytest.raises(ValueError):
            native.rust.studio_flow(json.dumps(data).encode(), code)
    with pytest.raises(ValueError):
        native.rust.studio_flow(json.dumps(fields).encode(), code + "\n")


def test_language_links_and_stored_error_details_match_python(monkeypatch):
    examples = [
        ("/login/studio/callback", "GET", "login.html", [("code", "one-time")]),
        ("/chats/search", "POST", "chats.html", [("kind", "agent"), ("need", "1"), ("q", "private")]),
        ("/chats", "GET", "chats.html", [("q", "private"), ("kind", "chat"), ("lang", "en")]),
        ("/settings/audit", "GET", "audit.html", [("event", "тест +%😃"), ("x", "a"), ("x", "a/b~"), ("lang", "ru")]),
        ("/account/password", "POST", "error.html", []),
    ]
    messages = ["Слой 5: локальная модель ответила 502", "Строка 17 не подходит для строгой очистки .env",
                "Слой 5: Проверка остаточного риска: шлюз ответил 408", "шаблон «А{в}» выполняется слишком долго"]

    def run():
        urls = []
        for path, method, name, params in examples:
            request = Request({"type": "http", "method": method, "path": path, "headers": [],
                               "query_string": urlencode(params).encode()})
            urls.append(i18n.switch_url(request, name, "ru", ("/account/password", "Назад")))
        forms = [i18n.plural({"translate": tr}, n, "one", "few", "many")
                 for n in (-2, 0, 1, 4, 9, 12, 21, 33, 115) for tr in (i18n.identity, i18n.english)]
        return urls, forms, [i18n.error_text(i18n.english, message) for message in messages]

    actual = run()
    assert actual[0][0] == "/login?lang=en"
    assert "private" not in "".join(actual[0])
    monkeypatch.setattr(i18n, "rust", None)
    assert actual == run()


def test_quality_report_missing_types_and_zero_denominators(monkeypatch):
    person = {"entities": [1, 2], "mentions": [2, 3], "found": 2, "correct": 1, "typed": 1}
    email = {"entities": [12, 13], "mentions": [15, 16], "found": 16, "correct": 15, "typed": 14}
    layers = {
        "1-3": {"types": {"EMAIL": email}, "chars": [0, 0, 12], "overmasked": [0, 0]},
        "1-4": {"types": {"PERSON": person, "EMAIL": email}, "chars": [5, 33, 100], "overmasked": [1, 5]},
    }

    def run():
        return [routes_settings._quality_tables(layers, tr) for tr in (i18n.identity, i18n.english)]

    actual = run()
    monkeypatch.setattr(routes_settings, "rust", None)
    assert actual == run()
