import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest

from cleaner import models
from cleaner.core.types import EntityType as T
from cleaner.core.types import Settings
from cleaner.eval import runner
from cleaner.eval.metrics import Example, GoldSpan, Report, covered, evaluate, recall_by_class
from cleaner.storage import db
from cleaner.storage.repo import SUFFIXES_KEY, Repository


def example(text, *spans):
    return Example(text, tuple(GoldSpan(start, end, type_, entity, origin) for start, end, type_, entity, origin in spans))


def test_baseline_save_compares_the_latest_result_inside_the_write(repo):
    report = {"1-3": classes(fio=(2, 2))}
    weaker = {"1-3": classes(fio=(1, 2))}
    assert not runner.save_baseline(repo, runner.GOLD, report, "fp", 2).drops
    assert runner.save_baseline(repo, runner.GOLD, weaker, "fp", 2).drops
    assert runner.baselines(repo)[runner.GOLD]["1-3"]["classes"]["ФИО"] == [2, 2]
    assert runner.save_baseline(repo, runner.GOLD, weaker, "fp", 2, replace=True).drops
    assert runner.baselines(repo)[runner.GOLD]["1-3"]["classes"]["ФИО"] == [1, 2]


def test_control_gate_reports_below_target_and_missing_classes():
    failures = runner.target_failures({"1-3": classes(fio=(1, 2))})
    assert any("ФИО" in failure and "0.500" in failure for failure in failures)
    assert any("Словарь организации" in failure and "нет размеченных" in failure for failure in failures)


def test_entity_is_protected_only_when_every_mention_is_hidden():
    """QA-2: сущность защищена, только если скрыты все её упоминания; тип замены не важен.
    Полнота по упоминаниям считается рядом — ею меряются открытые наборы до объединения упоминаний."""
    ex = example("Петров, потом снова Петров", (0, 6, T.PERSON, 0, ""), (20, 26, T.PERSON, 0, ""))
    half = evaluate([ex], lambda text: [(0, 6, T.PERSON)])
    assert (half.protected[T.PERSON], half.mentions_hidden[T.PERSON], half.mentions[T.PERSON]) == (0, 1, 2)
    assert evaluate([ex], lambda text: [(0, 6, T.PERSON), (20, 26, T.TERM)]).protected[T.PERSON] == 1


def test_dictionary_evidence_on_one_mention_excludes_the_whole_host_from_the_other_class():
    from types import SimpleNamespace

    from cleaner.eval.coverage import matrix

    ex = example("srv srv host", (0, 3, T.HOST, 0, "dictionary"), (4, 7, T.HOST, 0, ""), (8, 12, T.HOST, 1, ""))
    predict = lambda text: [(0, 3, T.HOST), (4, 7, T.HOST)]
    report = evaluate([ex], predict)
    assert report.classes["Словарь организации"] == [1, 1]
    assert report.classes["Хосты и учётные записи"] == [0, 1]
    older = {"1-3": {"fingerprint": "same", "examples": 1, "classes": {"Хосты и учётные записи": [1, 2]}}}
    compared = runner.compare({"1-3": report}, older, "same", 1)
    assert compared.replace == ["1-3"] and not compared.drops
    row = SimpleNamespace(metadata={"scenario": "log"}, spans=[
        {"type": span.type, "origin": span.origin, "entity": span.entity} for span in ex.spans[:2]
    ])
    cells = {entry["title"]: entry["cells"] for entry in matrix([row])["rows"]}
    assert cells["Словарь организации"][0] == 1 and cells["Хосты и учётные записи"][0] == 0


@pytest.mark.parametrize(("start", "end"), [(1, 1), (2, 1), (-1, 1), (0, 4), (True, 2), ("1", 2)])
def test_jsonl_rejects_nonempty_out_of_range_or_noninteger_annotations(tmp_path, start, end):
    record = {"text": "ABC", "spans": [{"start": start, "end": end, "type": "EMAIL", "entity": 0}]}
    with pytest.raises(ValueError, match="строка JSONL 2: недопустимые границы"):
        runner.jsonl_examples(tmp_path / "synthetic.jsonl", data=b"\n" + json.dumps(record).encode())


def test_layer_transitions_show_a_gain_and_loss_with_the_same_recall(repo, monkeypatch):
    ex = example("one two", (0, 3, T.PERSON, 0, ""), (4, 7, T.PERSON, 1, ""))
    monkeypatch.setattr(runner, "layers_for", lambda name, engines: name)
    monkeypatch.setattr(runner, "predictor", lambda settings, name: lambda text:
                        [(0, 3, T.PERSON)] if name == "1-3" else [(4, 7, T.PERSON)])
    done = runner.measure(repo, runner.GOLD, [ex], ["1-3", "1-4"], None, None)
    assert done.results["1-3"].classes == done.results["1-4"].classes == {"ФИО": [1, 2]}
    expected = [{"from": "1-3", "to": "1-4", "classes": {"ФИО": {"gained": 1, "lost": 1}}}]
    assert done.transitions == runner.passport(repo)[runner.GOLD]["transitions"] == expected
    assert "ФИО | 1 | 1" in runner.format_results(done.results, 1, transitions=done.transitions)
    assert done.controls["negative_layers"] == runner.passport(repo)[runner.GOLD]["controls"]["negative_layers"]
    assert done.controls["negative_layers"]["1-3"]["log"]["chars"] == 6
    assert done.controls["negative_layers"]["1-4"]["log"]["chars"] == 6


def test_regression_gate_detects_a_lost_class_without_an_explicit_target():
    from cleaner.eval.metrics import entity_classes

    assert all(entity_classes([(type_, "", "")]) for type_ in T)
    ex = example("Номер", (0, 5, T.PHONE, 0, ""))
    saved = runner.summary(evaluate([ex], lambda _: [(0, 5, T.PHONE)]))
    baseline = {"1-3": {"fingerprint": "same", "examples": 1, **saved}}
    comparison = runner.compare({"1-3": evaluate([ex], lambda _: [])}, baseline, "same", 1)
    assert not comparison.unchecked and len(comparison.drops) == 1 and "PHONE" in comparison.drops[0]


def test_one_replacement_over_the_whole_text_is_caught_by_the_new_measures():
    """Отрицательный контроль измерителя (аудит 21.10.2026, находка о точности по пересечениям): одна замена SECRET
    на весь текст с одним именем даёт полноту ФИО и точность по пересечению 1,0. Плохой её показывают точность типа
    и знаки, скрытые вне эталона."""
    text = "Добрый день, звонил Петров по поводу счёта"
    start = text.index("Петров")
    ex = example(text, (start, start + 6, T.PERSON, 0, ""))
    whole = evaluate([ex], lambda t: [(0, len(t), T.SECRET)])
    assert recall_by_class(whole) == {"ФИО": 1.0} and (whole.correct[T.SECRET], whole.found[T.SECRET]) == (1, 1)
    assert whole.typed[T.SECRET] == 0
    assert (whole.chars_outside, whole.chars_masked, whole.chars_free) == (len(text) - 6, len(text), len(text) - 6)
    exact = evaluate([ex], lambda t: [(start, start + 6, T.PERSON)])
    assert (exact.typed[T.PERSON], exact.chars_outside, exact.chars_masked) == (1, 0, 6)
    assert "Скрыто знаков вне эталона: 0.857 (36/42) от скрытых, 1.000 (36/36)" in runner.format_results({"1-3": whole}, 1)


def test_mention_must_be_covered_whole():
    assert covered(0, 10, [(0, 4), (4, 10)]) and covered(2, 3, [(0, 10)])
    assert not covered(0, 10, [(0, 4), (5, 10)]) and not covered(0, 10, [])


def test_precision_and_masked_versions_codes_and_well_known_domains():
    text = "Версия 2.4.1, ошибка 0x80070005, сайт microsoft.com, почта a@x.example"
    email = text.index("a@x")
    ex = example(text, (email, len(text), T.EMAIL, 0, ""))
    version = text.index("2.4.1")
    report = evaluate([ex], lambda t: [(version, version + 5, T.HOST), (email, len(text), T.EMAIL)])
    assert (report.found[T.HOST], report.correct[T.HOST], report.correct[T.EMAIL]) == (1, 0, 1)
    assert (report.overmasked, report.candidates) == (1, 3)


def test_tenant_resource_is_not_a_well_known_candidate():
    """Ресурс арендатора под общеизвестным доменом слой 3 скрывает по праву (5.4) — его замена не лишняя; служебное имя
    вендора — кандидат, как раньше."""
    text = "Сервер romashka-sql.database.windows.net, вход login.microsoftonline.com"
    tenant, vendor = text.index("romashka-sql"), text.index("login.")
    report = evaluate([example(text)], lambda t: [(tenant, tenant + 33, T.HOST)])
    assert (report.candidates, report.overmasked) == (1, 0)
    report = evaluate([example(text)], lambda t: [(vendor, len(text), T.HOST)])
    assert (report.candidates, report.overmasked) == (1, 1)


def test_only_uppercase_bare_error_codes_are_candidates():
    text = "ab-123 AB-123 0XABCD CoDe 503"
    report = evaluate([example(text)], lambda _: [(0, 6, T.HOST)])
    assert (report.candidates, report.overmasked) == (3, 0)


def test_classes_follow_qa_3():
    ex = example("ООО «Ромашка», Петров", (0, 13, T.ORG, 0, "dictionary"), (15, 21, T.PERSON, 1, ""))
    report = evaluate([ex], lambda t: [(0, 13, T.ORG)])
    assert recall_by_class(report) == {"Словарь организации": 1.0, "ФИО": 0.0, "Организации и почтовые адреса": 1.0}


def test_secret_obligation_and_unclassified_legacy_are_separate():
    from cleaner.eval.metrics import CLASSES, interval
    text = "alpha beta gamma"
    ex = Example(text, (GoldSpan(0, 5, T.SECRET, 0, secret_context="format_key"),
                        GoldSpan(6, 10, T.SECRET, 1, secret_context="free"), GoldSpan(11, 16, T.SECRET, 2)))
    report = evaluate([ex], lambda _: [(0, 10, T.SECRET)])
    assert report.classes == {"Секреты: формат или ключ": [1, 1], "Секреты: свободный контекст": [1, 1],
                              "Секреты: не классифицированы": [0, 1]}
    assert {title: target for title, _, target in CLASSES}["Секреты: свободный контекст"] is None
    assert interval(1, 1)[0] < 0.3 and interval(0, 0) is None


def test_document_partitions_cannot_overlap_and_have_separate_baselines(repo):
    import pytest
    repo.add_gold(None, "one", [], {"source": "document-a", "purpose": "tuning", "scenario": "log"})
    with pytest.raises(ValueError, match="источника"):
        repo.add_gold(None, "two", [], {"source": "document-a", "purpose": "control"})
    with pytest.raises(ValueError, match="источника"):
        repo.add_gold(None, "one", [], {"source": "document-b", "purpose": "control"})
    repo.add_gold(None, "three", [], {"source": "document-b", "purpose": "control"})
    assert [e.text for e in runner.gold_examples(repo, "control")] == ["three"]
    assert [e.text for e in runner.gold_examples(repo, "tuning")] == ["one"]
    for purpose in ("tuning", "control"):
        done = runner.measure(repo, f"gold:{purpose}", runner.gold_examples(repo, purpose), ["1-3"], None, None)
        runner.save_baseline(repo, f"gold:{purpose}", done.results, done.fingerprint, done.examples)
    assert set(runner.baselines(repo)) == {"gold:tuning", "gold:control"}


def test_layers_1_to_3_on_a_jsonl_set(tmp_path, settings):
    path = tmp_path / "set.jsonl"
    record = {"text": "почта a@x.example", "spans": [{"start": 6, "end": 17, "type": "EMAIL", "entity": 0}]}
    path.write_text(json.dumps(record) + "\n\n", encoding="utf-8")
    results = runner.run(runner.jsonl_examples(path), settings, ["1-3"], None)
    assert recall_by_class(results["1-3"]) == {"Жёсткий формат и контрольная сумма": 1.0}
    assert "EMAIL | 1.000 (1/1) | 1.000 (1/1) | 1.000 (1/1) | 1.000 (1/1)" in runner.format_results(results, 1)


def classes(**counts) -> Report:
    names = {"fio": "ФИО", "secrets": "Секреты"}
    return Report(classes={names[name]: list(value) for name, value in counts.items()})


def test_saving_some_layers_keeps_the_baseline_of_the_others(repo):
    """Аудит 21.10.2026: сохранение только 1–3 стирало базовый замер 1–5, и падение 1–5 с 1,0 до 0,0 проходило."""
    runner.save_baseline(repo, runner.GOLD, {name: classes(fio=(1, 1)) for name in runner.LAYER_SETS}, "fp", 1)
    runner.save_baseline(repo, runner.GOLD, {"1-3": classes(fio=(1, 1))}, "fp", 1)
    stored = runner.baselines(repo)[runner.GOLD]
    assert set(stored) == {"1-3", "1-4", "1-5"}
    worse = runner.compare({"1-5": classes(fio=(0, 1))}, stored, "fp", 1)
    assert worse.drops == ["слои 1-5, «ФИО»: 1.000 → 0.000 (1 → 0 из 1)"]
    assert worse.unchecked == [
        "слои 1-3: базовый замер есть, в этом прогоне не измерялись",
        "слои 1-4: базовый замер есть, в этом прогоне не измерялись",
    ]
    assert "полнота упала" in worse.verdict()
    same = runner.compare({name: classes(fio=(1, 1)) for name in runner.LAYER_SETS}, stored, "fp", 1)
    assert (same.drops, same.unchecked) == ([], []) and "ни один класс не упал" in same.verdict()


def test_replacing_a_changed_dataset_drops_stale_unmeasured_layers(repo):
    before = {name: classes(fio=(1, 1)) for name in runner.LAYER_SETS}
    runner.save_baseline(repo, runner.GOLD, before, "old", 1)
    after = {"1-3": classes(fio=(2, 2))}
    changes = runner.save_baseline(repo, runner.GOLD, after, "new", 2, replace=True)
    assert changes.updates == {"saved": [], "retained": [], "replaced": ["1-3"], "excluded": ["1-4", "1-5"]}
    stored = runner.baselines(repo)[runner.GOLD]
    assert list(stored) == ["1-3"]
    assert not runner.compare(after, stored, "new", 2).unchecked


def test_another_set_a_vanished_class_or_no_baseline_is_not_a_pass(repo):
    """Аудит 21.10.2026: исчезнувший класс пропускался молча, а замер на другом наборе сравнивался как тот же."""
    runner.save_baseline(repo, runner.GOLD, {"1-3": classes(fio=(1, 1), secrets=(1, 1))}, "fp", 2)
    stored = runner.baselines(repo)[runner.GOLD]
    gone = runner.compare({"1-3": classes(fio=(1, 1))}, stored, "fp", 2)
    assert (gone.drops, gone.unchecked, gone.replace) == ([], ["слои 1-3, «Секреты»: сущностей класса было 1, сейчас 0"], ["1-3"])
    other = runner.compare({"1-3": classes(fio=(1, 1), secrets=(1, 1))}, stored, "fp2", 3)
    assert other.unchecked == ["слои 1-3: базовый замер снят на другом наборе (примеров было 2, сейчас 3)"]
    assert other.replace == ["1-3"] and "не проверена" in other.verdict()
    fresh = runner.compare({"1-4": classes(fio=(1, 1))}, stored, "fp", 2)
    assert fresh.unchecked[-1] == "слои 1-4: базового замера нет" and fresh.replace == []


def test_old_baseline_format_is_read_as_not_comparable(repo):
    repo.set_setting(runner.BASELINE_KEY, json.dumps({"1-3": {"ФИО": 1.0}}, ensure_ascii=False))
    stored = runner.baselines(repo)
    assert stored == {runner.GOLD: {"1-3": {}}}
    old = runner.compare({"1-3": classes(fio=(0, 1))}, stored[runner.GOLD], "fp", 1)
    assert old.drops == [] and old.replace == ["1-3"] and "прежнего формата" in old.unchecked[0]
    runner.save_baseline(repo, runner.GOLD, {"1-4": classes(fio=(1, 1))}, "fp", 1)
    assert set(runner.baselines(repo)[runner.GOLD]) == {"1-4"}       # записи прежнего формата сравнить не с чем


def test_fingerprint_follows_texts_and_spans_not_the_order():
    one = example("звонил Петров", (7, 13, T.PERSON, 0, ""))
    two = example("почта a@x.example", (6, 17, T.EMAIL, 0, ""))
    key = bytes(32)
    assert runner.fingerprint([one, two], key) == runner.fingerprint([two, one], key)
    assert runner.fingerprint([one], key) != runner.fingerprint([example("звонил Петров", (7, 13, T.ORG, 0, ""))], key)
    assert runner.fingerprint([one], key) != runner.fingerprint([one], bytes(range(32)))      # отпечаток под ключом базы
    plain, changed = Settings(), Settings(never=frozenset({"intranet.example"}))
    assert runner.settings_fingerprint(plain, key) != runner.settings_fingerprint(changed, key)


def test_model_revisions_come_from_the_download_manifests(tmp_path):
    (tmp_path / models.RUBERT_DIR).mkdir()
    (tmp_path / models.RUBERT_DIR / models.MANIFEST).write_text(json.dumps({"revision": "c802e8"}), encoding="utf-8")
    assert runner.model_revisions(tmp_path) == {models.RUBERT_DIR: "c802e8", models.GLINER_DIR: "нет"}
    assert runner.model_revisions(None) == {}


def test_measurement_goes_to_the_passport_without_texts(repo):
    repo.add_gold(None, "звонил Петров", [{"start": 7, "end": 13, "type": "PERSON", "entity": 0, "origin": "detector"}])
    done = runner.measure(repo, runner.GOLD, runner.gold_examples(repo), ["1-3"], None, None)
    assert done.comparison.unchecked == ["слои 1-3: базового замера нет"]
    raw = repo.setting(runner.PASSPORT_KEY)
    assert "Петров" not in raw
    entry = json.loads(raw)[runner.GOLD]
    assert (entry["examples"], entry["fingerprint"], entry["unit"]) == (1, done.fingerprint, runner.UNIT_GOLD)
    assert entry["layers"]["1-3"]["classes"] == {"ФИО": [0, 1]}
    assert entry["layers"]["1-3"]["types"]["PERSON"]["entities"] == [0, 1]
    assert entry["versions"]["models"] == {} and len(entry["versions"]["code"]) == 64
    assert entry["unchecked"] == ["слои 1-3: базового замера нет"] and entry["measured_at"] == "2026-10-14T09:00:00+00:00"


def test_migration_removes_legacy_untrusted_passport_fields(repo):
    legacy = {"open:hivetrace": {"examples": 1, "source": {
        "name": "hivetrace", "source": "hivetrace/pii-bench", "revision": "abcdef1",
        "pinned": False, "converter": 3, "manifest_status": "match", "extra": ["private-note"],
        "warnings": ["private-warning"],
    }}}
    repo.set_setting(runner.PASSPORT_KEY, json.dumps(legacy))
    repo.conn.execute("ALTER TABLE chats DROP COLUMN last_request_enc")
    repo.conn.execute("PRAGMA user_version=18")
    db.migrate(repo.conn, target=21)
    saved = repo.setting(runner.PASSPORT_KEY)
    assert "private-" not in saved
    expected = dict(legacy["open:hivetrace"]["source"])
    del expected["extra"], expected["warnings"]
    assert json.loads(saved)["open:hivetrace"] == {"examples": 1, "source": expected}


def test_measurement_records_the_suffixes_used_during_the_run(repo, monkeypatch):
    text = "Подключение srv01.branch.evaltest"
    value = text.split()[-1]
    examples = [example(text, (len(text) - len(value), len(text), T.HOST, 0, ""))]
    baseline = runner.measure(repo, runner.GOLD, examples, ["1-3"], None, None)
    old = runner.passport(repo)[runner.GOLD]["versions"]["settings"]
    repo.set_setting(SUFFIXES_KEY, json.dumps(["evaltest"]))
    run = runner.run

    def change_suffixes_during_run(*args, **kwargs):
        repo.set_setting(SUFFIXES_KEY, "[]")
        repo.settings()
        return run(*args, **kwargs)

    monkeypatch.setattr(runner, "run", change_suffixes_during_run)
    changed = runner.measure(repo, runner.GOLD, examples, ["1-3"], None, None)
    new = runner.passport(repo)[runner.GOLD]["versions"]["settings"]
    assert old != new
    assert baseline.results["1-3"].protected[T.HOST] == 0
    assert changed.results["1-3"].protected[T.HOST] == 1
    assert runner.measure(repo, runner.GOLD, examples, ["1-3"], None, None).results["1-3"].protected[T.HOST] == 0
    assert runner.passport(repo)[runner.GOLD]["versions"]["settings"] == old


@pytest.mark.parametrize("key", [runner.BASELINE_KEY, runner.PASSPORT_KEY])
def test_concurrent_measurement_writes_merge_independent_datasets(repo, tmp_path, monkeypatch, key):
    read, writing, written = Event(), Event(), Event()
    first_read = repo.setting

    def synchronized(setting):
        result = first_read(setting)
        if setting == key:
            read.set()
            assert writing.wait(1)
            if not repo.conn.in_transaction:
                assert written.wait(1)  # expose a lost update when the first read fails to reserve the SQLite writer
        return result

    def save(target, dataset):
        if key == runner.BASELINE_KEY:
            runner.save_baseline(target, dataset, {"1-3": classes(fio=(1, 1))}, "fp", 1)
        else:
            runner.measure(target, dataset, [example("mail a@x.example")], ["1-3"], None, None)

    with closing(db.connect(tmp_path / "cleaner.db")) as connection:
        second = Repository(connection, repo.master, repo.clock)

        def concurrent_save():
            assert read.wait(1)
            writing.set()
            save(second, "open:set")
            written.set()

        monkeypatch.setattr(repo, "setting", synchronized)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(concurrent_save)
            save(repo, runner.GOLD)
            future.result(timeout=2)
        stored = runner.baselines(second) if key == runner.BASELINE_KEY else runner.passport(second)
    assert set(stored) == {runner.GOLD, "open:set"}


def test_utility_warning_preserves_the_recall_gate_and_is_persisted(repo):
    ex = example("mail a@x.example; Version 2.4.1", (5, 16, T.EMAIL, 0, ""))
    before = evaluate([ex], lambda _: [(5, 16, T.EMAIL)])
    after = evaluate([ex], lambda _: [(0, 16, T.EMAIL), (26, 31, T.TERM)])
    runner.save_baseline(repo, runner.GOLD, {"1-3": before}, "fp", 1)
    comparison = runner.compare({"1-3": after}, runner.baselines(repo)[runner.GOLD], "fp", 1)
    assert comparison.drops == [] and comparison.unchecked == []
    assert len(comparison.warnings) == 2
    assert "знаков было 0, стало" in comparison.warnings[0]
    assert "ложных срабатываний было 0, стало 1" in comparison.warnings[1]
    assert "ПОЛЕЗНОСТЬ:" in "\n".join(comparison.lines())
    worse = evaluate([ex], lambda _: [])
    assert runner.compare({"1-3": worse}, runner.baselines(repo)[runner.GOLD], "fp", 1).drops


def test_coverage_includes_empty_cells_and_counts_examples_once(repo):
    from cleaner.eval import coverage

    spans = [{"start": 0, "end": 3, "type": "PERSON", "entity": 0},
             {"start": 4, "end": 7, "type": "PERSON", "entity": 0}]
    metadata = coverage.metadata("config", ["word_forms", "repeated"])
    repo.add_gold(None, "Лев Лев", spans, metadata)
    repo.add_gold(None, "Лев", spans[:1])
    classified = next(row for row in repo.gold() if row.metadata)
    legacy = next(row for row in repo.gold() if not row.metadata)
    assert classified.metadata == metadata and legacy.metadata == {}
    matrix = coverage.matrix(repo.gold())
    names = [key for key, _ in matrix["scenarios"]]
    fio = next(row for row in matrix["rows"] if row["title"] == "ФИО")
    assert fio["cells"][names.index("config")] == 1
    assert fio["cells"][names.index("")] == 1
    assert fio["cells"][names.index("agent")] == 0
    assert matrix["repeated"] == 1
    assert dict(matrix["checks"])["Все повторные упоминания проверены"] == 1


def test_negative_only_qa6_and_strict_examples(repo, tmp_path):
    record = {"text": "VALUE=7", "spans": []}
    examples = runner.jsonl_examples(tmp_path / "set", data=json.dumps(record).encode())
    done = runner.measure(repo, runner.GOLD, examples, ["1-3"], None, None)
    runner.save_baseline(repo, runner.GOLD, done.results, done.fingerprint, done.examples)
    again = runner.measure(repo, runner.GOLD, examples, ["1-3"], None, None)
    assert runner.json_report(again, again.comparison, [], targets=False, saved=False)["qa6"]["status"] == "unchecked"
    record["spans"] = [{"start": 6, "end": 7, "type": "SECRET", "entity": 0}]
    record["strict_config"] = True
    strict = runner.jsonl_examples(tmp_path / "set", data=json.dumps(record).encode())
    assert runner.run(strict, Settings(), ["1-3"], None)["1-3"].protected[T.SECRET] == 1
    record["spans"].append({"start": 0, "end": 5, "type": "ORG", "entity": 0})
    with pytest.raises(ValueError, match="JSONL 2"):
        runner.jsonl_examples(tmp_path / "set", data=b"\n" + json.dumps(record).encode())


def test_same_recall_shows_new_misses_and_fixes(repo):
    before = classes(fio=(9, 10))
    before.outcomes = {"ФИО": {"case": "1111111110"}}
    runner.save_baseline(repo, runner.GOLD, {"1-3": before}, "fp", 1)
    after = classes(fio=(9, 10))
    after.outcomes = {"ФИО": {"case": "0111111111"}}
    result = runner.compare({"1-3": after}, runner.baselines(repo)[runner.GOLD], "fp", 1)
    assert result.changes["1-3"]["ФИО"] == {"gained": 1, "lost": 1}
    assert not any(runner.controls.variants().values())


def test_replacing_a_baseline_displaces_a_layer_with_different_class_totals(repo):
    runner.save_baseline(repo, runner.GOLD, {"1-4": classes(fio=(2, 2))}, "fp", 2)
    result = runner.save_baseline(repo, runner.GOLD, {"1-3": classes(fio=(1, 1))}, "fp", 2, replace=True)
    assert result.updates["excluded"] == ["1-4"]
    assert set(runner.baselines(repo)[runner.GOLD]) == {"1-3"}
