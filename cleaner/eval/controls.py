"""Synthetic controls for unnecessary redaction and for the clean–restore cycle."""
from collections import defaultdict
from dataclasses import dataclass

from cleaner.core.entities import hostmap, ops
from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.types import ChatState, EntityType, Policy, Settings


_NEGATIVES = {
    "log": ("INFO: очередь пуста, ожидаем новую работу", "DEBUG: проверка завершилась успешно"),
    "config": ("enabled = true\nmode = automatic", "retry_count: 3\npreview: false"),
    "correspondence": ("Добрый день! Черновик готов к проверке.", "Спасибо за комментарии. Продолжим после обеда."),
}


@dataclass(frozen=True)
class RestoreCase:
    scenario: str
    prompt: str
    answer: str
    expected: str
    kind: str
    policy: str = "mask"
    issued: str = ""
    rules: tuple[tuple[str, EntityType], ...] = ()
    hidden: tuple[EntityType, ...] = ()


_RESTORES = (
    RestoreCase("correspondence", "Адрес для связи: example@example.test",
                "Адрес: <EMAIL_1>", "Адрес: example@example.test", "restored", issued="<EMAIL_1>"),
    RestoreCase("correspondence", "Адрес для связи: example@example.test",
                "Адрес: [[email _ 01]]", "Адрес: example@example.test", "altered", issued="<EMAIL_1>"),
    RestoreCase("document", "Запись: +7 900 000-00-01 добавочный 5",
                "Запись: <TERM_1>", "Запись: <TERM_1>", "kept_by_policy", "nested_hide", "<TERM_1>",
                (("+7 900 000-00-01 добавочный 5", EntityType.TERM),), (EntityType.PHONE,)),
    RestoreCase("log", "Очередь готова.", "Повтор: <PERSON_42>", "Повтор: <PERSON_42>", "unknown"),
)


def measure(settings: Settings) -> dict:
    negatives = {}
    with hostmap.using_suffixes(settings.internal_suffixes):
        for scenario, texts in _NEGATIVES.items():
            changed, chars = 0, 0
            for text in texts:
                result = sanitize(ChatState("control", bytes(32)), text, settings)
                changed += result.sanitized != text
                chars += sum(span.end - span.start for span in result.spans)
            negatives[scenario] = {"documents": len(texts), "changed": changed, "chars": chars}

    cycle = defaultdict(lambda: {"cases": 0, "restored": 0, "kept": 0, "unknown": 0, "errors": 0})
    for case in _RESTORES:
        state = ChatState("control", bytes(32))
        clean_settings = Settings(policies={type_: Policy.HIDE for type_ in case.hidden})
        for value, type_ in case.rules:
            ops.mask(state, value, type_)
        cleaned = sanitize(state, case.prompt, clean_settings)
        result = restore(state, case.answer, clean_settings)
        group = cycle[case.scenario, case.policy]
        group["cases"] += 1
        if (case.issued and case.issued not in cleaned.sanitized or result.text != case.expected or
                [segment.kind for segment in result.segments if segment.kind] != [case.kind]):
            group["errors"] += 1
        else:
            counter = {"kept_by_policy": "kept", "unknown": "unknown"}.get(case.kind, "restored")
            group[counter] += 1
    return {"negatives": negatives, "restoration": [
        {"scenario": scenario, "policy": policy, **counts} for (scenario, policy), counts in cycle.items()
    ]}
