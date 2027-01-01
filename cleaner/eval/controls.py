"""Synthetic controls for unnecessary redaction and for the clean–restore cycle."""
from dataclasses import dataclass

from cleaner.core.entities import ops
from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.types import EntityType
from cleaner.eval.metrics import Predict
from cleaner.native import rust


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


def negatives(predict: Predict) -> dict[str, dict[str, int]]:
    return rust.eval_negatives(_NEGATIVES, predict)


def restoration() -> list[dict]:
    return rust.eval_restoration(_RESTORES, sanitize, restore, ops.mask)


def variants() -> dict:
    """Compare equivalent inputs, including the echo seen by the user."""
    return rust.eval_variants(sanitize, restore)
