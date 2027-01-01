"""Read-only aggregate previews and version-bound application of shared settings."""
from __future__ import annotations

# Точки вызова конвейера из Rust во время пробного пересчёта.
from cleaner.core.pipeline import sanitize as sanitize
from cleaner.core.restore import restore as restore
from cleaner.core.detect.base import StrictConfigError as StrictConfigError
from cleaner.eval import runner as runner
from cleaner.native import rust

_UNDO = "settings.impact.undo"
# Счётчики по чужим чатам показываются, только если затронуты чаты не меньше чем трёх других владельцев. Иначе
# оценка одной записи словаря отвечала бы, есть ли строка в текстах конкретного человека (раздел 4 ТЗ): при одном
# или двух владельцах администратор, знающий круг подозреваемых, узнаёт чей текст. Ноль тоже скрыт — иначе
# «скрыто» само означало бы «встречается».
MIN_OWNERS = 3


def snapshot(repo):
    """Политики и словарь в виде JSON: типы строками, варианты списками."""
    return rust.impact_snapshot(repo)


def listed(before, config):
    """Тексты изменений получает только страница оценки администратора."""
    return rust.impact_listed(before, config)


def settings_for(settings, config):
    return rust.impact_defaults(settings, config)


def changed(repo, operation, before):
    return rust.impact_changed(repo, operation, before)[0]


def conflict_changes(before, after):
    return rust.impact_conflicts(before, after)


def preview(repo, user_id, operation):
    """Снимок чтения освобождается до записи события аудита и выдачи квитанции."""
    return rust.impact_preview(repo, user_id, operation)


def apply(repo, user_id, receipt):
    return rust.impact_confirm(repo, user_id, receipt)
