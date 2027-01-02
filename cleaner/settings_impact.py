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


snapshot = rust.impact_snapshot
listed = rust.impact_listed
settings_for = rust.impact_defaults
conflict_changes = rust.impact_conflicts
preview = rust.impact_preview
apply = rust.impact_confirm


def changed(repo, operation, before):
    return rust.impact_changed(repo, operation, before)[0]
