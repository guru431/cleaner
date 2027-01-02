"""Поиск известных написаний. Формы содержат текст, режим границ и произвольную нагрузку.
Смещения соответствуют символам оригинала. Расширение возвращает независимую таблицу."""
from cleaner.core.types import EntityType
from cleaner.native import rust

Forms = rust.Forms
normalize = rust.normalize
find_forms = rust.find_forms
DIGIT_TYPES = frozenset(map(EntityType, rust.DIGIT_TYPES))
