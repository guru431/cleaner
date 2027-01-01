"""Слой 2: пароли, ключи и токены — по виду значения и по контексту."""
from __future__ import annotations

import re
from functools import lru_cache

from cleaner.core.detect.base import DetectContext, DetectorError
from cleaner.core.entities.names import part_of_speech
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "secrets"

_LINKING_WORDS = frozenset({"это", "is", "was", "not", "see", "не", "см"})
# Слова, которые в тексте стоят после «Пароль —» вместо пароля. Русские служебные слова, местоимения,
# прилагательные, наречия, числительные и глаголы распознаёт словарь, здесь — только то, что он
# читает существительным; английские — списком.
_PROSE_WORDS = _LINKING_WORDS | frozenset({
    "минимум", "рабочий", "строка", "набор", "комбинация", "сочетание", "слово", "фраза", "дата", "номер", "имя",
    "фамилия",
    "the", "a", "an", "this", "that", "it", "same", "your", "my", "our", "his", "her", "their", "any", "one",
    "at", "of", "for", "from", "in", "on", "to", "by", "with", "without", "as", "like", "and", "or", "but",
    "also", "only", "just", "still", "are", "be", "has", "have", "will", "should", "must", "can", "never",
    "minimum", "min", "maximum", "more", "less", "old", "new", "empty", "blank", "temporary", "current",
    "previous", "initial", "usual", "standard", "unchanged", "changed", "expired", "reset", "sent", "stored",
    "here", "there", "below", "above", "attached", "needs", "needed", "please", "incorrect", "wrong", "invalid",
    "error", "unknown", "expires", "missing", "updated", "n/a", "tbd", "todo",
    # Отрезанные апострофом: значение без кавычек кончается перед «'» («doesn't work» -> doesn).
    "isn", "doesn", "don", "didn", "wasn",
})
_NOT_SECRET = frozenset({
    "true", "false", "yes", "no", "none", "null", "nil", "on", "off", "required", "optional",
    "enabled", "disabled", "bearer", "basic", "string", "text", "prompt", "да", "нет", "ok",
})
# Первое имя, которое в пароле не встречается: объекты и настройки из кода. Любое другое имя из строчных букв
# («admin», «my», «north», «user») — часть пароля: лишняя замена атрибута дешевле открытого пароля.
_CODE_OBJECTS = frozenset({
    "self", "this", "cls", "settings", "config", "cfg", "os", "env", "process", "options", "opts", "args", "params",
})
# Правила по энтропии и по ключевым словам шумят на обычном тексте; контекст у нас свой.
# Правила npm, JWT и OpenAI без начала слова перебирают строку от каждого «//», «eyJ», «sk-» —
# квадратичное время под общей блокировкой интерпретатора, то есть остановка службы для всех.
# Их токены находят правила detectors_keys.rs и разбор поля «_authToken=» в .npmrc.
# IP-адреса — работа слоя 3: там они получают подмену и восстанавливаются (спецификация 6.2).
# Правило приватных ключей находит только фразу заголовка («BEGIN RSA PRIVATE KEY») — и в прозе тоже, а сам ключ
# не скрывает. Блок PEM целиком, в том числе с повреждённым заголовком, распознаёт detectors_keys.rs.
_SKIPPED_PLUGINS = frozenset({
    "Base64HighEntropyString", "HexHighEntropyString", "KeywordDetector",
    "NpmDetector", "JwtTokenDetector", "OpenAIDetector", "IPPublicDetector", "PrivateKeyDetector",
})
# Выражения IBM, Cloudant, Softlayer и IbmCos для ключа с именем начинаются с выбора без опорного знака («(?<=\W)|(?<=^)»,
# необязательные скобка и кавычка), и re пробует их с каждой позиции текста: три четверти цены всех правил библиотеки на
# тексте. В имени ключа у них обязательна группа из слов key, pwd, pw, password, pass, token (у IbmCos — secret…key), и
# текст без этих слов они пропускают. Только выражения с такой группой: у Cloudant и Softlayer есть и выражения для
# адреса («https://имя:ключ@….cloudant.com») — без слов (тест test_worded_library_rules_cannot_match_without_their_words).
_WORD_GROUPS = (
    "(?:key|pwd|pw|password|pass|token)(", "(?:key|pwd|password|pass|token)(", "(?:secret[-_]?(?:access)?[-_]?key)(",
)
_RULE_WORDS = re.compile(r"key|pw|pass|token", re.IGNORECASE)
# Сколько разных значений строки ищется по всей строке. Только такой поиск находит повтор значения без контекста
# его правила («aws_key="…"», а дальше по строке то же значение без ключа), но стоит длину строки на каждое
# значение: строка выгрузки с тысячами разных токенов шла квадратичное время (8000 SID на строке в 472 КБ — 3,4 с).
# Остальные значения берутся там, где их нашли правила; повтор без контекста находит следующий проход очистки
# по известным значениям чата (слой 3), а пропущенный — проверка утечек.
_REPEATS = 50


@lru_cache(maxsize=1)
def _library_rules() -> tuple[tuple[re.Pattern[str], bool], ...]:
    """Выражения правил detect-secrets (denylist) по порядку правил и нужны ли им слова _RULE_WORDS. Не scan_line: тот
    читает общие для процесса настройки, которые меняет любой параллельный вызов, и слушается пометки «pragma: allowlist
    secret» во вставленном тексте. И не analyze_string: все включённые правила берут его общим, а он отдаёт значения
    без позиций."""
    from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class

    return rust.secret_plugins(get_mapping_from_secret_type_to_class().values(), _SKIPPED_PLUGINS, _WORD_GROUPS)


def detect_config(text: str) -> list[Span]:
    """В режиме .env каждое значение и текст комментария скрываются независимо от имени и вида значения."""
    try:
        return [Span(start, end, EntityType.SECRET, name, searchable=searchable)
                for start, end, searchable in rust.detect_config(text)]
    except ValueError as exc:
        raise DetectorError(f"Строка {exc.args[0]} не подходит для строгой очистки .env") from None


def detect(text: str, ctx: DetectContext) -> list[Span]:
    return rust.detect_secrets(
        text, (_NOT_SECRET, _PROSE_WORDS, _CODE_OBJECTS),
        lambda a, b, searchable, validated: Span(a, b, EntityType.SECRET, name, 1.0, validated, searchable),
        part_of_speech, (_library_rules(), _RULE_WORDS, _REPEATS),
    )
