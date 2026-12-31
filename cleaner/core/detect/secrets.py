"""Слой 2: пароли, ключи и токены — по виду значения и по контексту."""
from __future__ import annotations

import re
from functools import lru_cache

import regex

from cleaner.core.detect.base import DetectContext, DetectorError
from cleaner.core.entities.names import part_of_speech
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "secrets"

# Выражение, которое ищется по всему тексту, начинается со знака или набора знаков, а проверка «перед ним не буква» стоит
# за первым знаком: «B(?<!\wB)EGIN», «[пp](?<!\w[пp])(?:(?<=п)ароль|(?<=p)assword)». Только так re находит возможные
# начала быстрым поиском; с проверки назад первым шагом выражение пробовалось с каждой позиции (6 мс на 290 КБ против
# 0,1 мс), а слой 2 проходит текст двумя десятками выражений.
# Блоки ключей, токены с префиксами и ключи восстановления распознаёт detectors_keys.rs.

# Значение без кавычек тянется до пробела. «;», «&» и «,» внутри пароля законны; концом значения
# они служат, только если за ними пробел, конец текста или следующее поле вида «имя=»
# (строка подключения, параметры адреса). Имя поля пробелов не содержит: в «pwd=Qw,er7y retries=3»
# запятая — часть пароля. Исключение — «;» перед словами с заглавной буквы через пробел и «=»:
# это поля ADO.NET («;Persist Security Info=», «;User ID=»).
_ADO_FIELD = r"[A-Z][\w.-]*(?: [A-Z][\w.-]*)+="
_BARE = rf"(?P<bare>(?:[^\s;&,\"'<>]|[;&,](?![\s;&,]|[\w.-]+=|(?<=;){_ADO_FIELD}|$))+)"
_DOUBLE_QUOTED = r'(?P<dq>(?:\\[^\r\n]|[^"\\\r\n])++)'
_SINGLE_QUOTED = r"(?P<sq>(?:\\[^\r\n]|[^'\\\r\n])++)"
_QUOTED_VALUE = rf"""(?:"{_DOUBLE_QUOTED}"|'{_SINGLE_QUOTED}')"""
_VALUE = rf"(?:{_QUOTED_VALUE}|{_BARE})"
_XML = re.compile(
    r"<(?P<tag>(?:[\w.-]{1,64}:)?[\w.-]{0,64}(?:password|passwd|secret|token|"
    r"(?:api|master|signing|encryption|hmac|auth)[_-]?key)[\w.-]{0,64})(?:\s+[^<>]*+)?>"
    r"(?P<bare>[^<\r\n]+)</(?P=tag)>",
    re.IGNORECASE,
)
# Длина схемы ограничена: без предела цепочка «a.b.a.b…» без «://» даёт квадратичный перебор.
# Логина может не быть: «redis://:пароль@хост» — стандартная запись Redis.
# Выражение начинается с «://», а схема — проверка назад переменной длины (её умеет regex, но не re): начатое со схемы,
# оно пробовалось с каждой буквы текста — 17 мс на 160 КБ текста с точками, теперь 0,1 мс; находки те же.
_URL = regex.compile(
    r"""(?<=\b[a-z][a-z0-9+.-]{0,31})://[^\s:/@?#"'<>]*:(?P<bare>[^\s/?#"'<>]+)@""", regex.IGNORECASE
)
_ORACLE = re.compile(r"""\bjdbc:oracle:thin:[^\s/@]+/(?P<bare>[^\s/"'<>]+)@""", re.IGNORECASE)
_SPACE_KEY = re.compile(
    r"(?<![\w.-])(?:api[_-]?key|access[_-]?key|(?:auth|signing|encryption|master)[_-]?key|(?:access[_-]?)?token"
    r"|secret|passwd|passphrase|pwd|ключ|токен|секрет|(?P<wifi>psk|wpa[23]?|wep|wi-?fi))"
    r"(?:[ \t]*+[:=][ \t]*+|[ \t]++)(?![-/:=])" + _VALUE,
    re.IGNORECASE,
)
# Слово после пробела, начатое с «-», — следующий параметр («--password --verbose»), а «/p:имя=значение» —
# свойство MSBuild («/p:Configuration=Release»; пароль в нём находит правило ключа). Пароль из base64
# с «=» на конце («/p:dGVzdDE=») свойством не считается: после «=» у свойства есть значение.
_CLI = re.compile(
    r"[-/](?<![\w-][-/])(?:(?<=-)-?(?:password|passwd|pwd|pass|secret|token|api-key)(?:\s+(?!-)|=)"
    r"|(?<=/)p(?:assword)?:(?![A-Za-z_][\w-]*=[^\s=]))" + _VALUE,
    re.IGNORECASE,
)
# Пароль без слова-ключа на своём месте в известной команде. «net use \\хост\ресурс пароль /user:…» —
# первое слово после пути, кроме параметров и «*» (запрос пароля). «mysql -pпароль» — только слитно:
# «-p имя» — запрос пароля и имя базы, «-P» — порт; не дальше двадцати слов и не за «|», «;», «&».
# «sshpass -p пароль»; ключ приложения в web.config — <add key="…Password" value="…"/>.
# «curl -u имя:пароль» (--user, у прокси -U и --proxy-user) — пароль после первого «:»; без «:» curl спросит пароль. Имя
# (группы dlogin, slogin, blogin) — учётная запись пары (credentials).
_CURL = re.compile(
    r"c(?<![\w-]c)url(?:\.exe)?(?:[ \t]+(?!-[uU]|--(?:proxy-)?user)[^\s|;&]++){0,20}?"
    r"[ \t]+(?:-[uU][ \t]*+|--(?:proxy-)?user(?:[ \t]++|=))"
    rf"""(?:"(?P<dlogin>[^":\r\n]*+):{_DOUBLE_QUOTED}"|'(?P<slogin>[^':\r\n]*+):{_SINGLE_QUOTED}'"""
    rf"""|(?P<blogin>[^\s:"']*+):{_BARE})"""
)
_COMMANDS = (
    re.compile(r"\brequirepass[ \t]++" + _VALUE, re.IGNORECASE),
    re.compile(r"\bconnect\s+to\s+\S+\s+user\s+\S+\s+using\s+" + _QUOTED_VALUE, re.IGNORECASE),
    re.compile(
        r"n(?<![\w-]n)et[ \t]+use[ \t]+(?:(?:[a-z]:|\*)[ \t]+)?\\\\[^\s\\]+\\\S+(?:[ \t]+/\S+)*[ \t]+(?![/*])"
        + _VALUE,
        re.IGNORECASE,
    ),
    re.compile(r"m(?<![\w-]m)(?:ysql|ariadb)[\w.-]*(?:[ \t]+(?!-p)[^\s|;&]++){0,20}?[ \t]+-p" + _VALUE),
    re.compile(r"s(?<![\w-]s)shpass[ \t]+-p[ \t]*" + _VALUE),
    _CURL,
    # «sqlcmd -P пароль» и bcp, слитно или через пробел («-p» у sqlcmd — статистика); следующий флаг — не пароль.
    re.compile(
        r"[sSbB](?<![\w-][sSbB])(?i:(?<=[sS])qlcmd|(?<=[bB])cp)(?:\.exe)?(?:[ \t]+(?!-P)[^\s|;&]++){0,30}?"
        r"[ \t]+-P(?:[ \t]++(?!-))?" + _VALUE
    ),
    # «psexec -u имя -p пароль», «plink -pw пароль» (и pscp, psftp), «schtasks /rp пароль» и «/p пароль» к «/u».
    re.compile(
        r"[pP](?<![\w-][pP])(?i:sexec)(?:64)?(?:\.exe)?(?:[ \t]+(?!-p[ \t])[^\s|;&]++){0,20}?[ \t]+-p[ \t]++(?![-/])"
        + _VALUE
    ),
    re.compile(
        r"[pP](?<![\w-][pP])(?i:link|scp|sftp)(?:\.exe)?(?:[ \t]+(?!-pw[ \t])[^\s|;&]++){0,20}?[ \t]+-pw[ \t]++"
        + _VALUE
    ),
    re.compile(
        r"[sS](?<![\w-][sS])(?i:chtasks)(?:\.exe)?(?:[ \t]+(?!/(?i:r?p)[ \t])[^\s|;&]++){0,40}?[ \t]+/(?i:r?p)[ \t]++(?![/*])"
        + _VALUE
    ),
    # «docker login -p пароль» и podman («--password» находит _CLI).
    re.compile(
        r"[dp](?<![\w-][dp])(?:(?<=d)ocker|(?<=p)odman)(?:\.exe)?[ \t]+login(?:[ \t]+(?!-p[ \t=])[^\s|;&]++){0,20}?"
        r"[ \t]+-p(?:[ \t]++|=)(?!-)" + _VALUE
    ),
)
# «net user имя пароль» — второе слово после «user», кроме параметров и «*» (запрос пароля). Флага перед паролем нет,
# поэтому слово прозы («net user ivanov покажет сведения») не считается паролем. Имя (группы qlogin, login) —
# учётная запись пары (credentials).
_NET_USER = re.compile(
    r"n(?<![\w-]n)et[ \t]+user[ \t]+(?:\"(?P<qlogin>[^\"\r\n]+)\"|(?P<login>(?![/*\"])\S++))[ \t]+(?![/*])" + _VALUE,
    re.IGNORECASE,
)
# Поле «auth» файла config.json Docker — base64 от «имя:пароль»; значение без «:» после раскодирования — не оно.
_DOCKER_AUTH = re.compile(r'"auth"[ \t]*:[ \t]*"(?P<dq>[A-Za-z0-9+/]{4,}={0,2})"')
_ADD_KEY = re.compile(
    r"""<add\s+key\s*=\s*(?P<q>["'])(?P<key>[^"'<>\r\n]+)(?P=q)\s+value\s*=\s*"""
    + _QUOTED_VALUE,
    re.IGNORECASE,
)
_SECURE = re.compile(
    r"ConvertTo-SecureString\s+(?:-String\s+)?" + _QUOTED_VALUE,
    re.IGNORECASE,
)
# После тире или дефиса в прозе часто идёт не пароль («Пароль — это строка…»). Такое значение
# отбрасывается, только если это слово прозы и на пароль оно не похоже. Продолжение фразы
# за ним не в счёт: «Пароль от Wi-Fi — sunflower для гостей» — пароль. После «:» и «=» берётся любое, кроме связки.
# Перед тире — до шести слов («Пароль для входа в систему — …»), перед «:» и «=» — до трёх: значение там на прозу не
# проверяется. От четырёх до шести слов перед «:» с пробелом после него (colon; «at 10:30» — время) значение проверяется,
# как после тире: заголовок «Password policy for domain users: minimum…» не скрывает minimum во всём чате.
# Слово перед тире начинается не с дефиса: иначе «Пароль - Qwerty - временный» брал значение после второго.
_PHRASE = re.compile(
    r"[пp](?<!\w[пp])(?:(?<=п)ароль|(?<=p)assword)(?:(?:[ \t]+[\w-]+){0,3}(?P<sep>[ \t]*[:=][ \t]*)"
    r"|(?:[ \t]+\w[\w-]*){0,6}(?P<dash>[ \t]*[—–][ \t]*|[ \t]+--?[ \t]+)"
    r"|(?:[ \t]++\w[\w-]*+){4,6}(?P<colon>[ \t]*+:[ \t]++))" + _VALUE,
    re.IGNORECASE,
)
# Слово сразу после «пароль» (password, password is, password was) — пароль, если похоже на пароль (password_like)
# или это не меньше шести цифр: «пароль 482913», «Wi-Fi пароль 12345678». Число скрывается только на своём месте, как
# после тире. Четыре цифры — скорее год («пароль 2024 года»).
_PROSE = re.compile(
    r"[пp](?<!\w[пp])(?:(?<=п)ароль|(?<=p)assword)(?:\s+(?:is|was))?\s+(?P<bare>(?!-)[^\s,;:=]+)", re.IGNORECASE
)
# Токен или код в тексте без ключа присваивания: «пришёл код восстановления 3f8e…», «Подтвердите действие токеном 8c7b…»,
# «API-ключ для доступа к эндпоинту api_3f…», «смс с кодом 847593». После слова «токен», «код», «ключ», «пароль» (token,
# code, key, password) в любом падеже — до четырёх слов без знаков препинания, «:» или пробел и ближайшее значение вида
# токена. Проверка прозы, как после «пароль —», здесь в самом виде: шестнадцатеричное от 16 знаков или строка от 20 знаков
# с цифрой и буквой похожи на пароль и ищутся во всём чате; код из 6–8 цифр — только после «код» и code и скрывается
# только на своём месте. Четыре-пять цифр — код события или ошибки («код события 4625», «код ошибки 18456»).
# Значение и проверки вида — знаки ASCII, слова перед ним — любые; слова берутся по одному, от ближайшего.
_TOKEN_PHRASE = re.compile(
    r"(?P<word>[тtкckпp](?<!\w[тtкckпp])(?:(?<=т)оке?н(?:а|у|ом|е|ы|ов|ам|ами|ах)?|(?<=t)okens?"
    r"|(?P<code>(?<=к)од(?:а|у|ом|е|ы|ов|ам|ами|ах)?|(?<=c)odes?)|(?<=к)люч(?:а|у|ом|е|и|ей|ам|ами|ах)?|(?<=k)eys?"
    r"|(?P<password>(?<=п)арол(?:ь|я|ю|ем|е|и|ей)|(?<=p)asswords?)))"
    r"(?:[ \t]++[\w-]++){0,4}?(?:[ \t]*+:[ \t]*+|[ \t]++)"
    r"(?P<bare>(?=[A-Za-z0-9_+/-]*?\d)(?=[A-Za-z0-9_+/-]*?[A-Za-z])(?:[0-9a-fA-F]{16,}+|[A-Za-z0-9][A-Za-z0-9_+/-]{19,}+=*+)"
    r"|(?(code)\d{6,8}+|(?!)))(?![\w+/=-])(?!\.\w)",
    re.IGNORECASE,
)
# ПИН-код — от четырёх до восьми цифр после «ПИН», «ПИН-код», PIN, PIN code, до двух слов между ними, «:», «=», тире
# или пробел: «ПИН-код 4821», «PIN: 4821», «пин-код от карты 48213». Скрывается только на своём месте, как код из цифр.
# «PIN-диод», «пин 3 разъёма», «PIN-1234» на плате — не ПИН-код.
_PIN = re.compile(
    r"[пp](?:(?<![\w-][пp])|(?<=sim-p)|(?<=сим-п))(?:(?<=п)ин|(?<=p)in)(?:/(?:puk|пук)2?)?"
    r"(?:[ -]?(?:код(?:а|у|ом|е|ы|ов)?|code))?(?:[ \t]++[\w-]++){0,2}?"
    r"(?:[ \t]*+[:=—–][ \t]*+|[ \t]++(?:-[ \t]++)?)(?P<bare>\d{4,8}+)(?![\w+/=-])(?!\.\w)",
    re.IGNORECASE,
)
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
_AUTH = re.compile(
    r"a(?<!\wa)uthorization\s*[:=]\s*[\"']?(?:bearer|basic|token|negotiate|ntlm|apikey)\s+(?P<bare>[^\s\"'<>,;]+)",
    re.IGNORECASE,
)
_BEARER = re.compile(r"b(?<!\wb)earer\s+(?P<bare>[A-Za-z0-9._~+/=-]{16,})", re.IGNORECASE)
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

    return tuple(
        (regex, any(group in regex.pattern for group in _WORD_GROUPS))
        for cls in get_mapping_from_secret_type_to_class().values()
        if cls.__name__ not in _SKIPPED_PLUGINS
        for regex in cls().denylist
    )


# Регулярные выражения хоста с проверками контекста и обратными ссылками.
# Порядок групп определяет порядок находок при совпадении нескольких правил.
_PATTERNS = (
    ("add", _ADD_KEY), ("url", _URL), ("url", _ORACLE), ("xml", _XML),
    ("command", _CLI), ("secure", _SECURE), ("auth", _AUTH), ("auth", _BEARER),
    *(("command", pattern) for pattern in _COMMANDS), ("net", _NET_USER), ("docker", _DOCKER_AUTH),
    ("phrase", _PHRASE), ("prose", _PROSE), ("space", _SPACE_KEY), ("token", _TOKEN_PHRASE), ("pin", _PIN),
)


def detect_config(text: str) -> list[Span]:
    """В режиме .env каждое значение и текст комментария скрываются независимо от имени и вида значения."""
    try:
        return [Span(start, end, EntityType.SECRET, name, searchable=searchable)
                for start, end, searchable in rust.detect_config(text)]
    except ValueError as exc:
        raise DetectorError(f"Строка {exc.args[0]} не подходит для строгой очистки .env") from None


def detect(text: str, ctx: DetectContext) -> list[Span]:
    return rust.detect_secrets(
        text, _PATTERNS, (_NOT_SECRET, _PROSE_WORDS, _CODE_OBJECTS),
        lambda a, b, searchable, validated: Span(a, b, EntityType.SECRET, name, 1.0, validated, searchable),
        part_of_speech, (_library_rules(), _RULE_WORDS, _REPEATS),
    )
