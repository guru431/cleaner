"""Слой 2: пароли, ключи и токены — по виду значения и по контексту."""
from __future__ import annotations

import base64
import binascii
import re
from bisect import bisect_right
from collections.abc import Callable
from functools import lru_cache

import regex

from cleaner.core.detect.base import DetectContext, DetectorError
from cleaner.core.entities import labels
from cleaner.core.entities.names import part_of_speech
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "secrets"

# Выражение, которое ищется по всему тексту, начинается со знака или набора знаков, а проверка «перед ним не буква» стоит
# за первым знаком: «B(?<!\wB)EGIN», «[пp](?<!\w[пp])(?:(?<=п)ароль|(?<=p)assword)». Только так re находит возможные
# начала быстрым поиском; с проверки назад первым шагом выражение пробовалось с каждой позиции (6 мс на 290 КБ против
# 0,1 мс), а слой 2 проходит текст двумя десятками выражений.

# Блок приватного ключа. Заголовок «BEGIN … PRIVATE KEY» между рядами дефисов или тире (от двух с каждой стороны:
# при пересылке «-----» становится «—–» или теряет дефисы) — блок до END или до конца текста, как настоящий PEM.
# Заголовок без рядов или с рядом с одной стороны — блок, только если со следующей строки идёт тело base64, и до
# строки END или пустой строки: «Файл начинается со строки BEGIN RSA PRIVATE KEY» в прозе — не секрет. Ряд перед
# заголовком досчитывается назад кодом (_private_keys): выражение, начатое с ряда, перебирало бы «-----…» от каждого
# дефиса. Слов перед PRIVATE не больше трёх (SSH2 ENCRYPTED): «BEGIN BEGIN …» иначе перебирался бы до конца от каждого.
# Тело может идти после строк «Имя: значение» (_PEM_ARMOUR: броня PGP — Version:, Comment:; шифрованный PEM — Proc-Type:,
# DEK-Info:; SSH2 — Comment:) и одной пустой строки. Ряды, отделённые от заголовка пробелом («---- BEGIN SSH2 ENCRYPTED
# PRIVATE KEY ----»), — тоже заголовок с телом, а не блок до конца текста: «-- BEGIN RSA PRIVATE KEY --» бывает и тире.
# Строку «Имя: значение», которая кончается обратной косой чертой, продолжает следующая строка (RFC 4716, SSH2).
_DASHES = "-—–"
_PEM_BEGIN = re.compile(r"B(?<!\wB)EGIN (?:[A-Z0-9]++ ){0,3}PRIVATE KEY(?: BLOCK)?(?P<dashes>[-—–]{2,}+)?")
_PEM_END = re.compile(r"E(?<!\wE)ND (?:[A-Z0-9]++ ){0,3}PRIVATE KEY(?: BLOCK)?[-—–]*+")
_PEM_ARMOUR = re.compile(
    r"[ \t]*+(?:[-—–]++[ \t]*+)?(?:\r?\n[ \t]*+[A-Za-z][\w-]*+:[ \t][^\r\n]*+(?:(?<=\\)\r?\n[^\r\n]*+)*+)*+"
)
_PEM_BODY = re.compile(
    r"(?:\r?\n[ \t]*+(?=\r?\n))?(?=\r?\n[ \t]*[A-Za-z0-9+/]{16})(?:\r?\n(?![ \t]*+(?:[-—–]++[ \t]?)?END )[ \t]*\S[^\r\n]*)++"
    r"(?:\r?\n[ \t]*+(?:[-—–]++[ \t]?)?END (?:[A-Z0-9]++ ){0,3}PRIVATE KEY(?: BLOCK)?(?:[ \t]?[-—–]++)?)?"
)
# Ключ PuTTY (версии 2 и 3): строка «PuTTY-User-Key-File-3: ssh-ed25519», поля «Имя: значение» и строки base64 — до поля
# Private-MAC включительно или до строки другого вида (пустой, прозы). Секрет — только блок со строкой тела (_KEY_LINE):
# заголовок в прозе («файл начинается с PuTTY-User-Key-File-3: ssh-ed25519») ключом не считается.
_PUTTY = re.compile(
    r"P(?<![\w-]P)uTTY-User-Key-File-\d++:[^\r\n]*+"
    r"(?:\r?\n[ \t]*+(?!Private-MAC:)(?:[A-Z][\w-]*+:[^\r\n]*+|[A-Za-z0-9+/]++=*+[ \t]*+(?![^\r\n])))*+"
    r"(?:\r?\n[ \t]*+Private-MAC:[^\r\n]*+)?"
)
_KEY_LINE = re.compile(r"\n[ \t]*+[A-Za-z0-9+/]{16}")
# В OpenSSH имя формата дано и перед ключом, и в начале его base64-данных. В файле SSH2 оно записано только внутри.
_SSH_PUBLIC_TYPE = re.compile(
    r"(?:(?:ssh-(?:ed25519|rsa|dss|mldsa44-ed25519)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\.com)?"
    r"|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)(?:-cert-v01)?@openssh\.com)"
)
_SSH_BLOB = r"AAAA[A-Za-z0-9+/]++={0,2}+"
_OPENSSH_PUBLIC = re.compile(rf"(?P<kind>{_SSH_PUBLIC_TYPE.pattern})[ \t]++(?P<blob>{_SSH_BLOB})(?![A-Za-z0-9+/=])")
_SSH_COMMENT = re.compile(r"[ \t]++[^\r\n]*+")
_SSH2_BEGIN = re.compile(r"^---- BEGIN SSH2 PUBLIC KEY ----", re.MULTILINE)
_SSH2_BODY = re.compile(
    rf"(?P<body>\r?\n{_SSH_BLOB}(?:\r?\n[A-Za-z0-9+/]++={{0,2}}+)*+)\r?\n---- END SSH2 PUBLIC KEY ----",
)
# Подпись может быть пустой («alg: none»): такой токен раньше находило правило JWT из detect-secrets.
_JWT = re.compile(r"e(?<![\w-]e)yJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*")
# Токены GitLab всех видов — от 20 знаков после префикса (Devise.friendly_token): у правила detect-secrets значение — группа
# префикса («gldt», короче 8 знаков, отбрасывается), а правила glimt-, glptt-, gloas- ждут токен ровно своей длины.
# У маршрутизируемого токена за телом через точку — девять знаков длины и контрольной суммы, перед ними может быть
# версия («glpat-<тело>.01.<9 знаков>»); точка в конце предложения за токеном в него не входит.
_TOKEN = re.compile(
    r"""[Agxsn\d](?<![\w-][Agxsn\d])(?:
        (?<=A)KIA[0-9A-Z]{16}
      | (?<=g)h[pousr]_[A-Za-z0-9]{36,}
      | (?<=g)ithub_pat_[A-Za-z0-9_]{40,}
      | (?<=g)l(?:pat|dt|ft|soat|rtr?|cbt|ffct|imt|ptt|agent|oas|wt)-[\w-]{20,}(?:(?:\.[0-9a-z]{2})?\.[0-9a-z]{9})?
      | (?<=x)ox[baprs]-[A-Za-z0-9-]{10,}
      | (?<=s)k_live_[A-Za-z0-9]{16,}
      | (?<=A)Iza[\w-]{35}
      | (?<=s)k-[A-Za-z0-9_-]{20,}
      | (?<=n)pm_[A-Za-z0-9]{36}
      | (?<=\d)\d{7,9}:AA[\w-]{33}
    )(?![\w-])""",
    re.VERBOSE,
)
# Ключ восстановления BitLocker — восемь групп по шесть цифр через дефис; группа — шестнадцать бит, умноженные на 11, то
# есть делится на 11 и меньше 720 896 (_bitlocker). Без проверки так выглядел бы любой ряд чисел.
_BITLOCKER = re.compile(r"\d(?<![\w-]\d)\d{5}(?:-\d{6}){7}(?![\w-])")

# Значение без кавычек тянется до пробела. «;», «&» и «,» внутри пароля законны; концом значения
# они служат, только если за ними пробел, конец текста или следующее поле вида «имя=»
# (строка подключения, параметры адреса). Имя поля пробелов не содержит: в «pwd=Qw,er7y retries=3»
# запятая — часть пароля. Исключение — «;» перед словами с заглавной буквы через пробел и «=»:
# это поля ADO.NET («;Persist Security Info=», «;User ID=»; _ADO_FIELD, его же видит _NEXT_FIELD).
_ADO_FIELD = r"[A-Z][\w.-]*(?: [A-Z][\w.-]*)+="
_BARE = rf"(?P<bare>(?:[^\s;&,\"'<>]|[;&,](?![\s;&,]|[\w.-]+=|(?<=;){_ADO_FIELD}|$))+)"
_DOUBLE_QUOTED = r'(?P<dq>(?:\\[^\r\n]|[^"\\\r\n])++)'
_SINGLE_QUOTED = r"(?P<sq>(?:\\[^\r\n]|[^'\\\r\n])++)"
_QUOTED_VALUE = rf"""(?:"{_DOUBLE_QUOTED}"|'{_SINGLE_QUOTED}')"""
_VALUE = rf"(?:{_QUOTED_VALUE}|{_BARE})"
# Имя ключа содержит слово целиком или склеенным: db_password, dbpass, userpwd, accessToken.
# Имя берётся целиком одним проходом без возвратов («++»), а слово секрета ищется в нём кодом:
# предел длины имени пропускал длинные ключи (spring….client-secret), а без предела выражение
# со словом внутри перебирало «tokentoken…» квадратичное время. Значение разбирается отдельно и
# только у ключа со словом секрета: пара без него не съедает соседнюю («id:token=…»).
_KEY_NAME = re.compile(r"""(?<![\w.-])(?P<key>[\w.-]++)["']?\s*(?P<sep>[:=])(?P<gap>\s*)""")
# Значение со следующей строки («Пароль:\nQwerty123») — значение, а следующее поле («DB_PASSWORD=\nDB_USER=app», YAML
# «password:\n  user: app») — нет: поле пусто. Иначе следующее поле становилось искомым секретом чата. Поле — имя-ключ
# с тем же разделителем, что у ключа (_next_field): «Пароль:\nQwerty=2024x», «token:\n  dGhp…==» — значения.
_FIELD = re.compile(r"""(?P<q>["']?)(?P<name>[^\W\d][\w.-]*+)(?P=q)[ \t]*+(?P<sep>=|:(?=[\s"']|$))""")
# PSK и IPsec sec — суффиксы поля, чтобы не скрывать psk_identity и ipsec_timeout_sec.
_SHARED_KEY_END = r"(?<![^_.-])(?i:psk|ipsec[_.-]sec|pre[_.-]?shared[_.-]?key)$"
_KEY_WORD = re.compile(
    r"password|passwd|passphrase|pass|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    rf"|(?:master|signing|encryption|hmac|auth)[_-]?key|credential|пароль|{_SHARED_KEY_END}",
    re.IGNORECASE,
)
_VALUE_AT = re.compile(_VALUE)
# Строгий режим для строк .env: границы значения определяет синтаксис, включая экранирование в двойных кавычках.
_CONFIG_LINE = re.compile(
    r"""[ \t]*+(?:(?:export[ \t]++)?[A-Za-z_][\w.-]*+[ \t]*+=[ \t]*+"""
    r"""(?:"(?P<dq>(?:[^"\\\r]|\\[^\r])*+)"|'(?P<sq>[^'\r]*+)'"""
    rf"""|(?P<bare>{labels.SHAPE.pattern}|[^ \t\r'"\\#;|&<>`]*+))[ \t]*+)?"""
    r"""(?:#(?P<comment>[^\r]*))?"""
)
# Имена ключей, которые содержат те же слова, но хранят не секрет: счётчики токенов,
# политики паролей, атрибуты Active Directory, обычные слова с «pass».
_NOT_SECRET_KEY = re.compile(
    r"""(?:[\w.-]*[_.-])?(?:max|min|num|total|prompt|completion|input|output|context)[_.-]?tokens?
      | tokens
      | (?:[\w.-]*[_.-])?tokens?[_.-]?(?:type|count|limit|usage|budget|endpoint|url|uri|ttl|lifetime|expir\w*)
      | [\w.-]*tokeniz\w*
      | [\w.-]*(?:bypass|compass|passive|passed|passage|passenger|pass[_.-]?through)[\w.-]*
      | (?:bad|max|min)?pwd(?:lastset|properties|historylength|count|age|length)
      | badpasswordtime
      | [\w.-]*password[_.-]?(?:policy|length|min\w*|max\w*|expir\w*|age|complexity|history
                              |last[_.-]?set|neverexpires|required|changed|reset\w*)""",
    re.IGNORECASE | re.VERBOSE,
)
# Ключ, который кончается словом секрета, хранит секрет, какие бы слова ни стояли перед ним:
# bypass_token, passwordResetToken, VERCEL_AUTOMATION_BYPASS_SECRET. Список выше его не отменяет.
_SECRET_END = re.compile(
    r"(?:^|[_.-])(?i:password|passwd|passphrase|pass|pwd|secret|token|key|credentials?|пароль)$"
    r"|(?<=[a-z])(?:Password|Passwd|Passphrase|Pass|Pwd|Secret|Token|Key|Credentials?)$"
    rf"|{_SHARED_KEY_END}"
)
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
# поэтому слово прозы («net user ivanov покажет сведения») — не пароль (_net_user_password). Имя (группы qlogin, login) —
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
# отбрасывается, только если это слово прозы (_prose_word) и на пароль оно не похоже; продолжение фразы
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
# После связки значение — следующее слово: «Пароль — это Qwerty123», «пароль — это: Zx81kLmN», «Пароль: это Zx81kLmN»;
# связка без слова за ней («Пароль: это») — не значение.
_COPULAS = frozenset({"это", "is", "was"})
_NEXT_VALUE = re.compile(r"[ \t]+" + _VALUE)
# Знаки в конце — не часть слова прозы: «Password - here!», «Пароль — какой?», «это:».
_TRAILING = "?!:;,.…"
# Слово сразу после «пароль» (password, password is, password was) — пароль, если похоже на пароль (_looks_like_password)
# или это не меньше шести цифр: «пароль 482913», «Wi-Fi пароль 12345678». Число скрывается только на своём месте, как
# после тире (_after_dash); четыре цифры — скорее год («пароль 2024 года»).
_PROSE = re.compile(
    r"[пp](?<!\w[пp])(?:(?<=п)ароль|(?<=p)assword)(?:\s+(?:is|was))?\s+(?P<bare>(?!-)[^\s,;:=]+)", re.IGNORECASE
)
_DIGIT_PASSWORD = re.compile(r"[0-9]{6,}")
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
# Код из цифр после слова ошибки, события, выхода, состояния или классификатора — не одноразовый: «код ошибки 80070005»
# (HRESULT Windows), «error code 80244022», «ошибка с кодом 80070005», «код по ОКТМО 45380000». Слово стоит между «код» и
# числом или прямо перед «код» (и через «с», «со», with); «ошибка входа, пришёл код 847593» — одноразовый код.
_STATUS_WORD = re.compile(
    r"(?<!\w)(?:ошибк\w*|событи\w*|возврат\w*|завершени\w*|выхода|состояни\w*|статус\w*|сбо(?:й|я|ю|ем|е)|исключени\w*"
    r"|errors?|exit|status|return\w*|events?|hresult|result|stop|exception|fault|failure|bugcheck"
    r"|ок(?:по|тмо|ато|вэд2?|огу|фс|опф|уд|пд2?|дп|см|в|еи|оф)|кбк)(?!\w)",
    re.IGNORECASE,
)
_PREPOSITIONS = frozenset({"с", "со", "with"})
# ПИН-код — от четырёх до восьми цифр после «ПИН», «ПИН-код», PIN, PIN code, до двух слов между ними, «:», «=», тире
# или пробел: «ПИН-код 4821», «PIN: 4821», «пин-код от карты 48213». Скрывается только на своём месте, как код из цифр.
# «PIN-диод», «пин 3 разъёма», «PIN-1234» на плате — не ПИН-код.
_PIN = re.compile(
    r"[пp](?:(?<![\w-][пp])|(?<=sim-p)|(?<=сим-п))(?:(?<=п)ин|(?<=p)in)(?:/(?:puk|пук)2?)?"
    r"(?:[ -]?(?:код(?:а|у|ом|е|ы|ов)?|code))?(?:[ \t]++[\w-]++){0,2}?"
    r"(?:[ \t]*+[:=—–][ \t]*+|[ \t]++(?:-[ \t]++)?)(?P<bare>\d{4,8}+)(?![\w+/=-])(?!\.\w)",
    re.IGNORECASE,
)
# Имя из слов, а не токен: части через «_», «/», «-» — слово (строчное, с заглавной, заглавное, camelCase) с числом в конце
# или без, число до восьми цифр со словом за ним или без, строчное слово с числом внутри («gpt4o», «k8s»):
# «customer_order_line_v2_id», «cleaner/core/detect/secrets2», «gpt-4o-mini-2024-07-18», «API_KEY_2024_PRODUCTION_V2».
# Часть со случайными знаками («c5b6a7f8», «Zx81kLmN», «W269N» ключа продукта) делает значение токеном.
_NAME_WORD = r"[A-Z]*+[a-z]*+(?:[A-Z][a-z]++)*+"
_NAME_PART = rf"(?:{_NAME_WORD}(?:\d{{1,8}}+)?+|\d{{1,8}}+{_NAME_WORD}|[a-z]++\d{{1,8}}+[a-z]++)(?![^_/-])"
_IDENTIFIER = re.compile(rf"{_NAME_PART}(?:[_/-]{_NAME_PART})++")
# Три группы и больше одной длины от четырёх знаков — вид ключа, а не имени: «1234-abcd-5678-efab-9012»,
# «AB12-CD34-EF56-GH78» по частям похожи на слова и числа, и до 12 % случайных ключей из групп по четыре оставались
# открытыми (второе ревью). Имя из слов одной длины («user-data-test-mode») после «ключ» — цена: оно скрывается.
_KEY_GROUPS = re.compile(r"[_/-]")


def _key_groups(value: str) -> bool:
    parts = _KEY_GROUPS.split(value)
    return len(parts) >= 3 and len(parts[0]) >= 4 and all(len(part) == len(parts[0]) for part in parts)
# Русское слово через дефис («по-прежнему», «кто-то») похоже на пароль только дефисом, а то же слово
# без дефиса паролем в тексте и так не считается.
_HYPHENATED_WORD = re.compile(r"[а-яё]+(?:-[а-яё]+)+", re.IGNORECASE)
_LINKING_WORDS = frozenset({"это", "is", "was", "not", "see", "не", "см"})
# Слова, которые в тексте стоят после «Пароль —» вместо пароля. Русские служебные слова, местоимения,
# прилагательные, наречия, числительные и глаголы распознаёт словарь (_prose_word), здесь — только то, что он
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
_RUSSIAN_WORD = re.compile(r"[а-яё]+(?:-[а-яё]+)*", re.IGNORECASE)
_AUTH = re.compile(
    r"a(?<!\wa)uthorization\s*[:=]\s*[\"']?(?:bearer|basic|token|negotiate|ntlm|apikey)\s+(?P<bare>[^\s\"'<>,;]+)",
    re.IGNORECASE,
)
_BEARER = re.compile(r"b(?<!\wb)earer\s+(?P<bare>[A-Za-z0-9._~+/=-]{16,})", re.IGNORECASE)
# После «bearer» в тексте бывают слова («bearer authentication», «Bearer authentication-scheme»):
# в настоящем токене есть цифры или заглавные внутри слова.
_WORDS = re.compile(r"[A-Za-z][a-z]*(?:[-./][A-Za-z][a-z]*)*")
# Под ключом со словом секрета в коде часто стоит не значение, а вызов команды PowerShell
# («$pwd = Read-Host», «$token = Invoke-RestMethod»).
_CMDLET = re.compile(r"(?:Get|Read|ConvertTo|ConvertFrom|Import|Invoke|New)-[A-Z][A-Za-z]*")

_NOT_SECRET = frozenset({
    "true", "false", "yes", "no", "none", "null", "nil", "on", "off", "required", "optional",
    "enabled", "disabled", "bearer", "basic", "string", "text", "prompt", "да", "нет", "ok",
})
# Подстановки и выражения — не значения: ${VAR}, $(...), $env:VAR, %VAR%, {{...}}, <...>, [[...]],
# $VAR и $var без цифр (переменная), «(…» без закрывающей скобки и слово или число в скобках — пояснение
# («(optional)», «(см. выше)», «(1)»). «$ecret123» с цифрами и «(Qw1)» — значения.
_TEMPLATE = re.compile(
    r"^(?:[*xX•·.]+|\$\{.*\}|\$\(.*|\$env:\w+|%\w+%|\{\{.*\}\}|<[^>]*>|\[\[[^\]]*\]\]|\$[A-Za-z_]+"
    r"|\([^)]*|\((?:[^\W\d_]+(?:[./-][^\W\d_]+)*\.?|\d+)\))$"
)
# Закрывающая скобка в конце значения без кавычек — его часть, если её пара внутри значения («Ab[1]», «(Qw1)»);
# иначе это скобка вокруг («f(password=abc)»).
_OPENING = {")": "(", "]": "[", "}": "{"}
# Вызов или индекс в коде после ключа — тоже не значение: «password = input()», «token = os.environ["TOKEN"]»,
# «api_key=config.get("key")» давали секреты «input(», «os.environ[», и обрывок кода скрывался во всём чате.
# Имя через точку перед скобкой — код всегда («getpass.getpass()», «$cred.GetNetworkCredential().Password»).
# Имя без точки — когда скобки пусты («input()»), за скобкой сразу кавычка (аргумент или индекс строкой) или
# в скобках только имена из букв, а имя функции — со строчной буквы, «_» или «$» («get_secret(name)», «tokens[i]»;
# аргументы после «, » в значение не входят). «password=Ab(1», «Ab(1)», «Pass(word)», «Summer2024(» — пароли.
# Атрибут без скобок — код, если имена из букв и «_», первое — объект кода (_CODE_OBJECTS, переменная PowerShell, имя
# с «_» или заглавной внутри), а в последнем слово секрета целиком (_SECRET_NAME): «self.password»,
# «settings.SECRET_KEY», «$cred.Password», «db_config.password». «Summer.2024», «Ab.Cd», «summer.night», «My.Password»,
# «admin.secret», «my.pass», «self.compass» — пароли. Значение в кавычках не проверяется: «"self.password"» — строка.
# Всё это — только после ключа присваивания в коде (_in_code): в адресе, команде, XML, прозе и строке подключения
# вызов и атрибут — пароль («redis://:my.pass@», «sshpass -p top.secret», «Пароль: qwerty(abc)»).
_CALL = re.compile(r"(?P<name>\$?[A-Za-z_]\w*)(?P<dotted>(?:\.[A-Za-z_]\w*)+)?[(\[]")
_CLOSING = {"(": ")", "[": "]"}
_VARIABLE = re.compile(r"\$|[a-z_]")
_NAMES = re.compile(r"[A-Za-z_][A-Za-z_.]*(?:,[A-Za-z_][A-Za-z_.]*)*")
_ATTRIBUTE = re.compile(r"(?P<first>(?:\$[A-Za-z_]|[a-z_])[A-Za-z_]*)(?:\.[A-Za-z_]+)*\.(?P<last>[A-Za-z_]+)")
# Первое имя, которое в пароле не встречается: объекты и настройки из кода. Любое другое имя из строчных букв
# («admin», «my», «north», «user») — часть пароля: лишняя замена атрибута дешевле открытого пароля.
_CODE_OBJECTS = frozenset({
    "self", "this", "cls", "settings", "config", "cfg", "os", "env", "process", "options", "opts", "args", "params",
})
_CAMEL = re.compile(r"[a-z][A-Z]")
# Слово секрета целиком — между краями имени, «_» и границами camelCase («SECRET_KEY», «client_secret», «accessToken»),
# а не внутри слова («compass»). Без «pass»: в Python это ключевое слово, атрибута с таким именем нет, и «$ecret.Pass» —
# скорее пароль, чем код.
_SECRET_NAME = re.compile(
    r"(?:^|(?<=_)|(?<=[a-z])(?=[A-Z]))"
    r"(?i:password|passwd|passphrase|pwd|secret|token|credentials?|(?:api|access|private)_?key)"
    r"(?:$|(?=_)|(?<=[a-z])(?=[A-Z]))"
)
# Поле строки подключения: «;» прямо перед ключом или после значения перед следующим полем, как их видит _BARE
# («Server=db;Password=…», «Password=…;User ID=app»). Значение поля — строка как есть, а не код.
_NEXT_FIELD = re.compile(rf";(?:[\w.-]+=|{_ADO_FIELD})")

# Правила по энтропии и по ключевым словам шумят на обычном тексте; контекст у нас свой.
# Правила npm, JWT и OpenAI без начала слова перебирают строку от каждого «//», «eyJ», «sk-» —
# квадратичное время под общей блокировкой интерпретатора, то есть остановка службы для всех.
# Их токены находят свои правила: _TOKEN (npm_, sk-), _JWT и ключ «_authToken=» в .npmrc.
# IP-адреса — работа слоя 3: там они получают подмену и восстанавливаются (спецификация 6.2).
# Правило приватных ключей находит только фразу заголовка («BEGIN RSA PRIVATE KEY») — и в прозе тоже, а сам ключ
# не скрывает; блок PEM целиком, и с испорченным заголовком, находит _private_keys.
_SKIPPED_PLUGINS = frozenset({
    "Base64HighEntropyString", "HexHighEntropyString", "KeywordDetector",
    "NpmDetector", "JwtTokenDetector", "OpenAIDetector", "IPPublicDetector", "PrivateKeyDetector",
})
# Выражение без групп отдаёт совпадение целиком, а правило Artifactory берёт в него и края: пробел (любой, и неразрывный:
# «\s» в выражении), «=», «:» или кавычку перед значением, пробел или кавычку после. Края в значение не входят («=» в
# конце — часть ключа Azure в base64).
_LEADING_EDGE = "=:\""
_TRAILING_EDGE = "\""
# Правила IBM, Cloudant и Softlayer разбирают пробелы вокруг «=» тремя повторами подряд (« *», « +»,
# « *»): на длинном ряде пробелов это кубическое время. Ряд сжимается до одного пробела — повторы
# принимают любое их число, а двух пробелов подряд нет ни в одном значении этих правил.
_SPACES = re.compile(" {2,}")
# Выражения тех же правил (и IbmCos) для ключа с именем начинаются с выбора без опорного знака («(?<=\W)|(?<=^)»,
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


def _library_hits(squeezed: str, rules: tuple[re.Pattern[str], ...]) -> dict[str, list[int]]:
    """Значения правил в строке -> их начала, в порядке analyze_string. Значение — как у него: findall отдаёт
    непустые группы совпадения, а у выражения без групп — всё совпадение (здесь — без краёв, см. _LEADING_EDGE)."""
    hits: dict[str, list[int]] = {}
    for regex in rules:
        groups = range(1, regex.groups + 1) if regex.groups else (0,)
        for m in regex.finditer(squeezed):
            for group in groups:
                value, start = m.group(group) or "", m.start(group)
                if not group:                           # края совпадения целиком (_LEADING_EDGE)
                    stripped = value.lstrip().lstrip(_LEADING_EDGE)
                    value, start = stripped.rstrip().rstrip(_TRAILING_EDGE), start + len(value) - len(stripped)
                if len(value) >= 8:
                    hits.setdefault(value, []).append(start)
    return hits


def _unsqueezed(line: str) -> Callable[[int], int]:
    """Позиция в строке со сжатыми рядами пробелов -> позиция в настоящей строке."""
    after: list[int] = []      # первая позиция сжатой строки после ряда
    removed: list[int] = []    # сколько пробелов выброшено до неё
    total = 0
    for m in _SPACES.finditer(line):
        total += m.end() - m.start() - 1
        after.append(m.end() - total)
        removed.append(total)

    def original(position: int) -> int:
        index = bisect_right(after, position)
        return position + (removed[index - 1] if index else 0)

    return original


def _library_spans(text: str, own: list[Span]) -> list[Span]:
    """Токены известных сервисов по правилам detect-secrets — там, где свои правила ничего не нашли."""
    # По строкам идут только правила, которые нашли что-то во всём тексте: вызов правила на строке стоит около 0,4 мкс,
    # и 50 000 коротких строк шли 0,66 с, хотя токенов в них нет. Совпадение в строке — совпадение и в тексте на том же
    # месте: «^» и «(?<=^)» у правил стоят рядом с «\s» и «(?<=\W)», а знак конца строки — пробельный и не буквенный.
    squeezed = _SPACES.sub(" ", text)
    worded = _RULE_WORDS.search(squeezed) is not None
    rules = tuple(regex for regex, words in _library_rules() if (worded or not words) and regex.search(squeezed))
    if not rules:
        return []
    if rust is not None:
        rows = []
        offset = 0
        for line in text.splitlines(keepends=True):
            if hits := _library_hits(_SPACES.sub(" ", line), rules):
                rows.append(((offset, offset + len(line)), list(hits.items())))
            offset += len(line)
        return [Span(start, end, EntityType.SECRET, name, validated=True)
                for start, end in rust.library_secrets(text, [(s.start, s.end) for s in own], rows, _REPEATS)]
    spans: list[Span] = []
    # Занятые знаки — картой, а не перебором найденного: токен, повторённый на строке выгрузки сотни
    # раз, давал кубическое время (каждое повторение сверялось с каждым найденным, и столько же раз).
    taken = bytearray(len(text))
    for span in own:
        taken[span.start:span.end] = b"\x01" * (span.end - span.start)
    offset = 0
    for line in text.splitlines(keepends=True):
        hits = _library_hits(_SPACES.sub(" ", line), rules)
        original = _unsqueezed(line) if len(hits) > _REPEATS else None
        for index, (value, starts) in enumerate(hits.items()):
            if original is None or index < _REPEATS:
                places = []                    # все вхождения, и там, где правило значения не видит
                position = line.find(value)    # значение ищется в настоящей строке, не в сжатой
                while position >= 0:
                    places.append(position)
                    position = line.find(value, position + 1)
            else:                              # значение с рядом пробелов внутри в настоящей строке другое
                places = [p for p in map(original, starts) if line.startswith(value, p)]
            for position in places:
                start, end = offset + position, offset + position + len(value)
                if taken.find(1, start, end) < 0:
                    spans.append(Span(start, end, EntityType.SECRET, name, validated=True))
                    taken[start:end] = b"\x01" * len(value)
        offset += len(line)
    return spans


def _value(m: re.Match[str], minimum: int = 3, code: bool = False) -> tuple[int, int] | None:
    """Границы значения в совпадении или None, если это не секрет. После имени ключа или параметра
    берётся и короткое значение (minimum=2): «password=Q7» — тоже пароль. code — значение стоит после ключа
    присваивания в коде (_in_code), и вызов или атрибут (_code) там не значение."""
    for group in ("dq", "sq", "bare"):
        if group not in m.re.groupindex or m.group(group) is None:
            continue
        start, end = m.span(group)
        if _TEMPLATE.match(m.group(group)):    # до обрезки: закрывающая скобка — часть подстановки
            return None
        if group == "bare":
            end = _trimmed_end(m.string, start, end)
            if code and _code(m.string, start, end):
                return None
        value = m.string[start:end]
        if len(value) < minimum or value.lower() in _NOT_SECRET or _TEMPLATE.match(value):
            return None
        return start, end
    return None


def _trimmed_end(string: str, start: int, end: int) -> int:
    """Конец значения string[start:end] без точек, запятых и скобок в конце, кроме скобки с парой внутри (_OPENING).
    Скобки считаются один раз: пересчёт на каждом знаке шёл квадратичное время на ряде «)))…»."""
    balance = {c: string.count(o, start, end) - string.count(c, start, end) for c, o in _OPENING.items()}
    while end > start and string[end - 1] in ".,)]}":
        closing = string[end - 1]
        if closing in balance:
            if balance[closing] >= 0:          # открывающих не меньше, чем закрывающих: пара последней внутри
                break
            balance[closing] += 1
        end -= 1
    return end


def _code(string: str, start: int, end: int) -> bool:
    """Значение без кавычек string[start:end] — вызов, индекс или атрибут в коде (см. _CALL), и в скобках тоже:
    «(input())». Скобки снимаются только парой по краям; «(Qw1)», «(Ab(1))» внутри — не код, «(a)(b)» — тоже. Снятое
    берётся копией: знак за ним (_CALL, «f(password=abc)») — своя скобка, а не текст после значения."""
    inner = start
    while end - inner > 2 and string[inner] == "(" and string[end - 1] == ")":
        inner, end = inner + 1, end - 1
    if inner > start:
        string, start, end = string[inner:end], 0, end - inner
    call = _CALL.match(string, start, end)
    if call is None:
        attribute = _ATTRIBUTE.fullmatch(string, start, end)
        return (
            attribute is not None and _code_object(attribute.group("first"))
            and _SECRET_NAME.search(attribute.group("last")) is not None
        )
    if call.group("dotted") is not None or (call.end() == end < len(string) and string[end] in ")]\"'"):
        return True
    closed = string[end - 1] == _CLOSING[string[call.end() - 1]]
    if not closed and not string.startswith(",", end):     # за значением — следующий аргумент («f(name, x)»)
        return False
    arguments = string[call.end():end - closed]
    return (closed and not arguments) or (
        _VARIABLE.match(call.group("name")) is not None and _NAMES.fullmatch(arguments) is not None
    )


def _code_object(name: str) -> bool:
    return name.startswith("$") or "_" in name or _CAMEL.search(name) is not None or name in _CODE_OBJECTS


def _in_code(text: str, key: str, key_start: int, value_end: int) -> bool:
    """Ключ text[key_start:…] из знаков ASCII и значение до value_end — присваивание в коде, а не поле строки
    подключения (_NEXT_FIELD) и не русское «Пароль:» (там пишут пароль, а не код)."""
    return (
        key.isascii() and not (key_start > 0 and text[key_start - 1] == ";")
        and _NEXT_FIELD.match(text, value_end) is None
    )


def _private_keys(text: str) -> list[Span]:
    """Блоки приватных ключей (_PEM_BEGIN, _PUTTY). Поиск идёт после конца предыдущего блока: заголовок внутри блока до
    конца текста иначе снова искал бы END до конца — квадратичное время на тексте из одних заголовков. По той же причине
    заголовок внутри строк «Имя: значение» заголовка без тела (failed_until) тело не ищет: его строки кончаются там же."""
    spans: list[Span] = []
    position = failed_until = 0
    while (m := _PEM_BEGIN.search(text, position)) is not None:
        start = m.start()
        while start > position and text[start - 1] in _DASHES:
            start -= 1
        if m.start() - start >= 2 and m.group("dashes"):
            end = _PEM_END.search(text, m.end())
            position = end.end() if end else len(text)
        elif m.end() <= failed_until:
            position = m.end()
            continue
        elif body := _PEM_BODY.match(text, armour := _PEM_ARMOUR.match(text, m.end()).end()):
            if start == m.start() and start > position and text[start - 1] in " \t":    # ряд через пробел — SSH2
                run = start - 1
                while run > position and text[run - 1] in _DASHES:
                    run -= 1
                start = run if start - 1 - run >= 2 else start
            position = body.end()
        else:
            failed_until, position = armour, m.end()
            continue
        spans.append(Span(start, position, EntityType.SECRET, name, validated=True))
    spans += [
        Span(m.start(), m.end(), EntityType.SECRET, name, validated=True)
        for m in _PUTTY.finditer(text) if _KEY_LINE.search(text, m.start(), m.end())
    ]
    return spans


def _ssh_public_type(encoded: str) -> str:
    """Читает имя формата SSH из поля после четырёхбайтовой длины."""
    try:
        blob = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
        end = 4 + int.from_bytes(blob[:4], "big")
        if 4 < end < len(blob):
            return blob[4:end].decode("ascii")
    except ValueError:
        pass
    return ""


def _public_ssh_keys(text: str) -> list[Span]:
    spans: list[Span] = []
    previous_end = 0
    for match in _OPENSSH_PUBLIC.finditer(text):
        start, end = match.span()
        if start < previous_end or (start and (text[start - 1].isalnum() or text[start - 1] in "_.@-")):
            continue
        if _ssh_public_type(match["blob"]) != match["kind"]:
            continue
        # Комментарий — часть значения в кавычках или отдельной строки ключа. Поиск начала строки ограничен
        # предыдущей находкой, чтобы ряд ключей на одной строке обходился за один проход.
        line_start = max(text.rfind("\n", previous_end, start), text.rfind("\r", previous_end, start)) + 1
        quoted = _VALUE_AT.match(text, start - 1) if start and text[start - 1] in "\"'" else None
        if quoted and quoted.end() > end:
            end = quoted.end() - 1
        elif line_start >= previous_end and not text[line_start:start].strip(" \t"):
            comment = _SSH_COMMENT.match(text, end)
            if comment:
                end += len(comment[0].rstrip(" \t"))
        spans.append(Span(start, end, EntityType.SECRET, name, validated=True))
        previous_end = end
    position = 0
    while (begin := _SSH2_BEGIN.search(text, position)) is not None:
        # Продолженный комментарий может содержать следующий заголовок. Его строки читаются один раз.
        position = _PEM_ARMOUR.match(text, begin.end()).end()
        if (body := _SSH2_BODY.match(text, position)) is not None:
            position = body.end()
            if _SSH_PUBLIC_TYPE.fullmatch(_ssh_public_type("".join(body["body"].splitlines()))):
                spans.append(Span(begin.start(), position, EntityType.SECRET, name, validated=True))
    return spans


def _looks_like_password(value: str) -> bool:
    kinds = (
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    )
    return len(value) >= 6 and sum(kinds) >= 2 and (kinds[2] or kinds[3])


def _prose_word(value: str) -> bool:
    """Слово фразы после «Пароль —», а не пароль: из _PROSE_WORDS или русское слово словаря, кроме существительного.
    Существительное и слово не из словаря — значение: «подсолнух», «йцукен» бывают паролями. Цена — русское
    прилагательное или глагол в роли пароля («Пароль — зелёный») остаётся открытым."""
    word = value.lower().replace("ё", "е")
    return word in _PROSE_WORDS or (
        _RUSSIAN_WORD.fullmatch(word) is not None and part_of_speech(word) not in (None, "NOUN")
    )


def _copula(m: re.Match[str]) -> bool:
    return (m.group("bare") or "").rstrip(_TRAILING).lower() in _COPULAS


def _dictionary_word_after_words(m: re.Match[str]) -> bool:
    """Значение без кавычек после слов между «пароль» и «:» — слово словаря, не похожее на пароль: в стенограмме
    «…указал пароль клиент: пользователь заблокирован» это речь, и такое слово проверяется, как после тире (_after_dash).
    Слово не из словаря, похожее на пароль, и значение сразу после «Пароль:» или после «=» остаются искомыми."""
    bare = m.group("bare")
    if bare is None or ":" not in m.group("sep") or len(m.string[m.start():m.start("sep")].split()) < 2:
        return False
    word = bare.rstrip(_TRAILING)
    lowered = word.lower().replace("ё", "е")
    return (
        not _looks_like_password(word) and _RUSSIAN_WORD.fullmatch(lowered) is not None
        and part_of_speech(lowered) is not None
    )


def _after_dash(m: re.Match[str]) -> Span | None:
    """Значение после «Пароль —» (а также после связки за «:» и после четырёх слов и «:», см. _PHRASE) или None — там
    проза. Знаки в конце в проверку не входят, но скрываются со значением.
    Обычное слово, не похожее на пароль, скрывается только на этом месте и искомым написанием чата (5.4) не становится:
    «Пароль — Windows не принимает» иначе скрыло бы Windows во всех текстах чата, без восстановления в ответах.
    Значение в кавычках написано как есть, а не словом фразы, — оно искомое."""
    if _copula(m):
        m = _NEXT_VALUE.match(m.string, m.end())
    bounds = _value(m) if m else None
    if not bounds:
        return None
    if m.group("bare") is None:
        return Span(*bounds, EntityType.SECRET, name)
    word = m.string[bounds[0]:bounds[1]].rstrip(_TRAILING)
    # Русское слово через дефис похоже на пароль только дефисом («по-прежнему», см. _HYPHENATED_WORD) — его решает словарь.
    if _looks_like_password(word) and not _HYPHENATED_WORD.fullmatch(word):
        return Span(*bounds, EntityType.SECRET, name)
    return None if not word or _prose_word(word) else Span(*bounds, EntityType.SECRET, name, searchable=False)


def _secret_key(key: str) -> bool:
    return bool(_KEY_WORD.search(key)) and not (_NOT_SECRET_KEY.fullmatch(key) and not _SECRET_END.search(key))


def _not_a_value(key: str, value: str) -> bool:
    """Значение под ключом со словом секрета, которое секретом не является: имя той же переменной
    («cancellationToken: cancellationToken», «accessToken: AccessToken;»; но «password: password» —
    слабый пароль), вызов команды и число под ключом токена — счётчик («max_new_tokens: 1024»).
    Токенов из одних цифр не бывает, а пароль из цифр обычен, поэтому числа — только у «token» и у passes (число проходов:
    Argon2-Passes ключа PuTTY, num_passes; «wifi_passes: Summer2024» — пароль).
    PWD и OLDPWD с путём — рабочий каталог оболочки, а не поле Pwd строки подключения."""
    return (
        (value.lower() == key.lower() and not _KEY_WORD.fullmatch(key))
        or _CMDLET.fullmatch(value) is not None
        or (value.isdigit() and all(word.lower() == "token" for word in _KEY_WORD.findall(key)))
        or (value.isdigit() and "passes" in key.lower())
        or (key.upper() in ("PWD", "OLDPWD") and value.startswith(("/", "~")))
    )


def _net_user_password(m: re.Match[str]) -> tuple[int, int] | None:
    """Границы пароля в «net user имя пароль» (_NET_USER) или None. Русское слово или слово прозы без кавычек —
    продолжение фразы, а не пароль: цена — такой пароль открыт."""
    bounds = _value(m, minimum=2)
    word = m.string[bounds[0]:bounds[1]].rstrip(_TRAILING).lower() if bounds and m.group("bare") is not None else ""
    return bounds if bounds and not (_RUSSIAN_WORD.fullmatch(word) or word in _PROSE_WORDS) else None


def _next_field(text: str, pos: int, sep: str) -> bool:
    """С pos начинается следующее поле, а не значение пустого ключа с разделителем sep: имя-ключ (в кавычках — всегда)
    и тот же разделитель. Имя без кавычек в обоих регистрах с цифрой («Zx9=…», «dGhpc2…==») или перед «=» в конце строки
    и «==» после имени — хвост base64, а не ключ."""
    m = _FIELD.match(text, pos)
    if m is None or m.group("sep") != sep:
        return False
    if m.group("q"):
        return True
    name, after = m.group("name"), text[m.end():m.end() + 1]
    if sep == "=" and after == "=":
        return False
    mixed = any(c.isupper() for c in name) and any(c.islower() for c in name)
    return not (mixed and (any(c.isdigit() for c in name) or (sep == "=" and after in ("", "\r", "\n"))))


def _docker_auth(value: str) -> bool:
    """Значение поля «auth» — base64 от «имя:пароль» с непустым паролем."""
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return False
    login, colon, password = decoded.partition(":")
    return bool(colon and password) and decoded.isprintable()


def _bitlocker(key: str) -> bool:
    return all(int(group) % 11 == 0 and int(group) < 65536 * 11 for group in key.split("-"))


def _status_code(text: str, m: re.Match[str]) -> bool:
    """Код из цифр после «код» (_TOKEN_PHRASE) — код ошибки или классификатора (_STATUS_WORD): слово такого кода между «код»
    и числом или прямо перед «код». Слово перед ним ищется в сорока знаках: поиск по всему тексту назад был бы квадратичным."""
    if _STATUS_WORD.search(text, m.end("word"), m.start("bare")):
        return True
    before = text[max(0, m.start() - 40):m.start()].split()
    if before and before[-1].lower() in _PREPOSITIONS:
        before.pop()
    return bool(before) and _STATUS_WORD.fullmatch(before[-1]) is not None


def detect_config(text: str) -> list[Span]:
    """В режиме .env каждое значение и текст комментария скрываются независимо от имени и вида значения."""
    if rust is not None:
        try:
            return [Span(start, end, EntityType.SECRET, name, searchable=searchable)
                    for start, end, searchable in rust.detect_config(text)]
        except ValueError as exc:
            raise DetectorError(f"Строка {exc.args[0]} не подходит для строгой очистки .env") from None
    spans: list[Span] = []
    offset = 0
    for number, line in enumerate(text.split("\n"), 1):
        match = _CONFIG_LINE.fullmatch(line.removesuffix("\r"))
        if match is None:
            raise DetectorError(f"Строка {number} не подходит для строгой очистки .env")
        for group in ("dq", "sq", "bare", "comment"):
            start, end = match.span(group)
            if start < end:
                # Короткие значения вроде «1» и «on» не становятся искомыми словами во всём чате.
                spans.append(Span(offset + start, offset + end, EntityType.SECRET, name,
                                  searchable=group != "comment" and len(line[start:end].strip()) >= 4))
        offset += len(line) + 1
    return spans


def _capture(m: re.Match[str]) -> tuple[int, int, bool]:
    for group in ("dq", "sq", "bare"):
        if group in m.re.groupindex and m.group(group) is not None:
            return *m.span(group), group == "bare"
    raise DetectorError("В правиле секрета нет значения")


def _candidates(text: str):
    """Границы из выражений с проверками назад, ссылками на группы и жадными повторами без возврата."""
    for m in _ADD_KEY.finditer(text):
        yield "add", _capture(m), m.span("key")
    for pattern in (_URL, _ORACLE):
        for m in pattern.finditer(text):
            yield "url", _capture(m), None
    for m in _XML.finditer(text):
        yield "xml", _capture(m), m.span("tag")
    for pattern, rule in (
        (_CLI, "command"), (_SECURE, "secure"), (_AUTH, "auth"), (_BEARER, "auth"),
        *((pattern, "command") for pattern in _COMMANDS), (_NET_USER, "net"),
    ):
        for m in pattern.finditer(text):
            yield rule, _capture(m), None
    for m in _DOCKER_AUTH.finditer(text):
        yield "docker", _capture(m), None
    for m in _PHRASE.finditer(text):
        if m["sep"] is None or _dictionary_word_after_words(m):
            yield "dash", _capture(m), (m.start(), m.start())
        else:
            yield "phrase", _capture(m), (m.start(), m.start("sep"))
    for m in _PROSE.finditer(text):
        yield "prose", _capture(m), None
    for m in _SPACE_KEY.finditer(text):
        yield "wifi" if m["wifi"] else "space", _capture(m), None
    for m in _TOKEN_PHRASE.finditer(text):
        yield "password" if m["password"] else "token", _capture(m), m.span("word")
    for m in _PIN.finditer(text):
        yield "pin", _capture(m), None


def _native_secrets(text: str) -> list[Span]:
    spans = [Span(start, end, EntityType.SECRET, name, validated=True) for start, end in rust.detect_keys(text)]
    spans.extend(rust.detect_secrets(
        text, _candidates(text), (_NOT_SECRET, _PROSE_WORDS, _CODE_OBJECTS),
        lambda start, end, searchable: Span(start, end, EntityType.SECRET, name, searchable=searchable),
        lambda start, end: _prose_word(text[start:end].rstrip(_TRAILING)),
    ))
    return spans + _library_spans(text, spans)


def detect(text: str, ctx: DetectContext) -> list[Span]:
    if rust is not None:
        return _native_secrets(text)
    spans = _private_keys(text) + _public_ssh_keys(text) + [
        Span(m.start(), m.end(), EntityType.SECRET, name, validated=True)
        for pattern in (_JWT, _TOKEN, _BITLOCKER)
        for m in pattern.finditer(text) if pattern is not _BITLOCKER or _bitlocker(m.group())
    ]
    parsed_until = 0
    for m in _KEY_NAME.finditer(text):
        key = m.group("key")
        # Пара внутри уже разобранного значения пропускается: её значение кончается там же, а без этого
        # «token=token=…» или «PWD=/PWD=/…» разбирали значение до конца строки от каждого ключа.
        # Цена — пара внутри отвергнутого значения («PWD=/x?token=…») не ищется.
        if m.start() < parsed_until or not _secret_key(key):
            continue
        if ("\n" in m.group("gap") or "\r" in m.group("gap")) and _next_field(text, m.end(), m.group("sep")):
            continue                           # поле пусто, на следующей строке — другое поле
        value = _VALUE_AT.match(text, m.end())
        if not value:
            continue
        parsed_until = value.end()
        if _copula(value):                     # «Пароль: это строка» — значение после связки, как после тире
            if span := _after_dash(value):
                spans.append(span)
            continue
        bounds = _value(value, minimum=2, code=_in_code(text, key, m.start(), value.end()))
        if bounds and not _not_a_value(key, text[bounds[0]:bounds[1]]):
            spans.append(Span(*bounds, EntityType.SECRET, name))
    for m in _ADD_KEY.finditer(text):
        bounds = _value(m, minimum=2) if _secret_key(m.group("key")) else None
        if bounds and not _not_a_value(m.group("key"), text[bounds[0]:bounds[1]]):
            spans.append(Span(*bounds, EntityType.SECRET, name))
    xml_names = set()
    for pattern in (_URL, _ORACLE):
        for m in pattern.finditer(text):
            # В URL конец пароля задаёт последний @ в реквизитах, включая пароль с точкой на конце.
            if not _TEMPLATE.match(m["bare"]):
                spans.append(Span(*m.span("bare"), EntityType.SECRET, name))
    for pattern in (_XML, _CLI, _SECURE, _AUTH, _BEARER, *_COMMANDS):
        for m in pattern.finditer(text):
            if pattern is _XML:
                xml_names.add(m.start("tag") + m["tag"].rfind(":") + 1)
            if pattern is _XML and not _secret_key(m.group("tag")):
                continue                       # тег — как ключ пары: <total_tokens>, <max_tokens> — счётчики
            bounds = _value(m, minimum=2 if pattern is _CLI or pattern in _COMMANDS else 3)
            if bounds and not (pattern in (_AUTH, _BEARER) and _WORDS.fullmatch(text, *bounds)):
                spans.append(Span(*bounds, EntityType.SECRET, name))
    for m in _NET_USER.finditer(text):
        if bounds := _net_user_password(m):
            spans.append(Span(*bounds, EntityType.SECRET, name))
    for m in _DOCKER_AUTH.finditer(text):
        if _docker_auth(m.group("dq")):
            spans.append(Span(*m.span("dq"), EntityType.SECRET, name))
    for m in _PHRASE.finditer(text):
        if m.start() in xml_names:
            continue  # Password Type=... is an XML attribute, not a password phrase.
        if m.group("sep") is None or _copula(m) or _dictionary_word_after_words(m):
            span = _after_dash(m)
        else:
            # «password = …» без слов перед «=» — тот же ключ присваивания, что видит _KEY_NAME.
            keyword = text[m.start():m.start("sep")]
            bounds = _value(m, code=keyword.lower() == "password" and _in_code(text, keyword, m.start(), m.end()))
            span = Span(*bounds, EntityType.SECRET, name) if bounds else None
        if span:
            spans.append(span)
    for m in _PROSE.finditer(text):
        bounds = _value(m)
        if bounds and _looks_like_password(text[bounds[0]:bounds[1]]) and not _HYPHENATED_WORD.fullmatch(text, *bounds):
            spans.append(Span(*bounds, EntityType.SECRET, name))
        elif bounds and _DIGIT_PASSWORD.fullmatch(text, *bounds):
            spans.append(Span(*bounds, EntityType.SECRET, name, searchable=False))
    for m in _SPACE_KEY.finditer(text):
        if bounds := _value(m):
            value = text[slice(*bounds)]
            if m["wifi"] and _DIGIT_PASSWORD.fullmatch(value):
                spans.append(Span(*bounds, EntityType.SECRET, name, searchable=False))
                continue
            if (_looks_like_password(value) and not value.startswith("(") and not any(c.isspace() for c in value)
                    and not _HYPHENATED_WORD.fullmatch(value) and not _code(text, *bounds)
                    and not (_IDENTIFIER.fullmatch(value) and not _key_groups(value))):
                spans.append(Span(*bounds, EntityType.SECRET, name))
    for m in _TOKEN_PHRASE.finditer(text):
        value = m.group("bare")
        # Код ошибки — не секрет; имя из слов — не токен, но после «пароль» это пароль из слов.
        if _status_code(text, m) if value.isdigit() else (
            m.group("password") is None and _IDENTIFIER.fullmatch(value) and not _key_groups(value)
        ):
            continue
        spans.append(Span(*m.span("bare"), EntityType.SECRET, name, searchable=_looks_like_password(value)))
    spans += [Span(*m.span("bare"), EntityType.SECRET, name, searchable=False) for m in _PIN.finditer(text)]
    return spans + _library_spans(text, spans)
