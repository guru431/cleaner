"""Слой 3: адреса, имена узлов, учётные записи, SID, LDAP-имена."""
from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache

from cleaner.core.detect.base import Builtin, DetectContext, load_builtin
from cleaner.core.entities import hostmap, macsid
from cleaner.core.entities.labels import SHAPE as _LABEL
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "infra"

# Адрес в регулярном выражении, правиле nginx, шаблоне grep пишут через «\.» («^10\.1\.2\.35$»), внутри строки JSON,
# Java, C# — через «\\.» (hostmap.dotted); все три разделителя одного вида.
_IPV4 = re.compile(r"(?<![^\W_])(?<!\.)\d{1,3}(\\{0,2}\.)\d{1,3}\1\d{1,3}\1\d{1,3}(?:/\d{1,2})?(?![^\W_]|\\{0,2}\.\d)")
_SPACED_IP = re.compile(r"(?<![\w.])\d{1,3}(?:[ \t]*+\.[ \t]*+\d{1,3}){3}(?!\w|\.\d)")
_HEX_IP = re.compile(r"(?<![\w.])0x[\da-f]{1,2}(?:\.0x[\da-f]{1,2}){3}(?!\w|\.\w)", re.IGNORECASE)
_DWORD_IP = re.compile(r"\b(?:ipv4|ip|адрес)(?:[ \t]*+[:=][ \t]*+|[ \t]++)(?P<ip>\d{8,10})(?!\w|\.\d)", re.IGNORECASE)
# Адрес не начинается внутри другой записи через двоеточие, но может стоять сразу за подписью
# («Source:f54a:…», «IPv6:2a00:…»): за словом, которое не может быть группой адреса, — с буквой
# не из 0-9a-f или длиннее четырёх знаков. Подпись во фрагмент не входит. Последние 32 бита бывают записаны адресом IPv4
# («::ffff:10.20.30.40», NAT64 «64:ff9b::10.1.2.3») — адрес целиком, а не «::ffff:10» и число за ним.
_IPV6 = re.compile(
    r"(?<![\w:.])(?:(?=\w*[^\W\dA-Fa-f])\w+:|\w{5,}:)?"
    r"(?P<addr>(?:[0-9A-Fa-f]{0,4}:){2,6}\d{1,3}(?:\.\d{1,3}){3}(?![\w.])"
    r"|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:]))"
)
# Слово перед числом, по которому видно, что это номер версии; «ver» внутри «server» не считается.
_VERSION_BEFORE = re.compile(
    r"(?<![^\W\d_])(?:version|верси[яию]|ver\.?|build|сборка|release|v)\s*[:=]?\s*$", re.IGNORECASE
)
_MAC_KEEP = frozenset({"ffffffffffff", "000000000000"})

# Длина схемы ограничена: без предела цепочка «a.b.a.b…» без «://» даёт квадратичный перебор.
_URL_HOST = re.compile(
    r"""\b[a-z][a-z0-9+.-]{0,31}://(?:[^\s/?#"'<>]+@)?(?P<host>[^\s/:?#"'<>\[\]@]+)""", re.IGNORECASE
)
_SHORT_HOST = re.compile(r"(?<![\w.-])(?P<host>printserver|(?:cp|srv|dc|db|fs|nas)-\d{2,3})(?![\w-]|\.\w)", re.IGNORECASE)
# Двоеточие перед «\\» — это «C:\\Users» из журнала JSON, а не сетевой путь; путь из JSON — «\\\\host». Имя узла не
# начинается с точки, и за ним — ресурс, а не точка выражения: «\\bportal\\.contoso» и «.*\\.corp\\.» — выражение в строке
# JSON (_ESCAPED), а не узлы «bportal» и «.corp».
_UNC_HOST = re.compile(r"(?<![\\\w:])\\\\(?:\\\\)?(?P<host>\w[\w.-]*)(?=\\(?!\\?\.))")
_HOST_PREFIX = re.compile(r"[\w.-]*")     # имя узла без знаков за ним: «», «”», «**», «}», «…»
# Буква диска после ключа — не узел («dir /s C:\Temp»). Узел бывает в кавычках, через двоеточие («-ComputerName:PC07») и
# списком через запятую («-ComputerName SRV01,SRV02», «'SRV01', 'SRV02'»): фрагмент — каждый узел. Пробел после запятой —
# только перед кавычкой: «-ComputerName WS-0142, затем …» — продолжение текста, а не узел.
_HOST_ITEM = r"[\"']?(?![a-z]:)[\w.-]+[\"']?"
_HOST_LIST = rf"(?P<hosts>{_HOST_ITEM}(?:,(?:[ \t]*(?=[\"']))?{_HOST_ITEM})*)"
_LIST_HOST = re.compile(r"[\w.-]+")
_PARAM_HOST = re.compile(rf"(?<![\w-])(?:-ComputerName|-Server|-cn)(?::|[ \t]+){_HOST_LIST}", re.IGNORECASE)
# «/S имя» — компьютер только у команд, которые принимают его этим ключом, и в той же команде: у dir,
# xcopy, findstr, del, robocopy, reg «/S» — подкаталоги («dir /s logs»), у shutdown — выключение.
# Аргументов до ключа не больше тридцати: иначе цепочка «schtasks schtasks …» без ключа давала бы
# квадратичный перебор.
_REMOTE_SWITCH = re.compile(
    r"(?<![\w-])(?:schtasks|systeminfo|tasklist|taskkill|gpresult|getmac|driverquery|eventcreate|openfiles"
    rf"|waitfor|setx|takeown)(?:\.exe)?(?:[ \t]+[^\s|&;]+){{0,30}}?[ \t]+/S[ \t]+{_HOST_LIST}",
    re.IGNORECASE,
)
# Узел без ресурса и без точек — только там, где команда или поле требуют узел: «psexec \\srv01 cmd» (и список
# «\\srv01,srv02»), «net view \\srv01», «sc \\srv01 query», «shutdown /r /m \\srv01», «mstsc /v:srv01:3389». Вне этих команд
# «\\слово» — экранирование в строке (регулярное выражение, LaTeX), а не узел. Аргументов до узла не больше тридцати, как у
# _REMOTE_SWITCH.
_COMMAND_UNC = re.compile(
    r"(?<![\w-])(?:psexec(?:64)?(?:\.exe)?|sc(?:\.exe)?|shutdown(?:\.exe)?|net(?:\.exe)?[ \t]+view)"
    r"(?:[ \t]+[^\s|&;]+){0,30}?[ \t]+\\\\(?P<hosts>\w[\w.-]*(?:,\w[\w.-]*)*)(?![\w\\])",
    re.IGNORECASE,
)
_RDP_HOST = re.compile(
    r"(?<![\w-])mstsc(?:\.exe)?(?:[ \t]+[^\s|&;]+){0,30}?[ \t]+/v:[\"']?(?P<host>\w[\w.-]*)", re.IGNORECASE
)
# Поле узла строки syslog (RFC 3164 и метка времени ISO 8601 rsyslog): «Nov  9 10:01:02 srv01 sshd[812]:». Журналы
# приложений на том же месте пишут уровень («2026-11-09T10:01:02Z INFO main.py: started») — это не узел.
_LOG_LEVEL = (
    r"(?:info|warn|warning|error|err|debug|trace|fatal|notice|critical|crit|alert|emerg|severe|fine)(?![\w.-])"
)
_SYSLOG_HOST = re.compile(
    r"(?<![\w:])(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2} \d\d:\d\d:\d\d"
    r"|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
    rf" (?!(?i:{_LOG_LEVEL}))(?P<host>[\w.-]+) [\w./-]+(?:\[\d+\])?:"
)
_MACHINE = re.compile(r"(?<![\w.$-])(?P<host>(?=[A-Za-z_-]*\d)[A-Za-z0-9][A-Za-z0-9_-]{1,14})\$(?![\w$])")
# Начало имени. Имя начинается и после точки за знаком, который не часть имени («*.contoso.ru» сертификата и DNS,
# «domain=.contoso.ru» cookie, «no_proxy=.contoso.ru,.corp.local», «${env}.contoso.ru»), но не после «/» и «\» с точкой —
# это файл на точку в пути («~/.env.local», «C:\Users\ivanov\.local»); и после «@» без имени входа перед ним («все
# адреса @contoso.ru»): адрес e-mail целиком — дело слоя 1. Ведущие «.», «*.», «@» во фрагмент не входят.
_START = r"(?<![\w$-])(?<![\w\\/-]\.)(?<![\w.+-]@)"
_DOTTED = re.compile(rf"{_START}(?:\w(?:[\w-]{{0,61}}\w)?\.)+[^\W\d_][\w-]{{1,62}}(?![\w-]|\.\w)")
_PAREN_ADDRESS = re.compile(r"[ \t]+\(([0-9a-fA-F:.]{2,45})\)")
# Файл на точку — не имя, хотя его части похожи на имя: «.env.local», «.env.dev», «.zshrc.local», «.tmux.conf.local».
# Первая часть — имя такого файла (_dotfile), а за ней одна часть или настройки «…local».
_DOTFILE = re.compile(r"\w*env|\w{3,}rc|\w*config|\w*profile|aliases|tmux", re.IGNORECASE)
# Имя в регулярном выражении, шаблоне grep, настройке nginx — части через «\.», бывает и вперемешку с точками
# («^www\.contoso\.ru$»); внутри строки JSON, Java, C# то же выражение пишут через «\\.» («"^www\\.contoso\\.ru$"»,
# hostmap.dotted). Цепочка начинается и после «\.» или точки за знаком выражения («.*\.contoso\.ru»,
# «(.+)\.contoso\.ru»), но не после «\»: в «C:\Users\ivanov\.local» «\» — разделитель пути, а «.local» — папка профиля, и
# в JSON («C:\\Users\\ivanov\\.local») так же. Берутся только цепочки с «\.» или «\\.»: остальные — дело _DOTTED.
_ESCAPED_CHAIN = r"(?:\w(?:[\w-]{0,61}\w)?\\{0,2}\.)+[^\W\d_][\w-]{1,62}(?![\w-]|\\{0,2}\.\w)"
_ESCAPED = re.compile(rf"(?<![\w$\\-])(?<![\w-]\.)(?<![\w-]\\\.)(?<![\w-]\\\\\.){_ESCAPED_CHAIN}")
# Имя между границами слова выражения («\bcontoso\.ru\b», в строке — «\\bcontoso\\.ru\\b»): «b» — не часть имени.
# Только парой: «\bob\.local» в «C:\Users\bob\.local» — путь.
_BOUNDED = re.compile(rf"(?<=\\b)(?<!\\\\\\b){_ESCAPED_CHAIN}(?=\\{{1,2}}b(?!\w))")
# Имя, часть которого — метка: части, которой пользователь дал другой тип, выдана метка (<TERM_1>.domain-1.example,
# host-1.<ORG_1>). Рядом с ней может стоять настоящее имя: «<TERM_1>.fabrikam.ru», «srv-db02.<TERM_1>.domain-1.example»,
# и через «\.» тоже.
_PART = rf"(?:[\w-]+|{_LABEL.pattern})"
_LABELLED = re.compile(rf"{_START}(?:{_PART}\\{{0,2}}\.)*(?:{_LABEL.pattern})(?:\\{{0,2}}\.{_PART})*")
_LABEL_BEFORE = re.compile(rf"(?:{_LABEL.pattern})\\{{0,2}}\.$")
_NAME_PART = re.compile(r"[^.\\]+")         # часть имени через «.», «\.» или «\\.» — и метка

# Перед доменом может стоять двоеточие ключа команды («/user:CONTOSO\ivanov»); обратная косая
# бывает удвоена (журналы JSON). Имя входа может быть и кириллицей («CORP\иванов»). Косая после входа —
# продолжение пути, а не учётная запись; в строке JSON (косая удвоена) путь — снова «\\», а одна косая —
# экранирование: «CONTOSO\\ivanov\r\n» — вывод команды, который Codex отдаёт строкой JSON (приёмка 5В).
# В адресе и журнале веб-сервера косая записана «%5C» («user=CONTOSO%5Civanov»); «%5C» после входа — путь.
_DOMAIN_LOGIN = re.compile(
    r"(?<![\w\\./-])(?P<dom>[A-Za-z][A-Za-z0-9-]{1,14})"
    r"(?:\\(?P<login>\w[\w.$-]{0,63})(?![\w\\])|\\\\(?P<jlogin>\w[\w.$-]{0,63})(?!\w|\\\\)"
    r"|%5[Cc](?P<ulogin>\w[\w.$-]{0,63})(?![\w\\]|%5[Cc]))"
)
# Корни реестра в коротком виде («reg query HKLM\Software /s») — не домены, а раздел за ними — не вход.
# Длинные («HKEY_LOCAL_MACHINE\…») шаблон домена не берёт: в нём нет «_».
_REGISTRY_HIVES = frozenset({"hklm", "hkcu", "hkcr", "hku", "hkcc"})
_FILE_EXT = re.compile(
    r"\.(?:txt|log|docx?|xlsx?|pptx?|pdf|exe|dll|ps1|psm1|bat|cmd|ini|cfg|conf|xml|json|ya?ml|csv|zip|7z|rar"
    r"|bak|tmp|sys|dat|msi|png|jpe?g|gif|lnk|reg|evtx?|py|sh|sql|db|mdb|pst|ost|html?)$",
    re.IGNORECASE,
)
# Имя профиля из двух-трёх слов с пробелами берётся целиком, если за ним идёт разделитель пути,
# кавычка, знак препинания перед пробелом или концом текста либо конец строки; иначе — до пробела,
# а знак препинания и кавычка в конце отрезаются. Дефис и апостроф между буквами — внутри слова
# («Petrov-Vodkin», «O'Brien», «Il'ya»), апостроф перед буквой закрывающей кавычкой не считается.
# Диск в записи Git Bash и MSYS — «/c/Users/», WSL — «/mnt/c/Users/», Cygwin — «/cygdrive/c/Users/».
_PROFILE = re.compile(
    r"(?:\b[a-z]:\\{1,2}Users\\{1,2}|(?<![\w.\\])\\{1,2}Users\\{1,2}|(?<![\w.])/home/|(?<![\w.])/Users/"
    r"|(?<![\w.])(?:/mnt|/cygdrive)?/[a-z]/Users/)"
    r"(?:(?P<spaced>[^\W\d_]+(?:[-'’][^\W\d_]+)*(?: [^\W\d_]+(?:[-'’][^\W\d_]+)*){1,2})"
    r"(?=[\\/\"`]|['’](?![^\W\d_])|[.,;:!?)]+(?:\s|$)|[ \t]*(?:\r?\n|$))"
    r"|(?P<login>[^\\/\s:*?\"<>|]+))",
    re.IGNORECASE,
)
_TRAILING = ".,;:!?)'’"
# Логин-заглушка в примере пути («/Users/name/», «C:\Users\username\» в описаниях инструментов агентов) — не учётная запись.
_PROFILE_PLACEHOLDERS = frozenset(
    {"name", "username", "user", "yourname", "your_name", "you", "login", "имя", "логин", "пользователь"}
)
# Личный сайт OneDrive: «https://romashka-my.sharepoint.com/personal/ivanov_romashka_onmicrosoft_com/…» и путь от корня
# сайта «/personal/ivanov_romashka_onmicrosoft_com/Documents». Сегмент — учётная запись ivanov@romashka.onmicrosoft.com,
# в которой SharePoint заменил «@» и «.» на «_» (_onedrive).
_ONEDRIVE = re.compile(r"(?<![\w-])personal/(?P<login>[\w-]{1,253})(?![\w-])", re.IGNORECASE)
_SID = re.compile(r"(?<![\w-])S-1-5-21-\d+-\d+-\d+(?:-\d+)?(?![\w-])")
# Число компонентов ограничено: без предела цепочка «CN=a,CN=a,…» без DC даёт квадратичный перебор. Знак значения
# бывает экранирован (RFC 4514): «CN=Ivanov\, Ivan» — фамилия и имя, в строке JSON — «\\,». Значение берётся без отката
# («++»): иначе разбиения цепочки обратных косых перебирались бы.
_DN = re.compile(
    r"(?<![\w=])(?:(?:CN|OU|O|L|ST|C)=(?:\\{1,2}[^\r\n]|[^\\,;\r\n\"<>=])++,\s*){1,16}DC=[\w-]+(?:,\s*DC=[\w-]+){0,8}"
    r"|(?<![\w=])DC=[\w-]+(?:,\s*DC=[\w-]+){1,8}",
    re.IGNORECASE,
)


def _native_addresses(text: str) -> Iterator[Span]:
    ipv4 = []
    if " ." in text or ". " in text or "\t" in text:
        ipv4.extend((m.start(), m.span()) for m in _SPACED_IP.finditer(text) if " " in m[0] or "\t" in m[0])
    ipv4.extend((m.start(), m.span()) for m in _HEX_IP.finditer(text))
    ipv4.extend((m.start(), m.span("ip")) for m in _DWORD_IP.finditer(text))
    ipv4.extend((m.start(), m.span()) for m in _IPV4.finditer(text))
    ipv6 = [m.span("addr") for m in _IPV6.finditer(text)]
    if "mac" in text.lower():
        macs = [m.span("plain" if m["plain"] else "compact" if m["compact"] else 0)
                for m in macsid.MAC_FIELD.finditer(text)]
    else:
        macs = [m.span() for m in macsid.MAC_SEPARATED.finditer(text)]
    if ipv4 or ipv6 or macs:
        for start, end, kind, validated in rust.detect_addresses(text, ipv4, ipv6, macs):
            yield Span(start, end, EntityType(kind), name, validated=validated)


def _mac(text: str) -> Iterator[Span]:
    allow_plain = "mac" in text.lower()
    pattern = macsid.MAC_FIELD if allow_plain else macsid.MAC_SEPARATED
    for m in pattern.finditer(text):
        part = 0
        if allow_plain:
            part = "plain" if m.group("plain") is not None else "compact" if m.group("compact") is not None else 0
        if macsid.mac_key(m.group(part)) not in _MAC_KEEP:
            yield Span(m.start(part), m.end(part), EntityType.MAC, name, validated=True)


@lru_cache(maxsize=16)
def _longest(listed: frozenset[str]) -> int:
    return max(map(len, listed), default=0)


@lru_cache(maxsize=16)
def _native_domains(builtin: Builtin):
    return rust.DomainRules(builtin.well_known_domains, builtin.generic_labels, builtin.ambiguous_suffixes,
                            builtin.tenant_suffixes)


def tenant_suffix(value: str) -> int:
    """Число частей суффикса арендатора у имени под общеизвестным доменом (_tenant; 0 — имя не арендатора). У такого
    имени подменяются только части слева от суффикса, а сам он остаётся открытым (resolve.name_parts): облачный домен
    вендора — не сущность, и его служебные имена в других текстах чата не скрываются."""
    builtin = load_builtin()
    return _native_domains(builtin).tenant_suffix(value, hostmap.private_suffix)


def well_known(value: str, ctx: DetectContext) -> bool:
    """Общеизвестное имя или имя из списка «никогда не скрывать», включая поддомены. Ресурс организации под
    общеизвестным доменом — с меткой арендатора (_tenant) — общеизвестным не считается, если его нет в списке «никогда не
    скрывать». Суффиксы сверяются справа и не длиннее самого длинного значения списков: цепочка из тысяч частей
    («abc.def.…») иначе проверялась бы квадратичное время. «\\.» и «\\\\.» — точка."""
    never = ctx.settings.never
    return _native_domains(ctx.builtin).well_known(value, never, _longest(never), hostmap.private_suffix)


def _name_type(value: str) -> EntityType:
    left, registrable = hostmap.split_name(value)
    return EntityType.DOMAIN if registrable and not left else EntityType.HOST


def _named(m: re.Match) -> Iterator[tuple[int, str]]:
    """Позиции и записи узлов совпадения: один узел или каждый узел списка (_HOST_LIST)."""
    if m.re.groupindex.get("hosts") is None:
        yield m.start("host"), m.group("host")
        return
    for host in _LIST_HOST.finditer(m.group("hosts")):
        yield m.start("hosts") + host.start(), host.group()


def _native_hosts(text: str, ctx: DetectContext) -> Iterator[Span]:
    captures = [(start, start + len(host), "named")
                for pattern in (_URL_HOST, _UNC_HOST, _PARAM_HOST, _REMOTE_SWITCH, _COMMAND_UNC, _RDP_HOST,
                                _SYSLOG_HOST, _SHORT_HOST)
                for m in pattern.finditer(text) for start, host in _named(m)]
    captures.extend((*m.span("host"), "machine") for m in _MACHINE.finditer(text))
    captures.extend((*m.span(), "plain") for m in _DOTTED.finditer(text))
    if "\\." in text:
        captures.extend((*m.span(), "escaped") for pattern in (_ESCAPED, _BOUNDED) for m in pattern.finditer(text))
    captures.extend((*m.span(), "labelled") for m in _LABELLED.finditer(text))
    if captures:
        known = _native_domains(ctx.builtin)
        never = ctx.settings.never
        matches = known.detect_hosts(text, captures, (ctx.issued_domains, ctx.issued_names), (never, _longest(never)),
                                     hostmap.private_suffix, hostmap.has_known_suffix)
        for start, end, host in matches:
            kind = EntityType.HOST if host else _name_type(hostmap.dotted(text[start:end]))
            yield Span(start, end, kind, name)


def _hosts(text: str, ctx: DetectContext) -> Iterator[Span]:
    yield from _native_hosts(text, ctx)
    return


def _accounts(text: str, ctx: DetectContext) -> Iterator[Span]:
    builtin = ctx.builtin.builtin_accounts
    known_domains = {form.lower() for form, type_ in ctx.known if type_ is EntityType.DOMAIN}
    for entry in ctx.settings.always:
        if entry.type is EntityType.DOMAIN:
            known_domains.update(form.lower() for form in (entry.value, *entry.aliases))
    logins = [(m.span("dom"), m.span("login" if m["login"] else "jlogin" if m["jlogin"] else "ulogin"))
              for m in _DOMAIN_LOGIN.finditer(text)]
    profiles = [m.span("spaced" if m["spaced"] else "login") for m in _PROFILE.finditer(text)]
    if logins or profiles:
        for start, end, kind, validated in rust.detect_accounts(
            text, logins, profiles, known_domains, builtin, _PROFILE_PLACEHOLDERS,
        ):
            yield Span(start, end, EntityType(kind), name, validated=validated)
    for m in _ONEDRIVE.finditer(text):
        # Учётная запись — имя входа и домен с известным суффиксом через «_» (не меньше трёх частей): папка
        # «personal/notes» или «personal/my_notes» — не она.
        login = m.group("login")
        if login.count("_") >= 2 and hostmap.has_known_suffix(login.replace("_", ".")):
            yield Span(m.start("login"), m.end("login"), EntityType.ACCOUNT, name)


def detect(text: str, ctx: DetectContext) -> list[Span]:
    addresses = _native_addresses(text)
    spans = [*addresses, *_hosts(text, ctx), *_accounts(text, ctx)]
    spans += [Span(m.start(), m.end(), EntityType.SID, name, validated=True) for m in _SID.finditer(text)]
    spans += [Span(m.start(), m.end(), EntityType.DN, name) for m in _DN.finditer(text)]
    return spans
