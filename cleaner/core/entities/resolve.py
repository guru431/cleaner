"""Сопоставление фрагментов с сущностями чата и выдача замен."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from functools import partial
from uuid import uuid4

from cleaner.core.detect import infra, orgs
from cleaner.core.detect.merge import NAME_WORDS, MergedSpan
from cleaner.core.entities import hostmap, labels, macsid, names, netmap, ops
from cleaner.core.match import has_invisible, normalize
from cleaner.core.types import STRICTNESS, ChatState, Entity, EntityType, Settings, Surrogate
from cleaner.native import rust

T = EntityType
_DIGIT_TYPES = frozenset({T.INN, T.SNILS, T.OGRN, T.KPP, T.OMS, T.CARD, T.PASSPORT})
# Записи адресов в тексте: IPv4 с длиной префикса и без (и через «\.»), IPv6. Как в слое 3 и при восстановлении, адрес
# может стоять сразу за подписью («Source:2001:db8:1::1», «Source:203.0.113.1»); подпись в запись не входит.
_ADDRESS_TOKEN = re.compile(
    r"(?<![\w.])\d{1,3}(\\{0,2}\.)\d{1,3}\1\d{1,3}\1\d{1,3}(?:/\d{1,2})?(?!\w|\\{0,2}\.\d)"
    r"|(?<![\w:.])(?:(?=\w*[^\W\dA-Fa-f])\w+:|\w{5,}:)?"
    r"(?P<v6>(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w:])"
)
# Записи MAC в тексте — как их находит восстановление.
_LEGAL_FORMS = frozenset(
    {"ооо", "зао", "оао", "пао", "ао", "ип", "нко", "гуп", "муп", "фгуп", "llc", "inc", "ltd", "gmbh", "corp", "co"}
)
_NAME = re.compile(r"[\w-]+(?:\.[\w-]+)*")
# Подмена имени в тексте. Номера длиннее двадцати цифр счётчик не выдаст, и дальше цепочка цифр не берётся: все её
# начала собирались бы квадратичное время.
_ISSUED_NAME = re.compile(r"(host|sub|domain)-([0-9]{1,20})")
_ENCODED_MAIL = re.compile(r"%40|%2b")      # в адресе, приведённом к нижнему регистру
_TENANT_SEARCHED = 5        # знаков в метке арендатора, с которых она искома без цифр и дефиса (Resolver._part)


@dataclass(frozen=True)
class ResolvedSpan:
    start: int
    end: int
    entity_id: str
    surrogate: str
    sources: tuple[str, ...]
    validated: bool = False             # MergedSpan.validated
    # Типы автоматических находок, скрытых в фрагменте под меткой другого типа (телефон внутри пароля или выделения):
    # их политика «блокировать» блокирует выдачу и так (pipeline._held, FR-4.2).
    held: tuple[EntityType, ...] = ()


def canonical_key(type_: EntityType, value: str) -> str:
    """Ключ, по которому разные написания одного значения сводятся к одной сущности."""
    if rust is not None:
        return rust.org_key(value) if type_ is T.ORG else rust.canonical(type_, value)
    if type_ is T.EMAIL:
        # «%40» и «%2B» в ссылке и журнале веб-сервера — «@» и «+» (слой 1): «ivanov%40contoso.ru» — тот же ящик.
        return _ENCODED_MAIL.sub(lambda m: "@" if m.group() == "%40" else "+", value.lower())
    if type_ is T.PHONE:
        # «8 …» и десять цифр без кода страны («903 111-22-33») — российский номер, как «+7 …» (у поиска по цифрам —
        # последние десять, match.digit_keys). Номер с «+» и другим кодом страны остаётся своими цифрами.
        digits = re.sub(r"\D", "", value)
        if len(digits) == 11 and digits[0] == "8" and not value.lstrip().startswith("+"):
            return "7" + digits[1:]
        return "7" + digits if len(digits) == 10 and not value.lstrip().startswith("+") else digits
    if type_ is T.PASSPORT:
        return re.sub(r"[^\w]|_|серия|номер", "", value, flags=re.IGNORECASE).upper().translate(str.maketrans("ABEKMHOPCTXY", "АВЕКМНОРСТХУ"))
    if type_ in _DIGIT_TYPES:
        return re.sub(r"\D", "", value)
    if type_ is T.BANK_ACCOUNT:
        return re.sub(r"[^0-9A-Za-z]", "", value).upper()
    if type_ is T.ACCOUNT:
        return value.rsplit("\\", 1)[-1].lower()
    if type_ in (T.SECRET, T.DN):
        return value
    if type_ is T.MAC:
        return macsid.mac_key(value)
    if type_ is T.ORG:
        prefix = orgs.LEGAL_PREFIX.match(value)
        if prefix:
            return normalize(value[prefix.end():].strip("\"'«»“”„\\")).strip()
        words = re.sub(r"[\"'«»“”„.]", " ", normalize(value)).split()
        return " ".join(w for w in words if w not in _LEGAL_FORMS) or " ".join(words)
    if type_ is T.ADDRESS:
        return " ".join(re.sub(r"[^\w\s]", " ", normalize(value)).split())
    return normalize(value)


def _legacy(type_: EntityType, key: str) -> str | None:
    """Ключ, которым то же значение записано в чатах до 09.11.2026: у телефона из десяти цифр без кода страны ключ был без
    «7». Сохранённые ключи не переписываются — новый ключ сравнивается и с прежним."""
    return key[1:] if type_ is T.PHONE and len(key) == 11 and key[0] == "7" else None


def _ip_text(value: str) -> str:
    if rust is not None:
        address = rust.ip_text(value, True, netmap.MAPPED_DOTTED)
        if address is None:
            raise ValueError("invalid IP address")
        return address
    ip, prefix = netmap.parse(value)
    if prefix is None:
        return str(ip)
    if not 0 <= prefix <= ip.max_prefixlen:
        raise ValueError(value)         # «10.0.0.0/40» — не сеть: перестановка споткнулась бы о длину
    return f"{ip}/{prefix}"


def validate_structured_aliases(type_: EntityType | None, value: str, aliases: tuple[str, ...]) -> None:
    if not aliases:
        return
    forms = (value, *aliases)
    if rust is not None:
        valid = rust.valid_aliases(type_ or "", forms)
    elif type_ is T.IP:
        try:
            addresses = [netmap.parse(_ip_text(form)) for form in forms]
            valid = len({(ip.version, prefix) for ip, prefix in addresses}) == 1
        except ValueError:
            valid = False
    elif type_ is T.MAC:
        valid = all(macsid.MAC.fullmatch(form) for form in forms)
    elif type_ is T.SID:
        valid = all((match := macsid.SID.fullmatch(form.upper())) and not match.group(2) for form in forms)
    else:
        return
    if not valid:
        raise ValueError("Варианты должны иметь тот же формат. Для IP нужна та же версия и длина префикса, для SID — префикс без RID.")


def name_parts(value: str, precedes: bool, ruled: Iterable[str] = ()) -> tuple[list[str], str]:
    """Части имени через точку слева от домена и домен (5.10): в части имени перед заменой и в части без точки домена нет.
    По ним выдаёт подмены _name, и по ним же конвейер судит о типах частей адреса (pipeline._types). У имени арендатора
    (infra.tenant_suffix: «romashka-sql.database.windows.net») домена тоже нет: части — слева от суффикса арендатора, а
    сам суффикс остаётся в подмене как есть. ruled — значения правил пользователя «скрывать» типа HOST или DOMAIN
    (name_rules): правило на суффиксе арендатора или его целых частях («windows.net», «database.windows.net») велит
    скрыть и суффикс, и имя делится как обычное (hostmap.parts) — иначе значение правила здесь оставалось бы открытым."""
    if precedes or "." not in value:
        return value.split("."), ""
    kept = infra.tenant_suffix(value)
    if kept and ruled:
        suffix = "." + ".".join(value.lower().split(".")[-kept:]) + "."
        if any(f".{rule}." in suffix for rule in ruled):
            kept = 0
    return (value.split(".")[:-kept], "") if kept else hostmap.parts(value)


def name_rules(rules: Iterable[tuple[str, EntityType | None]]) -> frozenset[str]:
    """Значения правил «скрывать» типа HOST и DOMAIN — через точку и в нижнем регистре (name_parts)."""
    return frozenset(hostmap.dotted(value).lower() for value, type_ in rules if type_ in (T.HOST, T.DOMAIN))


def _fake_forms(fake: str) -> set[str]:
    """Записи подмены адреса, которые найдёт восстановление: она сама и у сети — её адрес без длины префикса (_ip)."""
    return {fake, fake.split("/")[0]}


def entity_key(type_: EntityType, value: str, *, written: bool = False) -> str:
    if rust is not None:
        return rust.entity_key(type_, value, written, netmap.MAPPED_DOTTED)
    if type_ in (T.HOST, T.DOMAIN) and _NAME.fullmatch(hostmap.dotted(value)):
        name = hostmap.dotted(value)
        return name if written else name.lower()
    if written and type_ is T.MAC and len(macsid.mac_key(value)) == 12:
        return f"written:{value}"
    if written and type_ not in (T.IP, T.SID):
        return value
    if type_ is T.SID and (match := macsid.SID.fullmatch(value.upper())):
        return match.group(1)
    if type_ is T.IP:
        try:
            address = _ip_text(value)
            return value if written and hostmap.dotted(value) != address else address
        except ValueError:
            pass
    return value if written else canonical_key(type_, value)


class Resolver:
    """Один проход по тексту: находит или создаёт сущности и выдаёт им замены."""

    def __init__(self, state: ChatState, settings: Settings, text: str, generic_labels: frozenset[str], *,
                 reserve_text_labels: bool = True):
        self.state = state
        self.settings = settings
        self.text = text
        self.text_lower = text.lower() if rust is None else ""
        self.generic = generic_labels
        self.index = {kind: {} for kind in T}
        for entity in state.entities.values() if rust is None else ():
            self.index[entity.type][entity.key] = entity
        self._detached = set()
        # Режим написаний (чат шлюза, спецификация 2026-10-28, раздел 11): ключ сущности — точное написание, без сведения
        # регистра, формата и вариантов словаря; восстановление каждой замены возвращает строку, как она была в тексте.
        self.written = state.written
        # До 15.10.2026 нормализация оставляла невидимые знаки (мягкий перенос, пробел нулевой ширины, ударение), и
        # ключ сущности из такого значения хранится с ними, а у адреса — с пробелом на их месте. Сегодняшний ключ того
        # же значения другой, и сущность получила бы новую метку. Поэтому её написание с невидимыми знаками ведёт к
        # ней и по сегодняшнему ключу: так находится и сущность, в которую значение влито объединением, — написания
        # влитой переходят к ней. Ключ, уже занятый другой сущностью, остаётся за той.
        # Так же — адрес с «%40» (до 09.11.2026 его ключ был с «%40», canonical_key): ключи сохранённых чатов не
        # переписываются, сравнение идёт по сегодняшнему ключу написаний. Телефон находит _legacy.
        for entity in () if self.written or rust is not None else state.entities.values():
            encoded = entity.type is T.EMAIL
            for form in entity.forms:
                if has_invisible(form) or (encoded and "%" in form):
                    self.index[entity.type].setdefault(canonical_key(entity.type, form), entity)
        self.alias: dict[tuple[EntityType, str], str] = {}
        for entry in () if self.written else settings.always:
            try:
                validate_structured_aliases(entry.type, entry.value, entry.aliases)
            except ValueError:
                continue   # сохранённые старые несовместимые варианты всё ещё распознаются по отдельности
            key = self._dictionary_key(entry.type, entry.value)
            for form in (entry.value, *entry.aliases):
                self.alias[(entry.type, self._dictionary_key(entry.type, form))] = key
            lead = self._lead(entry.type, entry.value) if entry.aliases and entry.type in (T.HOST, T.DOMAIN) else None
            for form in entry.aliases if lead else ():
                # Варианты одной записи — одна замена (5.4): у имени с точками её задаёт первая часть,
                # поэтому первая часть каждого варианта ведёт к ключу первой части значения. Домен
                # варианта остаётся своим: «dc01.contoso.local» не делает contoso.local тем же, что contoso.ru.
                other = self._lead(entry.type, form)
                if other and other[0] is lead[0]:
                    self.alias[(other[0], entity_key(*other))] = entity_key(*lead)
        self.open_values = ops.open_values(state, settings)
        # Правила, которые дают части имени узла свой тип. Правило HOST или DOMAIN часть подменяет как обычно.
        self.manual = {
            normalize(r.value): r.type for r in state.rules
            if r.action == "mask" and r.type is not None and r.type not in (T.HOST, T.DOMAIN)
        }
        self.name_rules = name_rules((r.value, r.type) for r in state.rules if r.action == "mask")
        self.real_ips: set[str] = set()
        self._text_addresses: set[str] | None = None
        self._open_addresses: set[str] | None = None
        self._sids: set[str] | None = None
        self._macs: set[str] | None = None          # ключи открытых MAC и MAC текста (_mac_taken)
        self._text_names: set[str] | None = None
        self._text_labels: set[str] | frozenset[str] | None = None if reserve_text_labels and "_" in text else frozenset()
        self._searched: set[str] | None = None      # написания сущностей чата — при первом слиянии находок (_remember)
        self._spellings: dict[str, list[Entity]] | None = None      # написания людей — при первом новом имени (_spelled)
        self._name_keys: dict[str, dict[str, Entity]] | None = None     # части имён людей — так же (_fitting)
        self._runs: dict[str, bool] = {}            # сущности людей: слияние ли это находок длиннее имени (_run)

    _dictionary_key = staticmethod(entity_key)

    def run(self, text: str, spans: list[MergedSpan], people: dict[str, str] | None = None) -> list[ResolvedSpan]:
        if rust is not None:
            return self._run_native(text, spans, people)
        for span in spans:
            if span.type is T.IP:
                try:
                    self.real_ips.add(_ip_text(text[span.start:span.end]))
                except ValueError:
                    pass
        return [
            self._resolve(span, text[span.start:span.end] if span.value is None else span.value, people) for span in spans
        ]

    @staticmethod
    def _row(e: Entity):
        return (e.id, e.type, e.number, e.key, e.restore_value, e.origin, e.forms, list(e.parts.items()), e.words,
                e.restore_rank)

    def _run_native(self, text: str, spans: list[MergedSpan], people: dict[str, str] | None) -> list[ResolvedSpan]:
        if not spans:
            return []
        state = self.state
        # A plain written turn only needs records for the exact keys it touches.
        # Aliases, secondary spellings and MAC allocation require whole-table lookups.
        original = None
        if self.written and not people and not state.key_alias and not any(s.forms or s.type is T.MAC for s in spans):
            original = dict(index={(e.type, e.key): e for e in state.entities.values()}, entities=state.entities,
                            issued=state.issued, surrogates=state.surrogates)
            rows, issued, replacements = [], {}, {}
        else:
            rows = [self._row(e) for e in state.entities.values()]
            issued, replacements = state.issued, state.surrogates
        snapshot = (rows, state.key_alias, issued, replacements, state.counters, state.net6,
                    state.reserved_names, state.foreign_labels)
        strict = {t: STRICTNESS.get(policy, 0) for t, policy in self.settings.policies.items()}
        reserved = {labels.bare_label(m) for m in labels.TOLERANT.finditer(self.text)} if self._text_labels is None else set()
        options = (self.written, state.label_style == "square", netmap.MAPPED_DOTTED, NAME_WORDS, hostmap.MAX_NAME,
                   self.alias, self.manual, self.generic, self.open_values, strict, reserved)
        inputs = [(s.type, text[s.start:s.end], s.value, s.sources, s.searchable, s.forms, s.follows, s.precedes,
                   people.get(f"{s.start}:{s.end}") if people else None) for s in spans]
        result, changed, issued, replacements, counters, net6 = rust.resolve_entities(
            self.text, state.net_key, self, snapshot, options, inputs, original,
        )
        # A written snapshot shares untouched records with the previous turn.
        # Update existing objects in place only in ordinary (non-agent) chats.
        for identifier, kind, number, key, value, origin, forms, parts, words, rank in changed:
            existing = state.entities.get(identifier)
            if self.written or existing is None:
                state.entities[identifier] = Entity(identifier, T(kind), number, key, value, origin, forms, dict(parts),
                                                    words, rank)
            else:
                existing.number, existing.restore_value, existing.restore_rank = number, value, rank
                existing.forms[:], existing.words[:] = forms, words
                existing.parts.update(parts)
        state.issued.update(issued)
        state.surrogates.update((fake, Surrogate(*row)) for fake, row in replacements)
        state.counters.update(counters)
        state.net6.update(net6)
        return [ResolvedSpan(s.start, s.end, entity_id, fake, s.sources, s.validated)
                for s, (entity_id, fake) in zip(spans, result, strict=True)]

    # Resources shared with the Python detectors, requested lazily during a native pass.
    @staticmethod
    def mention(value: str):
        return names.analyses(names.parse(value))

    def split_name(self, value: str, precedes: bool) -> tuple[list[str], str]:
        return name_parts(value, precedes, self.name_rules)

    def text_addresses(self) -> set[str]:
        def tokens():
            for m in _ADDRESS_TOKEN.finditer(self.text):
                token = m.group("v6") or m.group()
                yield token[:-1] if token.endswith(":") and not token.endswith("::") else token
        return netmap.addresses(tokens())

    def _resolve(self, span: MergedSpan, value: str, people: dict[str, str] | None = None) -> ResolvedSpan:
        if people and span.type in (T.PERSON, T.ORG):
            target = people.get(f"{span.start}:{span.end}")
            if target:
                entity = self.state.entities[target]
                if entity.type is span.type:
                    entity = self._known(entity.type, entity.key) or entity
                    return ResolvedSpan(span.start, span.end, entity.id, self._label(entity), span.sources, span.validated)
        origin = "manual" if "manual" in span.sources else "dictionary" if "dict" in span.sources else "detector"
        if origin == "detector" and span.type is T.ORG and "ner" in span.sources and not self.written:
            if re.fullmatch(r"[А-ЯЁ][а-яё-]+\s+[А-ЯЁ]\.?(?:\s*[А-ЯЁ]\.?)?", value):
                mention = names.parse(value.rstrip(".") + ".")
                fitting = [e for e in self._fitting(mention) if e.forms and names.compatible(mention, e)]
                if len(fitting) > 1:
                    surname = value.split()[0].casefold()
                    fitting = [e for e in fitting if any(surname in form.casefold().split() for form in e.forms)]
                if len(fitting) == 1:
                    entity = fitting[0]
                    self._remember(entity, value, span.searchable, span.forms)
                    return ResolvedSpan(span.start, span.end, entity.id, self._label(entity), span.sources, span.validated)
        name = partial(self._name, follows=span.follows, precedes=span.precedes)
        special = {T.IP: self._ip, T.MAC: self._mac, T.SID: self._sid, T.HOST: name, T.DOMAIN: name}.get(span.type)
        # None — значение не того вида (например, ручное правило): обычная метка. Вид проверяется до
        # первой записи в состояние: исключение посреди подмены оставило бы сущность без замены и номер.
        resolved = special(value, span.type, origin) if special else None
        entity, surrogate = resolved or self._labelled(span.type, value, origin, span.searchable, span.forms)
        return ResolvedSpan(span.start, span.end, entity.id, surrogate, span.sources, span.validated)

    # --- сущности ---------------------------------------------------------

    def _next(self, type_: EntityType) -> int:
        number = self.state.counters.get(type_.value, 0) + 1
        self.state.counters[type_.value] = number
        return number

    def _entity(
        self, type_: EntityType, key: str, value: str, origin: str, searchable: bool = True, forms: tuple[str, ...] = (),
    ) -> Entity:
        entity = self._known(type_, key)
        legacy = _legacy(type_, key) if entity is None and not self.written else None
        if legacy is not None:
            prior = self._known(type_, legacy)
            if prior is not None and canonical_key(type_, prior.restore_value) == key:
                entity = prior
        if entity is None:
            entity = Entity(uuid4().hex, type_, self._next(type_), key, value, origin)
            self.state.entities[entity.id] = entity
            self.index[type_][key] = entity
            if self.written:
                self._detached.add(entity.id)
        elif self.written and entity.id not in self._detached:
            # Agent snapshots share untouched entities. Detach before adding forms or issuing another spelling.
            entity = replace(entity, forms=entity.forms.copy(), parts=entity.parts.copy(), words=entity.words.copy())
            self.state.entities[entity.id] = self.index[entity.type][entity.key] = entity
            self._detached.add(entity.id)
        self._remember(entity, value, searchable, forms)
        return entity

    def _known(self, type_: EntityType, key: str) -> Entity | None:
        """Сущность чата с этим ключом — или та, в которую её влили объединением."""
        merged_into = self.state.key_alias.get(f"{type_.value}:{key}")
        return self.state.entities.get(merged_into) if merged_into else self.index[type_].get(key)

    def _remember(self, entity: Entity, value: str, searchable: bool, forms: tuple[str, ...]) -> None:
        """Искомые написания: значение — или написания находок, слитых в него (MergedSpan.forms). Написание находки, уже
        искомое в чате (известное значение другой сущности), не повторяется: оно и так найдётся."""
        if searchable and value not in entity.forms:
            self._add_form(entity, value)
        if not forms:
            return
        if self._searched is None:
            self._searched = {form for e in self.state.entities.values() for form in e.forms}
        for form in forms:
            if form not in self._searched:
                self._searched.add(form)
                self._add_form(entity, form)

    def _add_form(self, entity: Entity, form: str) -> None:
        entity.forms.append(form)
        if entity.type is T.PERSON and self._spellings is not None:
            self._spellings.setdefault(normalize(form), []).append(entity)

    def _spelled(self, folded: str) -> list[Entity]:
        """Люди чата с этим написанием (без учёта регистра и невидимых знаков), первым — получивший его раньше. Собираются
        один раз на проход: сверка с каждым написанием чата на каждое новое имя была квадратичной."""
        if self._spellings is None:
            self._spellings = {}
            for entity in self.state.entities.values():
                if entity.type is T.PERSON:
                    for form in entity.forms:
                        self._spellings.setdefault(normalize(form), []).append(entity)
        return self._spellings.get(folded, [])

    def _issue(self, entity: Entity, slot: str, make: Callable[[], str]) -> str:
        """Замена сущности для данного вида записи: выдаётся один раз и запоминается."""
        key = f"{entity.id}|{slot}"
        if key not in self.state.issued:
            self.state.issued[key] = make()
        return self.state.issued[key]

    @staticmethod
    def reserve_names(state: ChatState, text: str) -> None:
        if rust is not None:
            state.reserved_names.update(rust.reserve_names([text.lower()], False))
            return
        state.reserved_names.update(m.group() for m in _ISSUED_NAME.finditer(text.lower()))

    def _taken(self, candidate: str) -> bool:
        if self._text_names is None:
            # Подмены «host-N», «sub-N», «domain-N», которые стоят в тексте, и внутри слова тоже: «host-12» — это и
            # «host-1». Собираются один раз на текст: искать каждую новую по всему тексту было бы квадратично.
            self._text_names = {
                f"{m.group(1)}-{m.group(2)[:length]}"
                for value in (self.text_lower, *self.open_values)
                for m in _ISSUED_NAME.finditer(value) for length in range(1, len(m.group(2)) + 1)
            }
        return (
            candidate in self._text_names or candidate in self.state.reserved_names
            or candidate in self.index[T.HOST]
            or candidate in self.index[T.DOMAIN]
        )

    def _free_number(self, entity: Entity, template: str) -> None:
        while self._taken(template.format(entity.number)):
            entity.number = self._next(entity.type)

    # --- метки ------------------------------------------------------------

    def _label_taken(self, type_: EntityType, number: int) -> bool:
        """Метка с этим номером уже встречалась как посторонняя или стоит в тексте (в любом виде)."""
        if self._text_labels is None:      # один раз на текст, как и подмены имён (_taken)
            self._text_labels = {labels.bare_label(m) for m in labels.TOLERANT.finditer(self.text)}
        for style in ("angle", "square"):
            label = labels.format_label(style, type_, number)
            if label in self.state.foreign_labels or label in self.state.reserved_names or f"{type_.value}_{number}" in self._text_labels:
                return True
        return False

    def _label(self, entity: Entity) -> str:
        def make() -> str:
            while self._label_taken(entity.type, entity.number):
                entity.number = self._next(entity.type)
            label = labels.format_label(self.state.label_style, entity.type, entity.number)
            self.state.surrogates[label] = Surrogate(entity.id)
            return label

        return self._issue(entity, "label", make)

    def _labelled(
        self, type_: EntityType, value: str, origin: str, searchable: bool = True, forms: tuple[str, ...] = (),
    ) -> tuple[Entity, str]:
        if self.written:
            # Имя человека тоже не сводится с другими упоминаниями: каждая форма — своя метка.
            return (entity := self._entity(type_, value, value, origin, searchable, forms)), self._label(entity)
        canonical = canonical_key(type_, value)
        alias = self._dictionary_key(type_, value) if type_ in (T.IP, T.HOST, T.DOMAIN, T.SID) else canonical
        key = self.alias.get((type_, alias), canonical)
        if type_ is T.PERSON:
            entity = self._person(key, value, origin, searchable, forms)
        else:
            entity = self._entity(type_, key, value, origin, searchable, forms)
        return entity, self._label(entity)

    def _person(self, key: str, value: str, origin: str, searchable: bool = True, forms: tuple[str, ...] = ()) -> Entity:
        """Человек: тот же ключ (словарь, объединение, прежнее написание) или единственная совместимая сущность (5.9).
        Слияние находок длиннее имени (forms, 5.7, шаги 2 и 3) — не упоминание: к человеку оно не присоединяется и
        значения для восстановления не задаёт, а упоминания не присоединяются к нему (_run). Иначе позже найденное
        «Иван Иван» восстанавливалось слиянием «Иван Иван Иван Иван Иван», а слияние подменяло значение человека."""
        run = bool(forms) and len(value.split()) > NAME_WORDS
        mention = () if run else names.parse(value)
        merged_into = self.state.key_alias.get(f"{T.PERSON.value}:{key}")
        entity = self.state.entities.get(merged_into) if merged_into else self.index[T.PERSON].get(key)
        if entity is None:
            # Написание, уже отнесённое к сущности, за ней и остаётся: иначе на следующем проходе (5.10) или в
            # следующем тексте появившийся тёзка сделал бы его неоднозначным и выдал новую метку.
            entity = next((e for e in self._spelled(normalize(value)) if not self._run(e)), None)
        if entity is None and mention:
            fitting = [e for e in self._fitting(mention) if e.forms and not self._run(e) and names.compatible(mention, e)]
            if len(fitting) == 1:
                entity = fitting[0]
                self.index[T.PERSON][key] = entity
        if entity is None:
            entity = self._entity(T.PERSON, key, value, origin, searchable, forms)
        else:
            self._remember(entity, value, searchable, forms)
        if not run:
            names.absorb(entity, mention, value)
        if self._name_keys is not None:
            self._index_name(entity)
        return entity

    def _fitting(self, mention: tuple[names.Word, ...]) -> list[Entity]:
        """Люди чата, которым не противоречит самое редкое слово упоминания (обычно фамилия): совместимый с упоминанием
        (names.compatible) не противоречит ни одному. Части собираются один раз на проход, как и написания (_spelled):
        сверка с каждым человеком чата была квадратичной — 2000 разных людей в тексте разбирались 40 с."""
        if self._name_keys is None:
            self._name_keys = {}
            for entity in self.state.entities.values():
                if entity.type is T.PERSON:
                    self._index_name(entity)
        rarest = min(
            (names.word_keys(word) for word in mention),
            key=lambda keys: sum(len(self._name_keys.get(key, ())) for key in keys),
        )
        found: dict[str, Entity] = {}
        for key in rarest:
            found.update(self._name_keys.get(key, {}))
        return list(found.values())

    def _index_name(self, entity: Entity) -> None:
        """Части имени только прибавляются (names.absorb): ключ прежней недостающей части остаётся лишним, а не неверным —
        кандидатов проверяет names.compatible."""
        for key in names.entity_keys(entity):
            self._name_keys.setdefault(key, {})[entity.id] = entity

    def _run(self, entity: Entity) -> bool:
        """Сущность слияния находок длиннее имени (_person): ключ длиннее четырёх слов, а целиком значение не искомо —
        ни одно написание не совпадает с ключом. Так узнаются и слияния, записанные чатами до 15.10.2026. Ответ
        запоминается на проход: ключ слияния бывает длиной в текст."""
        if entity.id not in self._runs:
            self._runs[entity.id] = len(entity.key.split()) > NAME_WORDS and all(
                normalize(form) != entity.key for form in entity.forms
            )
        return self._runs[entity.id]

    # --- подмены ----------------------------------------------------------

    def _ip(self, value: str, type_: EntityType, origin: str) -> tuple[Entity, str] | None:
        try:
            canonical = _ip_text(value)
        except ValueError:
            return None
        if self.written and hostmap.dotted(value) != canonical:
            # Подмена в той же записи совпала бы с подменой канонической: адрес в своей записи — метка (_labelled).
            return None
        ip = netmap.parse(canonical)[0]
        # IPv6 восстанавливается в записи из текста, где адрес встретился впервые, как и остальные сущности;
        # IPv4 — в простой записи (5.4). Ключ — канонический: одна сущность на адрес в любой записи. Каноническая
        # запись остаётся и среди искомых: по ней известные значения и проверка утечек находили адрес и раньше.
        # Адрес через «\.» («\\.») получает ту же подмену через тот же разделитель, и восстановление пишет оригинал так же
        # (раздел 7, шаг 2).
        written = value if ip.version == 6 else canonical
        key = self.alias.get((T.IP, canonical), canonical)
        entity = self._entity(T.IP, key, written, origin)
        if canonical not in entity.forms:
            entity.forms.append(canonical)

        def make() -> str:
            fake = netmap.fake_ip(key, self.state)
            # Публичным адресам и IPv6 подмены выдаются по порядку: занятую текстом можно пропустить.
            # Частный адрес переставляется однозначно — при совпадении остаётся только метка.
            while fake is not None and self._address_in_text(fake) and netmap.private_bits(netmap.parse(key)[0]) is None:
                fake = netmap.fake_ip(key, self.state)
            collides = fake is not None and (
                fake in self.real_ips or fake in self.index[T.IP] or self._address_open(fake)
                or self._address_in_text(fake) or self._claimed(fake, ip)
            )
            if fake is None or collides:
                return self._label(entity)
            kind = "ip6" if ":" in fake else "ip"
            self.state.surrogates[fake] = Surrogate(entity.id, written, kind)
            if "/" in fake:
                # Модель может написать адрес сети без длины префикса.
                bare = Surrogate(entity.id, written.split("/")[0], kind)
                self.state.surrogates.setdefault(fake.split("/")[0], bare)
            return fake

        return entity, self._issue(entity, "ip", make).replace(".", hostmap.separator(value))

    def _address_in_text(self, address: str) -> bool:
        """Стоит ли подмена в тексте как адрес, в любой записи: «2001:0db8:0001::0001» — это 2001:db8:1::1,
        «203.000.113.001» — 203.0.113.1, «203.0.113.1/24» — и сеть, и сам адрес. Ответ таких записей не различит.
        Подмена сети — ещё и своим адресом (_fake_forms). Подмены netmap выдаёт в каноническом виде."""
        if self._text_addresses is None:      # собирается один раз на текст: проверок — тысячи
            self._text_addresses = set()
            for m in _ADDRESS_TOKEN.finditer(self.text):
                token = m.group("v6") or m.group()
                if token.endswith(":") and not token.endswith("::"):
                    token = token[:-1]          # двоеточие после адреса IPv6 — знак препинания («2001:db8:1::1: занят»)
                self._text_addresses |= netmap.canonical_forms(token)    # не адрес — с подменой не совпадёт
        return not self._text_addresses.isdisjoint(_fake_forms(address))

    def _address_open(self, address: str) -> bool:
        """Совпадает ли подмена с открытым адресом (список «никогда не скрывать», правило «открыть») в любой его записи:
        «2001:0db8:0001::0001» в списке — это подмена 2001:db8:1::1, открытый 10.90.0.0 — подмена сети 10.90.0.0/16
        (_fake_forms). Открытый адрес показывается в текстах чата как есть, и восстановление превратило бы его в оригинал
        другой сущности. Список разбирается при первой подмене адреса."""
        if self._open_addresses is None:
            self._open_addresses = netmap.addresses(self.open_values)
        return not self._open_addresses.isdisjoint(_fake_forms(address))

    def _claimed(self, fake: str, ip: netmap.Address) -> bool:
        """Восстанавливается ли подмена уже в другой адрес (6.2). Узел «.0» и сеть с обнулёнными битами узла переставляются
        в одну подмену: 192.168.1.0 (верхняя половина /23) — в 192.168.94.0, как и сеть 192.168.0.0/23 без длины префикса,
        и «192.168.1.0/23» из текста (длину префикса узла слой 3 во фрагмент не берёт) восстанавливалось бы сетью. Подмена
        сети сверяется и своим адресом, если его выдали подменой адреса; адрес сети, записанный только для восстановления
        (_ip), подмене другой сети не мешает: 10.90.0.0/16 и 10.90.0.0/17 — разные записи. Тот же адрес в другой записи
        (сеть 10.1.2.0/24 и шлюз 10.1.2.0) — не помеха."""
        for key in dict.fromkeys((fake, fake.split("/")[0])):
            taken = self.state.surrogates.get(key)
            if taken is None or (key != fake and self.state.issued.get(f"{taken.entity_id}|ip") != key):
                continue
            try:
                if netmap.parse(taken.original or "")[0] != ip:
                    return True
            except ValueError:
                return True         # метка или имя узла
        return False

    def _mac(self, value: str, type_: EntityType, origin: str) -> tuple[Entity, str] | None:
        key = macsid.mac_key(value)
        if len(key) != 12:
            return None
        entity_key = f"written:{value}" if self.written else self.alias.get((T.MAC, key), key)
        entity = self._entity(T.MAC, entity_key, value, origin)
        style = macsid.style_of(value)

        def make() -> str:
            # Как у адреса (_ip): подмена не совпадает с MAC другой сущности, открытым MAC и MAC в тексте — иначе
            # восстановление сделало бы из них это устройство. При совпадении — следующий номер, как у имён (_free_number).
            while self._mac_taken(macsid.mac_key(macsid.fake_mac(entity.number, style))):
                entity.number = self._next(entity.type)
            fake = macsid.fake_mac(entity.number, style)
            self.state.surrogates[fake] = Surrogate(entity.id, value, "mac")
            if self.written:
                self._macs.add(macsid.mac_key(fake))
            return fake

        return entity, self._issue(entity, f"mac{style}", make)

    def _mac_taken(self, key: str) -> bool:
        """Есть ли MAC с этим ключом (macsid.mac_key) среди сущностей чата, открытых значений или в тексте. Открытые и
        текстовые собираются при первой подмене MAC."""
        if self._macs is None:
            self._macs = {macsid.mac_key(value) for value in self.open_values}
            self._macs |= {macsid.mac_key(m.group()) for m in macsid.MAC.finditer(self.text)}
            if self.written:
                self._macs.update(macsid.mac_key(fake) for fake, entry in self.state.surrogates.items() if entry.kind == "mac")
                self._macs.update(macsid.mac_key(e.restore_value) for e in self.state.entities.values() if e.type is T.MAC)
        return key in self._macs or key in self.index[T.MAC]

    def _sid(self, value: str, type_: EntityType, origin: str) -> tuple[Entity, str] | None:
        m = macsid.SID.fullmatch(value)
        if not m:
            return None
        domain_id, rid = m.group(1), m.group(2)
        original = f"S-1-5-21-{domain_id}"
        entity = self._entity(T.SID, self.alias.get((T.SID, domain_id), domain_id), original, origin)

        def make() -> str:
            if self._sids is None:
                self._sids = {f"S-1-5-21-{hit.group(1)}" for hit in macsid.SID.finditer(self.text)}
                self._sids.update(f"S-1-5-21-{hit.group(1)}" for text in self.open_values
                                  for hit in macsid.SID.finditer(text.upper()))
            fake = macsid.fake_sid_prefix(entity.number)
            while fake in self._sids or fake in self.state.surrogates or fake[9:] in self.index[T.SID]:
                entity.number = self._next(T.SID)
                fake = macsid.fake_sid_prefix(entity.number)
            self.state.surrogates[fake] = Surrogate(entity.id, original, "sid")
            return fake

        prefix = self._issue(entity, "sid", make)
        return entity, prefix + (f"-{rid}" if rid else "")

    def _part(
        self, label: str, origin: str, leading: bool, standalone: bool = False, tenant: bool = False,
    ) -> tuple[Entity, str]:
        """Одна часть имени узла. Искомой становится только отдельная или «похожая на имя узла» часть. Метка арендатора
        (tenant, 5.4) искома и без цифр и дефиса: имя учётной записи хранилища или сервера SQL («romashkabackup») стоит и
        в «--account-name romashkabackup», «AccountName=romashkabackup;». Служебная часть меткой арендатора не бывает
        (infra._tenant), а короче _TENANT_SEARCHED знаков метка — обычно слово или сокращение («test», «prod», «demo»,
        «data»): искомой она скрывала бы его во всём чате."""
        searchable = (
            standalone or (leading and re.search(r"[\d-]", label) is not None)
            or (tenant and len(label) >= _TENANT_SEARCHED)
        )
        key = label if self.written else self.alias.get((T.HOST, entity_key(T.HOST, label))) or label.lower()
        entity = self._entity(T.HOST, key, label, origin, searchable)

        def make() -> str:
            prefix = "host" if leading else "sub"
            self._free_number(entity, prefix + "-{}")
            fake = f"{prefix}-{entity.number}"
            self.state.surrogates[fake] = Surrogate(entity.id, label, "host")
            return fake

        return entity, hostmap.mirror_case(label, self._issue(entity, "name", make))

    def _netbios(self, value: str, origin: str) -> tuple[Entity, str]:
        key = value if self.written else self.alias.get((T.DOMAIN, entity_key(T.DOMAIN, value))) or value.lower()
        entity = self._entity(T.DOMAIN, key, value, origin)

        def make() -> str:
            self._free_number(entity, "domain-{}")
            fake = f"DOMAIN-{entity.number}"
            self.state.surrogates[fake] = Surrogate(entity.id, value, "host")
            return fake

        fake = self._issue(entity, "netbios", make)
        return entity, fake if value.isupper() else fake.lower()

    def _lead(self, type_: EntityType, value: str) -> tuple[EntityType, str] | None:
        """Чья замена стоит в подмене имени первой: тип сущности и часть, по которой _name ищет её ключ."""
        if not _NAME.fullmatch(value):
            return None
        if "." not in value:
            return type_, value
        left, registrable = hostmap.parts(value)
        first = next((label for label in left if label.lower() not in self.generic), None)
        return (T.HOST, first) if first else (T.DOMAIN, registrable)

    def _dns(self, registrable: str, origin: str) -> tuple[Entity, str]:
        key = registrable if self.written else self.alias.get((T.DOMAIN, entity_key(T.DOMAIN, registrable))) or registrable.lower()
        domain = self._entity(T.DOMAIN, key, registrable, origin)

        def make() -> str:
            self._free_number(domain, "domain-{}")
            fake = f"domain-{domain.number}.example"
            self.state.surrogates[fake] = Surrogate(domain.id, registrable, "host")
            return fake

        return domain, self._issue(domain, "dns", make)

    def _manual(self, part: str, own: EntityType) -> tuple[Entity, str] | None:
        """Часть имени, которой пользователь дал другой тип (смена типа, правило): метка этого типа вместо
        подмены части, остальные части подменяются как обычно (5.7, шаг 4). own — тип, который у части был бы без
        правила (HOST у части слева и у короткого имени, DOMAIN у домена): если его политика строже, часть остаётся
        своего типа. Исключение владельца 15.10.2026 — о строении имени, а не о смягчении политики: метка TERM при HOST
        «блокировать» давала <TERM_1>.domain-1.example, и выдача не блокировалась."""
        type_ = self.manual.get(normalize(part))
        policies = self.settings.policies
        if type_ is None or STRICTNESS.get(policies.get(type_), 0) < STRICTNESS.get(policies.get(own), 0):
            return None
        return self._labelled(type_, part, "manual")

    def _name(
        self, value: str, type_: EntityType, origin: str, follows: bool = False, precedes: bool = False,
    ) -> tuple[Entity, str] | None:
        """follows, precedes — фрагмент стоит в имени после выданной замены или метки и перед ней (pipeline._placed).
        Имя через «\\.» или «\\\\.» (регулярное выражение, в том числе в строке JSON) разбирается как через точку, а подмена
        пишется тем же разделителем — так её найдёт и восстановит раздел 7 (шаг 2); в таблицу замен оба записываются
        через точку."""
        separator = hostmap.separator(value)
        value = hostmap.dotted(value)
        if not _NAME.fullmatch(value):
            return None
        whole = not (follows or precedes)
        if "." not in value and whole:
            if type_ is T.DOMAIN:
                return self._netbios(value, origin)
            # Имя узла, которое правило поглотило бы, остаётся HOST, если у HOST политика строже (merge, 5.7): метка
            # правила вернула бы мягкую политику.
            return self._manual(value, T.HOST) or self._part(value, origin, leading=True, standalone=True)
        # Часть имени рядом с заменой — не имя целиком (5.10): в частях перед заменой домена нет, одиночная часть после
        # неё — тоже часть. Первой часть после замены не бывает, и отдельным написанием никакая из них не становится.
        left, registrable = name_parts(value, precedes, self.name_rules)
        # Суффикс арендатора («database.windows.net») подмены не получает: облачный домен вендора — не сущность (5.4).
        kept = [] if registrable else value.split(".")[len(left):]
        retyped = self._manual(registrable, T.DOMAIN) if registrable else None
        domain = retyped or (self._dns(registrable, origin) if registrable else None)
        fakes, owners, leading = [], [], not follows
        tenant = len(left) - 1 if kept and whole else None      # метка арендатора — прямо слева от его суффикса
        for position, label in enumerate(left):
            manual = self._manual(label, T.HOST)
            if manual is None and label.lower() in self.generic:
                fakes.append(label)
                continue
            entity, fake = manual or self._part(label, origin, leading=leading, tenant=position == tenant)
            leading = False         # первая — первая не служебная часть: у www.srv02.corp.contoso.ru это srv02
            owners.append((entity, manual is not None))
            fakes.append(fake)
        if domain:
            owners.append((domain[0], retyped is not None))
            fakes.append(domain[1])
        if not owners:
            return None  # Только служебные части. Для явной находки _resolve выдаст обычную метку.
        fakes += kept
        # Сущность имени целиком — часть с самой строгой политикой: по ней «блокировать» проверяют очистка и экран
        # чата (FR-4.2). При равных — часть, которой пользователь дал другой тип: блокировка её типа, заданная позже,
        # тоже видна на экране; затем — первая слева, как прежде. Восстановление проверяет политики всех частей.
        policies = self.settings.policies
        primary = max(owners, key=lambda owner: (STRICTNESS.get(policies.get(owner[0].type), 0), owner[1]))[0]
        surrogate = ".".join(fakes)
        # Имя длиннее имени DNS (253 знака) — цепочка вроде «a.a.a….ru» — целиком не записывается: поиск замен и
        # проверка ссылок перебирают цепочки частей до длины самой длинной записанной, и имя из тысяч частей делало бы
        # их кубическими. Его части выданы, и восстанавливается оно по частям. Часть имени рядом с заменой — не имя
        # из запроса и тоже не записывается.
        if left and whole and len(value) <= hostmap.MAX_NAME:
            self.state.surrogates.setdefault(surrogate, Surrogate(primary.id, value, "host"))
        return primary, surrogate.replace(".", separator)
