"""Конвейер очистки: слои → объединение → сущности → очищенный текст → проверка утечек.
Здесь же — сборка исходящего запроса к облачной модели (раздел 10.1)."""
from __future__ import annotations

import bisect
import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from types import ModuleType
from typing import Protocol
from urllib.parse import parse_qsl, urlencode

from cleaner.core import leakcheck, restore, surrogates
from cleaner.core.detect import dictionary, infra, ner, orgs, rules, secrets
from cleaner.core.detect import credentials
from cleaner.core.detect.base import DetectContext, Detector, DetectorError, StrictConfigError
from cleaner.core.detect.merge import MergedSpan, merge
from cleaner.core.entities import hostmap, labels, netmap, ops
from cleaner.core.entities.resolve import ResolvedSpan, Resolver, name_parts, name_rules
from cleaner.core.leakcheck import Leak
from cleaner.core.match import normalize
from cleaner.core.types import STRICTNESS, ChatState, EntityType, Policy, Settings, Span
from cleaner.native import rust

DETECTORS = (rules, secrets, infra, dictionary, orgs, credentials)

# Второй проход ищет написания сущностей, найденных в этом же тексте; третий — страховка.
_MAX_PASSES = 3

# Фрагмент такого вида, задевший выданную замену, — это она сама в другой записи
# («postmaster@domain-1.example», SID с RID) или новое значение рядом с ней («petrov@domain-1.example»,
# «host-1.fabrikam.ru»). Замену второй раз не заменяют (FR-5.9), а часть вне неё скрывают.
_COMPOSED = frozenset({
    EntityType.EMAIL, EntityType.HOST, EntityType.DOMAIN, EntityType.IP,
    EntityType.MAC, EntityType.SID, EntityType.DN,
})
# Составные записи, у которых часть вне замены — самостоятельное значение: «petrov» у адреса,
# «fabrikam.ru» у имени, «OU=Servers,DC=fabrikam,DC=local» у DN. У адресов, MAC и SID такой части
# не бывает: фрагмент вокруг их замены — та же замена в другой записи.
_SPLIT = frozenset({EntityType.EMAIL, EntityType.HOST, EntityType.DOMAIN, EntityType.DN})
_SEPARATORS = ".@,=\\/:;\"' \t\r\n"
_WORD = re.compile(r"\w")
_SEPARATOR = re.compile(r"\\{0,2}\.")           # точка между частями имени: и «\.», и «\\.» (hostmap.dotted)
_SEPARATOR_BEFORE = re.compile(r"\\{0,2}\.$")
# Служебные ящики (RFC 2142) человека не выдают: «postmaster@domain-1.example» — та же подмена домена.
_ROLE_MAILBOXES = frozenset({
    "postmaster", "hostmaster", "webmaster", "abuse", "noc", "security", "info", "marketing", "sales",
    "support", "noreply", "no-reply",
})
_CHECKED_SEPARATOR = "\n\x00\n"         # между строками одного прохода проверки утечек (checked_leaks)


def _at_sign(text: str, start: int, end: int) -> tuple[int, int]:
    """«@» адреса в text[start:end] и его длина: «@» или «%40» в ссылке и журнале веб-сервера (слой 1); (-1, 0) — нет."""
    at = text.find("@", start, end)
    if at >= 0:
        return at, 1
    at = text.find("%40", start, end)
    return (at, 3) if at >= 0 else (-1, 0)


def _piece(text: str, span: MergedSpan, start: int, end: int, ctx: DetectContext) -> MergedSpan | None:
    """Часть записи между заменами, без разделителей по краям; None — скрывать нечего."""
    while start < end and text[start] in _SEPARATORS:
        start += 1
    while end > start and text[end - 1] in _SEPARATORS:
        end -= 1
    value = text[start:end]
    if not _WORD.search(value):
        return None         # одни разделители
    ruled = [type_ for ruled_start, ruled_end, type_ in span.ruled if start < ruled_end and ruled_start < end]
    if ruled:       # часть, которую задело правило пользователя, — тип правила (из нескольких — со строже политикой)
        policies = ctx.settings.policies
        return MergedSpan(start, end, max(ruled, key=lambda t: STRICTNESS.get(policies.get(t), 0)), span.sources)
    if span.type is EntityType.DN:
        # Имя атрибута без значения («CN=» перед заменой) ничего не выдаёт.
        return MergedSpan(start, end, EntityType.DN, span.sources) if "=" in value else None
    if (span.type is EntityType.EMAIL or span.mail) and _at_sign(text, span.start, start)[0] < 0:
        if value.lower() in ctx.builtin.builtin_accounts | _ROLE_MAILBOXES:
            return None
        return MergedSpan(start, end, EntityType.ACCOUNT, span.sources)    # имя до «@»
    # Часть имени узла. Общеизвестная («example» после подмены NetBIOS-имени, «www») — не значение.
    if infra.well_known(value, ctx):
        return None
    return MergedSpan(start, end, EntityType.HOST, span.sources)           # домен из неё выделит Resolver


def _types(text: str, piece: MergedSpan, ctx: DetectContext) -> list[EntityType]:
    """Типы, которые часть записи получит при подмене (resolve._name): часть имени узла — HOST у частей слева от домена и
    DOMAIN у домена в ней, а часть, которой пользователь дал другой тип (правило чата), — тип правила, если его политика
    не мягче (resolve._manual)."""
    if piece.type is not EntityType.HOST:
        return [piece.type]
    left, registrable = name_parts(
        hostmap.dotted(text[piece.start:piece.end]), piece.precedes,
        name_rules((value, type_) for value, type_, _ in ctx.manual),
    )
    retyped = {
        normalize(value): type_ for value, type_, _ in ctx.manual
        if type_ is not None and type_ not in (EntityType.HOST, EntityType.DOMAIN)
    }
    policies = ctx.settings.policies

    def typed(part: str, own: EntityType) -> EntityType:
        """Тип правила мягче своего часть не получает (resolve._manual)."""
        rule = retyped.get(normalize(part))
        return rule if rule and STRICTNESS.get(policies.get(rule), 0) >= STRICTNESS.get(policies.get(own), 0) else own

    return [typed(part, EntityType.HOST) for part in left] + (
        [typed(registrable, EntityType.DOMAIN)] if registrable else []
    )


def _split_holds(text: str, pieces: list[MergedSpan], ctx: DetectContext) -> bool:
    """Держат ли части адреса e-mail его политику: каждая не мягче EMAIL или одна и так блокирует выдачу («блокировать»
    строже «скрывать без восстановления»). Часть, которой пользователь дал тип строже адреса, — часть правила (merge)."""
    policies = ctx.settings.policies
    strictness = [STRICTNESS.get(policies.get(type_), 0) for piece in pieces for type_ in _types(text, piece, ctx)]
    own = STRICTNESS.get(policies.get(EntityType.EMAIL), 0)
    return min(strictness) >= own or max(strictness) == STRICTNESS[Policy.BLOCK]


def _outside(
    text: str, span: MergedSpan, ranges: list[tuple[int, int]], starts: list[int], ctx: DetectContext,
    originals: Callable[[str], str],
) -> list[MergedSpan]:
    """Что скрыть из фрагмента: его целиком, его части вне выданных замен или ничего."""
    i = bisect.bisect_right(starts, span.start) - 1
    if i >= 0 and ranges[i][1] >= span.end:
        return []           # внутри выданной замены
    first = i if i >= 0 and ranges[i][1] > span.start else i + 1
    last = first
    while last < len(ranges) and ranges[last][0] < span.end:
        last += 1
    if first == last and not span.parted:      # адрес с частью строже себя делится и без замены рядом (merge)
        return _placed(text, span, ranges, starts, ctx)
    if span.type not in _COMPOSED and not span.ruled:
        return [span]
    if span.type not in _SPLIT and not span.ruled:
        return []
    bounds = ranges[first:last]
    at, sign = _at_sign(text, span.start, span.end) if span.type is EntityType.EMAIL or span.mail else (-1, 0)
    if at >= 0:
        bounds = sorted([*bounds, (at, at + sign)])     # имя входа и имя узла — разные части, и рядом с заменой
    pieces, position = [], span.start
    for start, end in [*bounds, (span.end, span.end)]:
        if start > position:
            piece = _piece(text, span, position, min(start, span.end), ctx)
            if piece:
                pieces += _placed(text, piece, ranges, starts, ctx)
        position = max(position, end)
    if at >= 0 and pieces and not _split_holds(text, pieces, ctx):
        # Адрес строже своих частей не делится (5.10): метки частей восстанавливали бы его при EMAIL «скрывать без
        # восстановления» и не блокировали бы выдачу при «блокировать». Значение метки — адрес с оригиналами замен:
        # «petrov@domain-1.example» — это petrov@contoso.ru, и подмена в значении восстанавливалась бы подменой.
        return [replace(span, value=originals(text[span.start:span.end]))]
    return pieces


def _placed(
    text: str, span: MergedSpan, ranges: list[tuple[int, int]], starts: list[int], ctx: DetectContext,
) -> list[MergedSpan]:
    """Имя, которое стоит через точку после выданной замены или метки или перед ней, — часть имени (5.10): части перед
    заменой — части слева от домена, часть после неё — не первая, и отдельным написанием (5.4) она не становится.
    Одни служебные части перед заменой («www.mail.<TERM_1>…») не скрываются, как и «www» сам по себе. Точка бывает и
    «\\.» или «\\\\.» (имя в регулярном выражении, в том числе в строке JSON)."""
    if span.type not in (EntityType.HOST, EntityType.DOMAIN):
        return [span]
    separator = _SEPARATOR.match(text, span.end)
    gap = separator.end() - span.end if separator else 0
    after = bisect.bisect_left(starts, span.end + gap)
    precedes = gap > 0 and after < len(starts) and starts[after] == span.end + gap
    separator = _SEPARATOR_BEFORE.search(text, max(0, span.start - 3), span.start)
    lead = span.start - separator.start() if separator else 0
    before = bisect.bisect_right(starts, span.start - lead - 1) - 1     # замена, которая кончается перед точкой
    follows = lead > 0 and before >= 0 and ranges[before][1] == span.start - lead
    if not (follows or precedes):
        return [span]
    labels_ = hostmap.dotted(text[span.start:span.end].lower()).split(".")
    if (precedes or len(labels_) == 1) and all(label in ctx.builtin.generic_labels for label in labels_):
        return []
    return [replace(span, follows=follows, precedes=precedes)]


def _native_outside(
    text: str, spans: list[MergedSpan], ranges: list[tuple[int, int]], ctx: DetectContext,
    originals: Callable[[str], str],
) -> list[MergedSpan]:
    if not ranges and not any(s.parted for s in spans):
        return spans
    records = [(s.start, s.end, s.type, s.ruled, s.mail, s.parted) for s in spans]
    rules = name_rules((value, type_) for value, type_, _ in ctx.manual)
    retyped = {normalize(value): kind for value, kind, _ in ctx.manual
               if kind is not None and kind not in (EntityType.HOST, EntityType.DOMAIN)}
    limits = (
        {kind: STRICTNESS.get(policy, 0) for kind, policy in ctx.settings.policies.items()}, retyped,
        ctx.builtin.builtin_accounts | _ROLE_MAILBOXES, ctx.builtin.generic_labels, STRICTNESS[Policy.BLOCK],
    )
    parts = rust.outside_spans(text, records, ranges, limits, lambda value: infra.well_known(value, ctx),
                               lambda value, precedes: name_parts(value, precedes, rules))
    out = []
    for index, start, end, kind, follows, precedes, split, whole_email in parts:
        span = spans[index]
        if split:
            span = MergedSpan(start, end, EntityType(kind), span.sources, follows=follows, precedes=precedes)
        elif whole_email:
            span = replace(span, value=originals(text[start:end]))
        elif follows or precedes:
            span = replace(span, follows=follows, precedes=precedes)
        out.append(span)
    return out


class SecondPass(Protocol):
    """Слой 5: по тексту, очищенному слоями 1–4, находит пропущенное; позиции — в оригинале (раздел 5.6)."""

    def find(self, text: str, sanitized: str, state: ChatState) -> list[Span]: ...


@dataclass(frozen=True)
class Layers:
    """Слои 4 и 5. По умолчанию не выполняются.

    cached — их находки, посчитанные для этого текста раньше: модели не вызываются, а находки
    проходят объединение и сопоставление заново, с текущими правилами чата.
    """

    ner: Detector | None = None
    llm: SecondPass | None = None
    cached: tuple[Span, ...] | None = None


@dataclass(frozen=True)
class Notice:
    code: str       # surrogate_in_input | surrogate_private_ip | foreign_label
    start: int
    end: int
    held: tuple[EntityType, ...] = ()       # у выданной замены — типы её сущностей (_pasted)


@dataclass
class SanitizeResult:
    sanitized: str
    spans: list[ResolvedSpan]
    notices: list[Notice] = field(default_factory=list)
    leaks: list[Leak] = field(default_factory=list)
    blocked: list[ResolvedSpan] = field(default_factory=list)
    model_spans: list[Span] = field(default_factory=list)   # находки слоёв 4–5 для повторной очистки без моделей
    blocked_surrogates: list[Notice] = field(default_factory=list)  # вставленные замены сущностей с «блокировать»

    @property
    def deliverable(self) -> bool:
        """Можно ли выдавать очищенный текст пользователю и отправлять его дальше."""
        return not self.leaks and not self.blocked and not self.blocked_surrogates


class _KnownForms:
    """Reuse the two columns on each pass without allocating a tuple per form."""
    def __init__(self, state: ChatState):
        values = state.entities.values()
        self.forms = [form for entity in values for form in entity.forms]
        self.types = [entity.type for entity in values for _ in entity.forms]

    def __iter__(self):
        return zip(self.forms, self.types)


def _context(state: ChatState, settings: Settings) -> DetectContext:
    from cleaner.core.cache import lease_of

    domains = labels.domain_labels(state)
    if rust is not None:
        issued_domains, issued_names = rust.issued_names(state.issued, domains)
    else:
        issued_domains = frozenset(fake.lower() for slot, fake in state.issued.items() if slot.endswith("|dns"))
        issued_domains |= {label.lower() for label in domains}
        issued_names = frozenset(fake.lower() for slot, fake in state.issued.items() if slot.endswith("|name"))
    return DetectContext(
        settings=settings,
        cache_lease=lease_of(state),
        known=_KnownForms(state),
        manual=tuple((r.value, r.type, r.bounds) for r in state.rules if r.action == "mask" and r.type is not None),
        unmask=ops.unmasked(state),
        issued_domains=issued_domains,
        issued_names=issued_names,
    )


def _forms(state: ChatState) -> set[str]:
    return {form.lower() for entity in state.entities.values() for form in entity.forms}


def _apply(text: str, spans: list[ResolvedSpan]) -> str:
    if rust is not None:
        return rust.replace(text, [(s.start, s.end, s.surrogate) for s in spans])
    pieces, position = [], 0
    for span in spans:
        pieces += [text[position:span.start], span.surrogate]
        position = span.end
    pieces.append(text[position:])
    return "".join(pieces)


def _passes(
    state: ChatState, text: str, settings: Settings,
    protected: list[tuple[int, int]], starts: list[int], extra: list[Span], detectors: tuple[ModuleType, ...],
    people: dict[str, str] | None = None,
) -> tuple[list[ResolvedSpan], list[Span]]:
    """Шаги 5.2–5.8 до трёх раз (раздел 5.10); находки слоёв 4–5 добавляются к каждому проходу. Возвращает и находки
    последнего прохода — по ним _held."""
    resolved: list[ResolvedSpan] = []
    found: list[Span] = []
    originals = restore.originals(state, settings)
    if rust is not None:
        def resolve(hits, ctx):
            merged = _native_outside(text, merge(text, hits, ctx), protected, ctx, originals)
            if not merged:
                return []
            resolver = Resolver(state, settings, text, ctx.builtin.generic_labels, reserve_text_labels=False)
            return resolver.run(text, merged, people)

        return rust.detect_passes(state, text, detectors, (secrets, orgs, credentials), rules, extra,
                                  lambda: _context(state, settings), resolve, _MAX_PASSES)
    stable = {}
    before = _forms(state)
    for _ in range(_MAX_PASSES):
        ctx = _context(state, settings)
        found = []
        for detector in detectors:
            # These detectors only read the source and immutable settings. Dictionary and
            # infrastructure detection depend on forms added during the preceding pass.
            if detector in (secrets, orgs, credentials, rules):
                key = (detector, ctx.issued_domains if detector is rules else None)
                if key not in stable:
                    stable[key] = detector.detect(text, ctx)
                found.extend(stable[key])
            else:
                found.extend(detector.detect(text, ctx))
        found.extend(extra)
        merged = merge(text, found, ctx)
        merged = [part for m in merged for part in _outside(text, m, protected, starts, ctx, originals)]
        if not merged:
            return [], found
        resolved = Resolver(state, settings, text, ctx.builtin.generic_labels, reserve_text_labels=False).run(text, merged, people)
        after = _forms(state)
        if after == before:
            break
        before = after
    return resolved, found


def _held(
    text: str, resolved: list[ResolvedSpan], found: list[Span], state: ChatState, settings: Settings,
) -> list[ResolvedSpan]:
    """Типы автоматических находок, которые фрагмент скрыл под меткой другого типа: телефон внутри более длинного пароля,
    выделение «+79161234567 доб» с типом TERM, известный домен внутри адреса e-mail. Тип фрагмента они не меняют —
    находка покрывает лишь часть значения, и её тип был бы неверен для всего (5.7, шаг 4), — но их «блокировать» держит
    выдачу, пока значение скрыто в тексте (FR-4.2). Записываются типы, а не решение: блокировка — по политике на момент
    проверки (очистка, экран чата, сборка запроса), и смена политики повторной очистки не требует. Открытое значение
    (FR-3.6, FR-6.2) не держит ничего, как и вне фрагмента; правило пользователя — не находка. Находки одного типа
    сливаются, и каждый фрагмент проходится один раз на интервал слияния: время линейно."""
    opened = ops.open_values(state, settings)
    longest = max(map(len, opened), default=0)
    addresses: set[str] | None = None
    intervals: dict[EntityType, list[tuple[int, int]]] = {}
    for span in found:
        if span.source == "manual" or span.end <= span.start:
            continue
        # Как в merge: имя через «\.», «\\.» — то же имя, адрес — в любой записи.
        if span.type is EntityType.IP and opened:
            if addresses is None:
                addresses = netmap.addresses(opened)
            if netmap.canonical_forms(text[span.start:span.end].lower()) & addresses:
                continue
        elif opened and span.type in (EntityType.HOST, EntityType.DOMAIN):
            if hostmap.dotted(text[span.start:span.end]).lower() in opened:
                continue
        elif span.end - span.start <= longest:
            if text[span.start:span.end].lower() in opened:
                continue
        intervals.setdefault(span.type, []).append((span.start, span.end))
    if not intervals or not resolved:
        return resolved
    ends = [span.end for span in resolved]
    held: list[list[EntityType]] = [[] for _ in resolved]
    for type_, pieces in intervals.items():
        pieces.sort()
        start, end = pieces[0]
        for next_start, next_end in [*pieces[1:], (len(text) + 1, len(text) + 1)]:
            if next_start < end:
                end = max(end, next_end)
                continue
            i = bisect.bisect_right(ends, start)
            while i < len(resolved) and resolved[i].start < end:
                if not held[i] or held[i][-1] is not type_:
                    held[i].append(type_)
                i += 1
            start, end = next_start, next_end
    out = []
    for span, types in zip(resolved, held):
        own = state.entities[span.entity_id].type
        types = [type_ for type_ in types if type_ is not own]
        out.append(replace(span, held=tuple(types)) if types else span)
    return out


def _pasted(state: ChatState, settings: Settings, hits: list[surrogates.Hit]) -> list[tuple[EntityType, ...]]:
    """Типы сущностей выданных замен этого чата, вставленных в текст (FR-5.9): замена сущности с политикой «блокировать»
    блокирует выдачу, как её оригинал (FR-4.2), — по политике на момент проверки; у имени узла — и замены его частей.
    Сущность, значение которой открыто (правило «открыть», список «никогда не скрывать»), — нет: открытый оригинал выдачу
    тоже не блокирует, и иначе вставленную замену было бы нечем снять."""
    if not hits:
        return []
    opened = ops.open_values(state, settings)
    by_entity: dict[str, EntityType | None] = {}
    by_key: dict[str, tuple[EntityType, ...]] = {}
    held_types = surrogates.held_types(state)
    if rust is not None:
        keys = dict.fromkeys(hit.key for hit in hits)
        rows = [(surrogates.owners(state, key), held_types.get(key, ())) for key in keys]
        owners = {i: (e.type, e.forms) for ids, _ in rows for i in ids if (e := state.entities.get(i))}
        blocked = [t for t, policy in settings.policies.items() if policy is Policy.BLOCK]
        groups = rust.pasted_types(rows, owners, set(opened), blocked)
        by_key = {key: tuple(map(EntityType, group)) for key, group in zip(keys, groups, strict=True)}
        return [by_key[hit.key] for hit in hits]

    def own(entity_id: str) -> EntityType | None:
        if entity_id not in by_entity:
            entity = state.entities.get(entity_id)
            by_entity[entity_id] = None if entity is None or (entity.forms and all(
                form.lower() in opened for form in entity.forms
            )) else entity.type
        return by_entity[entity_id]

    for hit in hits:
        if hit.key not in by_key:
            types = [type_ for type_ in map(own, surrogates.owners(state, hit.key)) if type_ is not None]
            if own(state.surrogates[hit.key].entity_id) is not None:
                nested = held_types.get(hit.key, ())
                # Для прежней замены без истории нельзя исключить вложенный заблокированный тип.
                types.extend(nested if nested is not None else
                             (type_ for type_, policy in settings.policies.items() if policy is Policy.BLOCK))
            by_key[hit.key] = tuple(dict.fromkeys(types))
    return [by_key[hit.key] for hit in hits]


def _pasted_code(state: ChatState, key: str) -> str:
    """Код уведомления о выданной замене. Подмена частного IPv4 переставляется в том же диапазоне (6.2), подмена локального
    адреса канала IPv6 — номер в fe80::/10 (6.3); обе могут совпасть с настоящим адресом другого узла, появившимся после
    их выдачи: отличить его от вставленной замены нельзя, и уведомление об этом — отдельное (surrogate_private_ip; имя
    кода уже в API и сохранённых текстах); шлюз агентов держит такой блок (7.4 спецификации шлюза)."""
    surrogate = state.surrogates.get(key)
    if surrogate is not None and surrogate.kind in ("ip", "ip6") and netmap.shares_range(netmap.parse(key)[0]):
        return "surrogate_private_ip"
    return "surrogate_in_input"


def pasted_notices(state: ChatState, settings: Settings, hits: list[surrogates.Hit]) -> list[Notice]:
    return [
        Notice(_pasted_code(state, hit.key), hit.start(), hit.end(), held)
        for hit, held in zip(hits, _pasted(state, settings, hits))
    ]


def _check_config_coverage(values: list[Span], resolved: list[ResolvedSpan]) -> None:
    if not values:
        return
    replacements = iter(resolved)
    replacement = next(replacements, None)
    for value in values:
        while replacement is not None and replacement.end <= value.start:
            replacement = next(replacements, None)
        if replacement is None or replacement.start > value.start or replacement.end < value.end:
            raise StrictConfigError("Исключение из очистки оставляет значение .env открытым")


def sanitize(
    state: ChatState, text: str, settings: Settings, layers: Layers = Layers(),
    detectors: tuple[ModuleType, ...] = DETECTORS, *, strict_config: bool = False, item_id: str = "",
    answer: bool = False,
) -> SanitizeResult:
    """Заменяет чувствительные фрагменты и обновляет state. Исключения слоёв не перехватываются (FR-3.7).
    detectors — слои 1–3; у ответа модели в исходящем запросе — только известные значения (FR-8.11)."""
    if strict_config and settings.policies.get(EntityType.SECRET) is Policy.OFF:
        raise StrictConfigError("Для строгой очистки .env включите скрытие секретов")
    config_spans = secrets.detect_config(text) if strict_config else []
    people = state.person_splits.get(item_id)
    split_spans = rust.split_detections(state, people or {}, len(text), Span) if rust is not None else [
        Span(int(start), int(end), state.entities[identifier].type, "manual", 1.0)
        for key, identifier in (people or {}).items() for start, end in (key.split(":"),)
        if identifier in state.entities and 0 <= int(start) < int(end) <= len(text)
    ]
    if strict_config and rust is not None:
        hits, config_spans = rust.split_config(state, text, config_spans, surrogates.Hit)
    elif strict_config:
        hits = []
        pending = []
        for span in config_spans:
            value = text[span.start:span.end]
            surrogate = state.surrogates.get(value)
            if surrogate and surrogate.kind == "label" and state.entities[surrogate.entity_id].type is EntityType.SECRET:
                hits.append(surrogates.Hit(span.start, span.end, value, text))
            else:
                pending.append(span)
        config_spans = pending
    else:
        hits = surrogates.Finder(state, loose=True).finditer(text)
    protected = [hit.span() for hit in hits]
    notices = pasted_notices(state, settings, hits)
    Resolver.reserve_names(state, text)
    if rust is not None:
        for start, end in rust.protect_labels(state, text, strict_config, answer):
            notices.append(Notice("foreign_label", start, end))
            protected.append((start, end))
    else:
        for match in labels.TOLERANT.finditer(text) if "_" in text else ():
            bare = labels.bare_label(match)
            candidates = f"<{bare}>", f"[[{bare}]]"
            if not any(candidate in state.surrogates for candidate in candidates):
                state.reserved_names.update(candidates)
        for m in () if strict_config or "_" not in text else labels.WRAPPED.finditer(text):
            if m.group() not in state.surrogates:
                if answer:
                    state.reserved_names.add(m.group().upper())
                else:
                    state.foreign_labels.update((m.group(), m.group().upper()))
                notices.append(Notice("foreign_label", m.start(), m.end()))
                protected.append(m.span())
    protected.sort()
    starts = [start for start, _ in protected]
    if rust is not None:
        resolved, found, extra = rust.model_passes(
            text, state, layers, config_spans, split_spans, lambda: _context(state, settings), ner.visible,
            lambda hits: _passes(state, text, settings, protected, starts, hits, detectors, people), _apply,
            lambda: StrictConfigError("Исключение из очистки оставляет значение .env открытым"),
        )
        finder = None

        def held_keys(written):
            nonlocal finder
            if finder is None:
                state.surrogate_held = surrogates.held_types(state)
                finder = surrogates.Finder(state, loose=True)
            return surrogates.held_keys(state, written, finder)

        denied = {kind for kind, policy in settings.policies.items() if policy is Policy.BLOCK}
        sanitized, resolved, blocked, pasted = rust.finalize_spans(
            state, text, resolved, found, notices, set(ops.open_values(state, settings)), denied, EntityType, held_keys,
        )
        return SanitizeResult(sanitized, resolved, notices, leakcheck.check(sanitized, state, settings),
                              blocked, extra, pasted)

    if layers.cached is not None:
        extra = list(layers.cached)
    else:
        extra = layers.ner.detect(text, _context(state, settings)) if layers.ner is not None else []
    if layers.cached is None and layers.llm is not None:
        # Слой 5 видит похожие на пароли находки NER для уточнения типа.
        # При итоговой очистке исходные находки участвуют в выборе замены и политик.
        visible = ner.visible(text, extra)
        resolved, found = _passes(state, text, settings, protected, starts, visible + config_spans + split_spans,
                                 detectors, people)
        _check_config_coverage(config_spans, resolved)
        second = layers.llm.find(text, _apply(text, resolved), state)
        if second or len(visible) != len(extra):
            extra = extra + second
            resolved, found = _passes(state, text, settings, protected, starts, extra + config_spans + split_spans,
                                     detectors, people)
    else:
        resolved, found = _passes(state, text, settings, protected, starts, extra + config_spans + split_spans,
                                 detectors, people)
    _check_config_coverage(config_spans, resolved)
    resolved = _held(text, resolved, found, state, settings)
    held_finder = None
    for span in resolved:
        if not span.held:
            continue
        if held_finder is None:
            state.surrogate_held = surrogates.held_types(state)
            held_finder = surrogates.Finder(state, loose=True)
        for key in surrogates.held_keys(state, span.surrogate, held_finder):
            old = state.surrogate_held.get(key, ())
            if old is not None:
                state.surrogate_held[key] = tuple(dict.fromkeys((*old, *span.held)))
    sanitized = _apply(text, resolved)
    policies = settings.policies
    blocked = [
        span for span in resolved
        if Policy.BLOCK in (policies.get(state.entities[span.entity_id].type), *map(policies.get, span.held))
    ]
    blocked_surrogates = [notice for notice in notices if Policy.BLOCK in map(policies.get, notice.held)]
    return SanitizeResult(
        sanitized, resolved, notices, leakcheck.check(sanitized, state, settings), blocked, extra, blocked_surrogates,
    )


# --- исходящий запрос к облачной модели (раздел 10) ---------------------------------------

@dataclass(frozen=True)
class Turn:
    """Ход чата: user — входной текст, system — инструкция пользователя для модели, assistant — ответ
    модели, как он получен. Текст — оригинал; cached — находки слоёв 4–5 этого текста."""

    role: str
    text: str
    cached: tuple[Span, ...] = ()
    strict_config: bool = False
    item_id: str = ""
    user_supplied: bool = False


@dataclass(frozen=True)
class OutMessage:
    role: str       # user | assistant
    text: str


@dataclass(frozen=True)
class LocalContext:
    """Original messages approved for the local client; cloud egress rejects this type."""
    chat_id: str
    model: str
    messages: tuple[OutMessage, ...]


def local_context(chat_id: str, model: str, messages: list[dict]) -> LocalContext:
    return LocalContext(chat_id, model, tuple(OutMessage(m["role"], m["content"]) for m in messages))


@dataclass(frozen=True)
class OutgoingContext:
    """Всё, что уходит провайдеру. Создаётся только в этом модуле (SEC-1): у egress другого входа нет."""

    chat_id: str
    provider_id: str
    model: str
    system: str
    messages: tuple[OutMessage, ...]
    connection_binding: str = ""

    def texts(self) -> list[str]:
        return [self.system, *(message.text for message in self.messages)]

    def digest(self) -> str:
        """Отпечаток показанного на экране подтверждения: отправляется только он (FR-8.4)."""
        if rust is not None:
            return rust.outgoing_digest(self.provider_id, self.model, self.system,
                                        [(m.role, m.text) for m in self.messages], self.connection_binding)
        payload = [self.provider_id, self.model, self.system, [[m.role, m.text] for m in self.messages], self.connection_binding]
        return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode("utf-8")).hexdigest()


@dataclass
class Outgoing:
    context: OutgoingContext
    leaks: list[tuple[int, Leak]]       # номер сообщения и находка; -1 — системная часть
    blocked: int                        # фрагменты типов с политикой «блокировать»
    skipped: list[int]                  # номера ходов, не вошедших в запрос
    elements: dict[int, str] = field(default_factory=dict)
    counts: dict[int, int] = field(default_factory=dict)

    @property
    def sendable(self) -> bool:
        return not self.leaks and not self.blocked


class NotSendable(ValueError):
    """Запрос не собрать; текст можно показать пользователю."""


def system_prompt(label_style: str) -> str:
    """Служебная инструкция раздела 10.2. Восстановление на её соблюдение не полагается."""
    person, email = (labels.format_label(label_style, type_, number) for type_, number in ((EntityType.PERSON, 1), (EntityType.EMAIL, 2)))
    return (
        f"В тексте встречаются обозначения вида {person}, {email}, а также условные адреса и имена узлов. "
        "Это непрозрачные идентификаторы, заменяющие скрытые данные. Переписывай их посимвольно: "
        "не переводи, не склоняй, не изменяй и не придумывай новых.\n"
        f"The text contains placeholders such as {person} or {email}, and stand-in addresses and host names. "
        "They are opaque identifiers for hidden data. Copy them character for character: do not translate, "
        "inflect, change or invent new ones."
    )


def build_outgoing(
    state: ChatState, turns: list[Turn], settings: Settings, provider_id: str, model: str,
) -> Outgoing:
    """Запрос собирается заново при каждой отправке (раздел 10.1) и меняет state, как очистка.

    Входные тексты и инструкции очищаются с текущими правилами чата и сохранёнными находками слоёв 4–5;
    в ответах модели заменяются известные значения (FR-8.11). Соседние ходы одной роли склеиваются:
    Anthropic требует чередования. Ответы до первого вопроса пропускаются — первым идёт вопрос.
    """
    def clean(turn, answer, supplied):
        if supplied:
            return sanitize(state, turn.text, settings, answer=True)
        if answer:
            return sanitize(state, turn.text, settings, detectors=(dictionary,))
        return sanitize(state, turn.text, settings, Layers(cached=turn.cached), strict_config=turn.strict_config,
                        item_id=turn.item_id)

    prompt = system_prompt(state.label_style)
    refusal = "Последним в чате должен быть вопрос: вставьте текст и дождитесь очистки"
    if rust is not None:
        result = rust.outgoing_turns(turns, prompt, clean)
        if result is None:
            raise NotSendable(refusal)
        rows, blocked, skipped, elements, counts = result
        instruction, *messages = rows
        system = [instruction[1]]
    else:
        dialogue = [turn.role for turn in turns if turn.role != "system"]
        if not dialogue or dialogue[-1] != "user":
            raise NotSendable(refusal)
        skipped = []
        system = [prompt]
        messages = []
        blocked = 0
        elements = {}
        counts = {}
        for number, turn in enumerate(turns):
            answer = turn.role == "assistant"
            if answer and not messages:
                skipped.append(number)
                continue
            result = clean(turn, answer, answer and turn.user_supplied)
            # Эхо ранее отправленной замены в ответе модели не держит отправку (FR-8.11).
            if not answer or turn.user_supplied:
                blocked += len(result.blocked_surrogates)
            if not answer:
                counts[number] = len(result.spans)
            blocked += len(result.blocked)
            elements[number] = result.sanitized
            if turn.role == "system":
                system.append(result.sanitized)
            elif messages and messages[-1][0] == turn.role:
                messages[-1][1] += "\n\n" + result.sanitized
            else:
                messages.append([turn.role, result.sanitized])
    context = OutgoingContext(
        state.chat_id, provider_id, model, "\n\n".join(system),
        tuple(OutMessage(role, text) for role, text in messages),
    )
    # Утечки — по итоговым текстам: проверяется ровно то, что уйдёт (SEC-2).
    leaks = [(-1, leak) for leak in leakcheck.check(context.system, state, settings)]
    leaks += [
        (number, leak) for number, message in enumerate(context.messages)
        for leak in leakcheck.check(message.text, state, settings)
    ]
    return Outgoing(context, leaks, blocked, skipped, elements, counts)


@dataclass(frozen=True)
class AgentOutgoing:
    """Запрос шлюза агентов к провайдеру (спецификация 2026-10-28, раздел 5). Создаётся только в этом модуле (SEC-1): у
    egress.forward другого входа нет. checked — новые и служебные строки: их egress проверяет на утечки ещё раз (SEC-2);
    блоки, повторённые из журнала отправленного, не проверяются (7.3)."""

    chat_id: str
    provider_id: str
    path: str                                   # путь у провайдера: /v1/messages, /chat/completions, /responses…
    query: str
    headers: tuple[tuple[str, str], ...] = field(repr=False)        # бывает токен подписки агента
    body: bytes
    checked: tuple[str, ...]
    protocol: str = ""
    frozen: tuple[str, ...] = ()


def checked_leaks(checked: list[str] | tuple[str, ...], state: ChatState, settings: Settings) -> list[Leak]:
    """Утечки в строках одним проходом: таблица чата собирается один раз, а не на каждую строку. Разделитель — знак NUL
    между переводами строк: пробельные знаки нормализация сводит в один пробел, и через пустую строку написание из двух
    слов тянулось бы («Анна» в конце одной строки и «Смирнова» в начале следующей); NUL не пробел и не буква, поэтому
    находки на стыке строк не бывает."""
    return leakcheck.check(_CHECKED_SEPARATOR.join(checked), state, settings) if checked else []


def build_agent_outgoing(
    state: ChatState, settings: Settings, *, chat_id: str, provider_id: str, path: str, query: str,
    headers: Mapping[str, str], allowed: frozenset[str], prefixes: tuple[str, ...] = (), body: dict, checked: list[str],
    protocol: str = "", frozen: tuple[str, ...] = (),
) -> tuple[AgentOutgoing, list[Leak]]:
    """Заголовки агента — только из списка протокола (allowed) и с его началами имён (prefixes); остальные отбрасываются,
    ключи агента и X-Cleaner-Key тоже. Значение не из ASCII заголовком HTTP не отправить — такой заголовок отбрасывается,
    а не роняет запрос."""
    query, _ = agent_transport(query, (), path)
    if rust is not None:
        kept = tuple(rust.agent_headers(list(headers.items()), set(allowed), prefixes))
        raw = rust.agent_json(body)
    else:
        kept = tuple(
            (name.lower(), value) for name, value in headers.items()
            if (name.lower() in allowed or name.lower().startswith(prefixes)) and value.isascii()
        )
        raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    _, transport = agent_transport(query, kept, path)
    if protocol:
        from cleaner.core.agent.coverage import checked as body_checked
        checked = [*checked, *body_checked(body, protocol, frozen)]
    out = AgentOutgoing(chat_id, provider_id, path, query, kept, raw, (*checked, *transport), protocol, frozen)
    return out, checked_leaks(out.checked, state, settings)


def agent_transport(query: str, headers: Iterable[tuple[str, str]], path: str) -> tuple[str, tuple[str, ...]]:
    """SEC-2 covers decoded query fields and forwarded headers, including their names. Provider credentials are a
    separate channel: Authorization is supplied only for the pinned subscription endpoint and is never inspected or
    recorded as user content. The sole supported query switch is Anthropic's beta=true|false."""
    if rust is not None:
        canonical, checked = rust.agent_transport(query, list(headers), path)
        return canonical, tuple(checked)
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=16)
    except (ValueError, UnicodeError):
        raise ValueError("unsupported_query") from None
    if any(name != "beta" or value not in ("true", "false") or not path.startswith("/v1/messages") for name, value in pairs):
        raise ValueError("unsupported_query")
    if len(pairs) > 1:
        raise ValueError("unsupported_query")
    checked = [part for pair in pairs for part in pair]
    checked += [part for name, value in headers if name.lower() != "authorization" for part in (name, value)]
    return urlencode(pairs), tuple(checked)


def probe_context(provider_id: str, model: str) -> OutgoingContext:
    """Проверка подключения (FR-8.2): постоянный текст, без данных пользователя."""
    return OutgoingContext("", provider_id, model, "", (OutMessage("user", "Ответь одним словом: готово"),))
