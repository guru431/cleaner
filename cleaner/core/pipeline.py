"""Конвейер очистки: слои → объединение → сущности → очищенный текст → проверка утечек.
Здесь же — сборка исходящего запроса к облачной модели (раздел 10.1)."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from types import ModuleType, SimpleNamespace
from typing import Protocol

from cleaner.core import leakcheck, restore, surrogates
from cleaner.core.detect import dictionary, infra, ner, orgs, rules, secrets
from cleaner.core.detect import credentials
from cleaner.core.detect.base import DetectContext, Detector, StrictConfigError
from cleaner.core.detect.merge import MergedSpan, merge
from cleaner.core.entities import labels, ops
from cleaner.core.entities.resolve import ResolvedSpan, Resolver, name_parts, name_rules
from cleaner.core.leakcheck import Leak
from cleaner.core.types import STRICTNESS, ChatState, EntityType, Policy, Settings, Span
from cleaner.native import rust

DETECTORS = (rules, secrets, infra, dictionary, orgs, credentials)

# Второй проход ищет написания сущностей, найденных в этом же тексте; третий — страховка.
_MAX_PASSES = 3

_CHECKED_SEPARATOR = "\n\x00\n"         # между строками одного прохода проверки утечек (checked_leaks)


def _native_outside(
    text: str, spans: list[MergedSpan], ranges: list[tuple[int, int]], ctx: DetectContext,
    originals: Callable[[str], str],
) -> list[MergedSpan]:
    rules = name_rules((value, type_) for value, type_, _ in ctx.manual)
    return rust.outside_spans(
        text, spans, ranges, ctx, (STRICTNESS, STRICTNESS[Policy.BLOCK]),
        (lambda value: infra.well_known(value, ctx), lambda value, precedes: name_parts(value, precedes, rules), originals),
        (EntityType, MergedSpan, replace),
    )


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
    held: tuple[EntityType, ...] = ()       # у выданной замены — типы её сущностей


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


def pasted_notices(state: ChatState, settings: Settings, hits: list[surrogates.Hit]) -> list[Notice]:
    """Проверка владельцев подмен и вложенных типов по политике на момент выдачи (FR-5.9)."""
    return rust.pasted_notices(
        state, settings, hits, ops.open_values(state, settings), (surrogates.Finder, EntityType, Notice),
    )


def sanitize(
    state: ChatState, text: str, settings: Settings, layers: Layers = Layers(),
    detectors: tuple[ModuleType, ...] = DETECTORS, *, strict_config: bool = False, item_id: str = "",
    answer: bool = False,
) -> SanitizeResult:
    """Заменяет чувствительные фрагменты и обновляет state. Исключения слоёв не перехватываются (FR-3.7).
    detectors — слои 1–3; у ответа модели в исходящем запросе — только известные значения (FR-8.11)."""
    from cleaner.core.cache import lease_of

    api = SimpleNamespace(
        stable=(secrets, orgs, credentials), rules=rules, limit=_MAX_PASSES, detect_config=secrets.detect_config,
        span=Span, notice=Notice, kind=EntityType, result=SanitizeResult, strict_error=StrictConfigError,
        context=DetectContext, lease=lease_of, domains=labels.domain_labels, unmasked=ops.unmasked,
        visible=ner.visible, originals=restore.originals, finder=surrogates.Finder, merge=merge,
        outside=_native_outside, resolver=Resolver, opened=ops.open_values, leaks=leakcheck.check,
    )
    return rust.sanitize_chat(state, text, settings, layers, detectors, (strict_config, item_id, answer), api)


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
        return rust.outgoing_digest(self.provider_id, self.model, self.system,
                                    [(m.role, m.text) for m in self.messages], self.connection_binding)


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
    result = rust.outgoing_turns(turns, system_prompt(state.label_style), state, settings,
                                 (sanitize, dictionary, Layers, OutMessage, leakcheck.check))
    if result is None:
        raise NotSendable("Последним в чате должен быть вопрос: вставьте текст и дождитесь очистки")
    system, messages, leaks, blocked, skipped, elements, counts = result
    context = OutgoingContext(state.chat_id, provider_id, model, system, messages)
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
    query, kept, raw, fields = rust.agent_envelope(
        path, query, list(headers.items()), (allowed, prefixes), body, checked, (protocol, frozen),
    )
    out = AgentOutgoing(chat_id, provider_id, path, query, kept, raw, fields, protocol, frozen)
    return out, checked_leaks(out.checked, state, settings)


def agent_transport(query: str, headers: Iterable[tuple[str, str]], path: str) -> tuple[str, tuple[str, ...]]:
    """SEC-2 covers decoded query fields and forwarded headers, including their names. Provider credentials are a
    separate channel: Authorization is supplied only for the pinned subscription endpoint and is never inspected or
    recorded as user content. The sole supported query switch is Anthropic's beta=true|false."""
    canonical, checked = rust.agent_transport(query, list(headers), path)
    return canonical, tuple(checked)


def probe_context(provider_id: str, model: str) -> OutgoingContext:
    """Проверка подключения (FR-8.2): постоянный текст, без данных пользователя."""
    return OutgoingContext("", provider_id, model, "", (OutMessage("user", "Ответь одним словом: готово"),))
