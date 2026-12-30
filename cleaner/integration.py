"""Text requests from applications: explicit preview, single-use receipt and browser-safe answers.

The client owns its history. Cleaner keeps the context's encrypted replacement table; the preview
receipt carries the history encrypted with that context's key and expires after ten minutes.
Sending uses the ordinary pipeline and egress, never the agent gateway's terminal restoration.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from collections import Counter
from dataclasses import asdict

from cleaner.core.detect.base import DetectorError
from cleaner.core.entities import ops
from cleaner.core.pipeline import Layers, Turn, build_outgoing, local_context, sanitize
from cleaner.core.types import STRICTNESS, EntityType, Span
from cleaner.native import rust
from cleaner.service import LAYERS, ChatService, EditRefused, SendRefused, TextTooLong, _stricter, admitted, link
from cleaner.storage import crypto
from cleaner.storage.repo import Item, StaleState

RECEIPT_SECONDS = 600


def _expires_at(payload: dict) -> str:
    return datetime.fromtimestamp(payload["expires"], timezone.utc).isoformat()


def _receipt(secret: bytes, chat_id: str, payload: dict) -> str:
    raw = (rust.agent_json(payload) if rust is not None
           else json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode())
    return crypto.seal_receipt(secret, raw, f"request:{chat_id}")


def provider_for(repo, key, model: str | None = None):
    access = key.upstream or ""
    provider = repo.provider(access.removeprefix("provider:")) if access.startswith("provider:") else None
    if provider is None or not provider.enabled:
        raise SendRefused("Для подключения Studio нужен ключ Cleaner с доступом к облачному подключению")
    models = provider.allowed_models(key.models)
    if model is not None and model not in models:
        raise SendRefused("Модель недоступна этому ключу Cleaner")
    return provider, models


def _binding(provider) -> str:
    # A provider edit, including credential rotation, invalidates an already shown preview.
    return provider.binding()


class IntegrationService(ChatService):
    """Shares ChatService's repository, engines, admission and send pool (created with from_service)."""

    @classmethod
    def from_service(cls, service: ChatService):
        result = object.__new__(cls)
        result.__dict__ = service.__dict__
        return result

    def _local_client(self):
        if self.engines is None:
            raise SendRefused("Локальная модель не подключена")
        return self.engines.client()  # Revalidates SEC-12; credentials stay on the server.

    @staticmethod
    def _local_binding(client):
        return hashlib.sha256(json.dumps(asdict(client.config), sort_keys=True).encode()).hexdigest()

    @admitted("text")
    def prepare_local_request(self, chat_id, user_id, key, messages, *, receipt_limit: int):
        self._check_length("".join(m["content"] for m in messages))
        client = self._local_client()
        payload = {"mode": "local", "key": key.id, "messages": messages,
                   "expires": self.repo.clock.now().timestamp() + RECEIPT_SECONDS, "local": self._local_binding(client)}
        receipt = ""

        def validate() -> None:
            nonlocal receipt
            payload["version"] = self.repo.chat_version(chat_id) + 1
            receipt = _receipt(self.repo.chat_secret(chat_id), chat_id, payload)
            if len(receipt) > receipt_limit:
                raise TextTooLong("Локальная квитанция превышает предел отправки: сократите историю запроса")

        self._apply(chat_id, lambda state, items, settings: ([], []), validate=validate)
        self.repo.audit("request_prepared", user_id, chat_id, route="local", messages=len(messages))
        return {"receipt": receipt, "expires_at": _expires_at(payload), "deliverable": True, "messages": messages, "counts": {}, "replacements": [],
                "blocked": 0, "leaks": 0, "destination": {"url": client.config.base_url, "model": client.config.model},
                "route": "local", "originals": True}

    def send_local_request(self, chat_id, user_id, key, receipt):
        try:
            raw, fingerprint = crypto.open_receipt(self.repo.chat_secret(chat_id), receipt, f"request:{chat_id}")
            payload = json.loads(raw)
        except (ValueError, crypto.CryptoError):
            raise SendRefused("Предпросмотр недействителен", code="receipt_invalid") from None
        if payload.get("mode") != "local" or payload["key"] != key.id:
            raise SendRefused("Предпросмотр недействителен", code="receipt_invalid")
        if payload["expires"] <= self.repo.clock.now().timestamp():
            raise SendRefused("Предпросмотр истёк: проверьте запрос ещё раз", code="receipt_expired")
        accepted = self.repo.accepted_request(chat_id, fingerprint, source="local")
        if accepted is not None:
            return accepted
        try:
            item = self._send_local_prepared(chat_id, user_id, payload, fingerprint)
        except (EditRefused, SendRefused, StaleState):
            accepted = self.repo.accepted_request(chat_id, fingerprint, source="local")
            if accepted is None:
                raise
            return accepted
        return item.id, self.repo.item_status(chat_id, item.id) or item.status

    def _require_active_key(self, key_id: str, user_id: str):
        key = self.repo.api_key(key_id)
        user = self.repo.user(user_id)
        if key is None or key.disabled or key.user_id != user_id or user is None or user.disabled:
            raise SendRefused("Ключ отключён: проверьте запрос ещё раз")
        if user.auth_source == "studio" and not self.repo.studio_key_enabled(user.id, self.studio_issuer):
            raise SendRefused("Ключ отключён: проверьте запрос ещё раз")
        return key

    @admitted("local")
    def _send_local_prepared(self, chat_id, user_id, payload, fingerprint):
        self.require_no_transfer(chat_id)
        client = self._local_client()
        if payload["local"] != self._local_binding(client):
            raise SendRefused("Локальное подключение или предпросмотр изменились: проверьте запрос ещё раз", code="receipt_changed")
        messages = payload["messages"]
        context = local_context(chat_id, client.config.model, messages)
        item_id = uuid.uuid4().hex

        def current_client():
            self._require_active_key(payload["key"], user_id)
            try:
                active_client = self._local_client()
            except DetectorError:
                raise SendRefused("Локальное подключение изменилось: проверьте запрос ещё раз", code="receipt_changed") from None
            if payload["local"] != self._local_binding(active_client):
                raise SendRefused("Локальное подключение изменилось: проверьте запрос ещё раз", code="receipt_changed")
            return active_client

        def work(state, items, settings):
            if any(i.kind == "answer" and i.status in ("running", "queued") for i in items):
                raise SendRefused("Предыдущий ответ ещё идёт", code="answer_pending")
            return [Item(item_id, 0, "answer", "", None, source="local", status="running",
                         meta={"model": client.config.model, "receipt_hash": fingerprint})], []

        self.live.start(item_id)
        try:
            [item] = self._apply(chat_id, work, expected=payload["version"],
                                 validate=lambda: self.require_no_transfer(chat_id))
        except BaseException:
            self.live.finish(item_id)
            raise
        self._submit(self.send_submit, self.run_send, chat_id, item.id, user_id, context, None, 0, current_client,
                     {"messages": len(messages), "via": "api"})        # local_answer — когда задание началось
        return item

    def _build_request(self, state, settings, messages, provider, model, layers, cached=None):
        if rust is not None:
            def clean(text, hits):
                return sanitize(state, text, settings, layers if hits is None else Layers(cached=hits))

            turns, models, replacements, blocked = rust.studio_turns(messages, state, clean, Turn, Span, EntityType, cached)
        else:
            turns, models, replacements, blocked = self._request_turns(state, settings, messages, layers, cached)
            models = [[asdict(span) for span in found] for found in models]
        outgoing = build_outgoing(state, turns, settings, provider.id, model)
        outgoing.blocked = max(outgoing.blocked, blocked)
        return outgoing, models, replacements

    @staticmethod
    def _request_turns(state, settings, messages, layers, cached):
        models = []
        for number, message in enumerate(messages):
            found = None if cached is None else tuple(
                Span(**(span | {"type": EntityType(span["type"])})) for span in cached[number]
            )
            result = sanitize(state, message["content"], settings, layers if found is None else Layers(cached=found))
            models.append(tuple(result.model_spans))
        # Later messages can teach the dictionary shorter forms that also occur in earlier messages.
        turns, replacements = [], []
        blocked = 0
        for number, (message, found) in enumerate(zip(messages, models)):
            result = sanitize(state, message["content"], settings, Layers(cached=found))
            blocked += len(result.blocked) + len(result.blocked_surrogates)
            replacements.extend({
                "message": number, "start": span.start, "end": span.end,
                "type": state.entities[span.entity_id].type.value, "replacement": span.surrogate,
            } for span in result.spans)
            turns.append(Turn(message["role"],
                              result.sanitized if message["role"] == "assistant" else message["content"],
                              found))
        return turns, models, replacements, blocked

    @admitted("text")
    def prepare_request(self, chat_id: str, user_id: str, key, model: str, messages: list[dict], rules=(), *,
                        receipt_limit: int | None = None):
        self._check_length("".join(message["content"] for message in messages))
        if next((m["role"] for m in messages if m["role"] != "system"), "") != "user":
            raise SendRefused("Первым сообщением после инструкции должен быть вопрос")
        provider, _ = provider_for(self.repo, key, model)
        layers, ran = self._live_layers(chat_id)
        prepared = {}

        def work(state, items, settings):
            cache = None
            if rules:
                # Discover strict policies before accepting a manual enclosing replacement.
                _, cache, _ = self._build_request(state, settings, messages, provider, model, layers)
                if rust is not None:
                    def level(kind):
                        return STRICTNESS.get(settings.policies.get(kind), 0)

                    reason = rust.studio_rule_check(
                        [m["content"] for m in messages],
                        [(r["value"], level(EntityType(r["type"] or "TERM")) if r["action"] == "mask" else None)
                         for r in rules],
                        [(level(e.type), e.forms) for e in state.entities.values()],
                    )
                    if reason == "missing":
                        raise SendRefused("Фрагмента для правки нет в текущем запросе")
                    if reason:
                        raise SendRefused("Правка ослабляет политику найденного типа: выберите более строгий тип")
            for rule in rules:
                if rust is None and not any(rule["value"] in message["content"] for message in messages):
                    raise SendRefused("Фрагмента для правки нет в текущем запросе")
                if rule["action"] == "mask":
                    wanted = EntityType(rule["type"] or "TERM")
                    if rust is None and any(_stricter(settings, entity.type, wanted) and any(
                        form.lower() in rule["value"].lower() or rule["value"].lower() in form.lower()
                        for form in entity.forms
                    ) for entity in state.entities.values()):
                        raise SendRefused("Правка ослабляет политику найденного типа: выберите более строгий тип")
                    ops.mask(state, rule["value"], wanted)
                else:
                    ops.unmask(state, rule["value"])
            outgoing, cached, replacements = self._build_request(state, settings, messages, provider, model, layers, cache)
            prepared.update(outgoing=outgoing, cached=cached, replacements=replacements)
            return [], []

        receipt = ""
        payload = {}

        def validate() -> None:
            nonlocal receipt
            outgoing = prepared["outgoing"]
            payload.update(key=key.id, version=self.repo.chat_version(chat_id) + 1,
                           expires=self.repo.clock.now().timestamp() + RECEIPT_SECONDS,
                           provider=_binding(provider), model=model, messages=messages,
                           cached=prepared["cached"], digest=outgoing.context.digest(), deliverable=outgoing.sendable,
                           layer_snapshot={name: name in ran for name in LAYERS})
            receipt = _receipt(self.repo.chat_secret(chat_id), chat_id, payload)
            if receipt_limit is not None and len(receipt) > receipt_limit:
                raise TextTooLong("Облачная квитанция превышает предел отправки: сократите историю запроса")

        self._apply(chat_id, work, validate=validate)
        outgoing = prepared["outgoing"]
        self.repo.audit("request_prepared", user_id, chat_id, messages=len(messages), layers=ran)
        if rust is not None:
            return rust.studio_preview(outgoing, prepared["replacements"], receipt, _expires_at(payload))
        return {
            "receipt": receipt, "expires_at": _expires_at(payload), "deliverable": outgoing.sendable, "digest": outgoing.context.digest(),
            "messages": ([{"role": "system", "content": outgoing.context.system}] + [
                {"role": message.role, "content": message.text} for message in outgoing.context.messages
            ]) if outgoing.sendable else [],
            "replacements": prepared["replacements"],
            "counts": dict(Counter(row["type"] for row in prepared["replacements"])),
            "leaks": len(outgoing.leaks), "blocked": outgoing.blocked,
        }

    def send_request(self, chat_id: str, user_id: str, key, receipt: str) -> tuple[str, str]:
        try:
            raw, fingerprint = crypto.open_receipt(self.repo.chat_secret(chat_id), receipt, f"request:{chat_id}")
            payload = json.loads(raw)
        except (ValueError, crypto.CryptoError):
            raise SendRefused("Предпросмотр недействителен: проверьте запрос ещё раз", code="receipt_invalid") from None
        if payload["key"] != key.id:
            raise SendRefused("Предпросмотр недействителен", code="receipt_invalid")
        if payload["expires"] <= self.repo.clock.now().timestamp():
            raise SendRefused("Предпросмотр истёк: проверьте запрос ещё раз", code="receipt_expired")
        if payload.get("mode") == "local":
            raise SendRefused("Локальный предпросмотр нельзя отправить в облако", code="receipt_invalid")
        accepted = self.repo.accepted_request(chat_id, fingerprint)
        if accepted is not None:
            return accepted
        if not payload.get("deliverable"):
            raise SendRefused("Предпросмотр не разрешал отправку: проверьте запрос ещё раз", code="receipt_blocked")
        try:
            item = self._send_prepared(chat_id, user_id, key, payload, fingerprint)
        except (EditRefused, SendRefused, StaleState):
            # Другой запрос мог принять эту же квитанцию между чтением и транзакцией.
            accepted = self.repo.accepted_request(chat_id, fingerprint)
            if accepted is None:
                raise
            return accepted
        return item.id, self.repo.item_status(chat_id, item.id) or item.status

    @admitted("send")
    def _send_prepared(self, chat_id: str, user_id: str, key, payload: dict, fingerprint: str) -> Item:
        self.require_no_transfer(chat_id)
        provider, _ = provider_for(self.repo, key, payload["model"])
        if payload["provider"] != _binding(provider):
            raise SendRefused("Подключение или слои изменились: проверьте запрос ещё раз", code="receipt_changed")
        built = {}
        item_id = uuid.uuid4().hex

        def current_provider():
            active_key = self._require_active_key(key.id, user_id)
            return provider_for(self.repo, active_key, payload["model"])[0], payload["model"]

        def validate_layers() -> None:
            if payload.get("layer_snapshot") != self._enabled(chat_id):
                raise SendRefused("Подключение или слои изменились: проверьте запрос ещё раз", code="receipt_changed")

        validate_layers()

        def before_send() -> None:
            validate_layers()
            built["guard"]()

        def validate() -> None:
            self.require_no_transfer(chat_id)
            validate_layers()

        def work(state, items, settings):
            if any(item.kind == "answer" and item.status in ("running", "queued") for item in items):
                raise SendRefused("Предыдущий ответ ещё идёт", code="answer_pending")
            outgoing, _, replacements = self._build_request(
                state, settings, payload["messages"], provider, payload["model"], Layers(), payload["cached"],
            )
            if outgoing.context.digest() != payload["digest"] or not outgoing.sendable:
                raise SendRefused("Запрос изменился или заблокирован: проверьте его ещё раз", code="receipt_changed")
            built.update(context=outgoing.context, count=len(replacements),
                         guard=self._queued_cloud_guard(user_id, provider, payload["model"], settings, current_provider))
            return [Item(item_id, 0, "answer", "", None, source="api", status="running",
                         meta={"provider": provider.name, "model": payload["model"], "in_request": len(replacements),
                               "receipt_hash": fingerprint})], []

        # Как только элемент виден после COMMIT, повтор запроса уже может получить ID и остановить ответ.
        self.live.start(item_id)
        try:
            [item] = self._apply(chat_id, work, expected=payload["version"], validate=validate)
        except BaseException:
            self.live.finish(item_id)
            raise
        sent = {"provider": provider.id, "model": payload["model"], "messages": len(built["context"].messages)}
        self._submit(self.send_submit, self.run_send, chat_id, item.id, user_id,
                     built["context"], link(provider), built["count"], None, sent, before_send)
        return item
