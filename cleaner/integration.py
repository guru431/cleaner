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
from dataclasses import asdict

from cleaner.core.entities import ops
from cleaner.core.pipeline import Layers, Turn, build_outgoing, local_context, sanitize
from cleaner.core.types import STRICTNESS, EntityType, Span
from cleaner.native import rust
from cleaner.service import LAYERS as LAYERS
from cleaner.service import ChatService, SendRefused, admitted, link
from cleaner.storage import crypto
from cleaner.storage.repo import Item

RECEIPT_SECONDS = 600


def _expires_at(payload: dict) -> str:
    return datetime.fromtimestamp(payload["expires"], timezone.utc).isoformat()


def _receipt(secret: bytes, chat_id: str, payload: dict) -> str:
    raw = rust.agent_json(payload)
    return crypto.seal_receipt(secret, raw, f"request:{chat_id}")


def provider_for(repo, key, model: str | None = None):
    return rust.studio_provider(repo, key, model)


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
        rust.studio_input(messages, self.max_text_chars, True)
        client = self._local_client()
        preview = None

        def validate() -> None:
            nonlocal preview
            preview = rust.studio_issue(self, chat_id, key, messages, client, None, "", (), receipt_limit)

        self._apply(chat_id, lambda state, items, settings: ([], []), validate=validate)
        self.repo.audit("request_prepared", user_id, chat_id, route="local", messages=len(messages))
        return preview

    def send_local_request(self, chat_id, user_id, key, receipt):
        return rust.studio_send(self, chat_id, user_id, key, receipt, True)

    def _require_active_key(self, key_id: str, user_id: str):
        return rust.active_sender(self, user_id, key_id)

    @admitted("local")
    def _send_local_prepared(self, chat_id, user_id, payload, fingerprint):
        self.require_no_transfer(chat_id)
        client = rust.studio_local_client(self, user_id, payload, False)
        messages = payload["messages"]
        context = local_context(chat_id, client.config.model, messages)
        item_id = uuid.uuid4().hex

        def current_client():
            return rust.studio_local_client(self, user_id, payload, True)

        def work(state, items, settings):
            item, _, _ = rust.studio_answer(
                self, item_id, payload, fingerprint, items, state, settings, None, client.config.model,
            )
            return [item], []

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
        def clean(text, hits):
            return sanitize(state, text, settings, layers if hits is None else Layers(cached=hits))

        turns, models, replacements, blocked = rust.studio_turns(messages, state, clean, Turn, Span, EntityType, cached)
        outgoing = build_outgoing(state, turns, settings, provider.id, model)
        outgoing.blocked = max(outgoing.blocked, blocked)
        return outgoing, models, replacements

    @admitted("text")
    def prepare_request(self, chat_id: str, user_id: str, key, model: str, messages: list[dict], rules=(), *,
                        receipt_limit: int | None = None):
        rust.studio_input(messages, self.max_text_chars, False)
        provider, _ = provider_for(self.repo, key, model)
        layers, ran = self._live_layers(chat_id)
        prepared, preview = None, None

        def work(state, items, settings):
            nonlocal prepared
            cache = None
            if rules:
                # Discover strict policies before accepting a manual enclosing replacement.
                _, cache, _ = self._build_request(state, settings, messages, provider, model, layers)
                rust.studio_apply_rules(messages, state, settings, rules, EntityType, STRICTNESS, ops)
            prepared = self._build_request(state, settings, messages, provider, model, layers, cache)
            return [], []

        def validate() -> None:
            nonlocal preview
            preview = rust.studio_issue(self, chat_id, key, messages, provider, prepared, model, ran, receipt_limit)

        self._apply(chat_id, work, validate=validate)
        self.repo.audit("request_prepared", user_id, chat_id, messages=len(messages), layers=ran)
        return preview

    def send_request(self, chat_id: str, user_id: str, key, receipt: str) -> tuple[str, str]:
        return rust.studio_send(self, chat_id, user_id, key, receipt, False)

    @admitted("send")
    def _send_prepared(self, chat_id: str, user_id: str, key, payload: dict, fingerprint: str) -> Item:
        self.require_no_transfer(chat_id)
        provider, _ = provider_for(self.repo, key, payload["model"])
        if payload["provider"] != provider.binding():
            raise SendRefused("Подключение или слои изменились: проверьте запрос ещё раз", code="receipt_changed")
        context, count, guard = None, 0, None
        item_id = uuid.uuid4().hex

        def current_provider():
            active_key = self._require_active_key(key.id, user_id)
            return provider_for(self.repo, active_key, payload["model"])[0], payload["model"]

        rust.studio_layers(self, chat_id, payload)

        def before_send() -> None:
            rust.studio_layers(self, chat_id, payload)
            guard()

        def validate() -> None:
            self.require_no_transfer(chat_id)
            rust.studio_layers(self, chat_id, payload)

        def work(state, items, settings):
            nonlocal context, count, guard
            item, context, count = rust.studio_answer(
                self, item_id, payload, fingerprint, items, state, settings, provider, payload["model"],
            )
            guard = self._queued_cloud_guard(user_id, provider, payload["model"], settings, current_provider)
            return [item], []

        # Как только элемент виден после COMMIT, повтор запроса уже может получить ID и остановить ответ.
        self.live.start(item_id)
        try:
            [item] = self._apply(chat_id, work, expected=payload["version"], validate=validate)
        except BaseException:
            self.live.finish(item_id)
            raise
        sent = {"provider": provider.id, "model": payload["model"], "messages": len(context.messages)}
        self._submit(self.send_submit, self.run_send, chat_id, item.id, user_id,
                     context, link(provider), count, None, sent, before_send)
        return item
