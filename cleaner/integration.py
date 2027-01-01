"""Text requests from applications: explicit preview, single-use receipt and browser-safe answers.

The client owns its history. Cleaner keeps the context's encrypted replacement table; the preview
receipt carries the history encrypted with that context's key and expires after ten minutes.
Sending uses the ordinary pipeline and egress, never the agent gateway's terminal restoration.
"""
from __future__ import annotations

from datetime import datetime, timezone

from cleaner.native import rust
from cleaner.service import LAYERS as LAYERS
from cleaner.service import ChatService, SendRefused, admitted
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

    _local_binding = staticmethod(rust.studio_local_binding)

    @admitted("text")
    def prepare_local_request(self, chat_id, user_id, key, messages, *, receipt_limit: int):
        return rust.studio_prepare(self, chat_id, user_id, key, messages, None, (), receipt_limit)

    def send_local_request(self, chat_id, user_id, key, receipt):
        return rust.studio_send(self, chat_id, user_id, key, receipt, True)

    def _require_active_key(self, key_id: str, user_id: str):
        return rust.active_sender(self, user_id, key_id)

    @admitted("local")
    def _send_local_prepared(self, chat_id, user_id, payload, fingerprint):
        return rust.studio_dispatch(self, chat_id, user_id, None, payload, fingerprint)

    def _build_request(self, state, settings, messages, provider, model, layers, cached=None):
        return rust.studio_build(state, settings, messages, provider, model, layers, cached)

    @admitted("text")
    def prepare_request(self, chat_id: str, user_id: str, key, model: str, messages: list[dict], rules=(), *,
                        receipt_limit: int | None = None):
        return rust.studio_prepare(self, chat_id, user_id, key, messages, model, rules, receipt_limit)

    def send_request(self, chat_id: str, user_id: str, key, receipt: str) -> tuple[str, str]:
        return rust.studio_send(self, chat_id, user_id, key, receipt, False)

    @admitted("send")
    def _send_prepared(self, chat_id: str, user_id: str, key, payload: dict, fingerprint: str) -> Item:
        return rust.studio_dispatch(self, chat_id, user_id, key, payload, fingerprint)
