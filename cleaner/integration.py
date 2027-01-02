"""Text requests from applications: explicit preview, single-use receipt and browser-safe answers.

The client owns its history. Cleaner keeps the context's encrypted replacement table; the preview
receipt carries the history encrypted with that context's key and expires after ten minutes.
Sending uses the ordinary pipeline and egress, never the agent gateway's terminal restoration.
"""
from __future__ import annotations

from cleaner.native import rust
from cleaner.service import LAYERS as LAYERS
from cleaner.service import ChatService

RECEIPT_SECONDS = rust.RECEIPT_SECONDS


_receipt = rust.studio_receipt
provider_for = rust.studio_provider


class IntegrationService(ChatService):
    """Shares ChatService's repository, engines, admission and send pool (created with from_service)."""

    @classmethod
    def from_service(cls, service: ChatService):
        result = cls.__new__(cls)
        result.__dict__ = service.__dict__
        return result

    _local_binding = staticmethod(rust.studio_local_binding)

    def prepare_local_request(self, chat_id, user_id, key, messages, *, receipt_limit: int):
        return rust.studio_prepare(self, chat_id, user_id, key, messages, None, (), receipt_limit)

    def send_local_request(self, chat_id, user_id, key, receipt):
        return rust.studio_send(self, chat_id, user_id, key, receipt, True)

    def _require_active_key(self, key_id: str, user_id: str):
        return rust.active_sender(self, user_id, key_id)

    def _build_request(self, state, settings, messages, provider, model, layers, cached=None):
        return rust.studio_build(state, settings, messages, provider, model, layers, cached)

    def prepare_request(self, chat_id: str, user_id: str, key, model: str, messages: list[dict], rules=(), *,
                        receipt_limit: int | None = None):
        return rust.studio_prepare(self, chat_id, user_id, key, messages, model, rules, receipt_limit)

    def send_request(self, chat_id: str, user_id: str, key, receipt: str) -> tuple[str, str]:
        return rust.studio_send(self, chat_id, user_id, key, receipt, False)
