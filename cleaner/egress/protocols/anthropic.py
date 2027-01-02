"""Anthropic-совместимый протокол: POST {адрес}/v1/messages, ответ — события content_block_delta, конец — message_stop."""
from cleaner.native import rust

VERSION = rust.anthropic_provider.version
request = rust.anthropic_provider.request
text = rust.anthropic_provider.text
finished = rust.anthropic_provider.finished
