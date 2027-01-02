"""Слой 4. Адаптеры моделей в ner_models.py передают находки общему обработчику Rust."""
from __future__ import annotations

from typing import Protocol

from cleaner.core.entities.names import animate, common_nouns
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = rust.NerLayer.name
THRESHOLD = rust.NER_THRESHOLD
ADDRESS_GAP_MAX = rust.ADDRESS_GAP_MAX
Found = rust.Found
NerLayer = rust.NerLayer
windows = rust.model_windows
identifier = rust.model_identifier
visible = rust.visible_model_hits


class Tagger(Protocol):
    def tag(self, text: str, *, progress=None) -> list[Found]: ...
