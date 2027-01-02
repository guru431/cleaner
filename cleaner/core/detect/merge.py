"""Объединение пересечений и соседних частей имени перед выдачей замен."""
from cleaner.native import rust

NAME_WORDS = rust.NAME_WORDS
MergedSpan = rust.MergedSpan
merge = rust.merge_findings
