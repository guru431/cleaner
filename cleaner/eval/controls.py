"""Synthetic controls for unnecessary redaction and for the clean–restore cycle."""
from cleaner.native import rust

negatives = rust.eval_negatives
restoration = rust.eval_restoration
variants = rust.eval_variants
