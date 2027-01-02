"""Покрытие собственного эталона: только счётчики и явные отметки проверившего."""
from cleaner.native import rust

SCENARIOS = rust.GOLD_SCENARIOS
CHECKS = rust.GOLD_CHECKS
metadata = rust.eval_metadata
matrix = rust.coverage_matrix
independence = rust.eval_independence
