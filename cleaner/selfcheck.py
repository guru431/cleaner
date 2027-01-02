"""Самопроверка: подложенные значения должны быть скрыты и возвращены."""
from cleaner.native import rust

SECRET = rust.SELFCHECK_SECRET
TEXT = rust.SELFCHECK_TEXT
CANARIES = rust.SELFCHECK_CANARIES
run = rust.cleaning_selfcheck
