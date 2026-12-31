"""Загрузка обязательного нативного ядра Rust."""
import importlib.util

from cleaner._rust_source import BINARY, ROOT, source_id


def _load():
    if not BINARY.is_file():
        raise RuntimeError("Ядро Rust не собрано. Выполните python native/build.py")
    spec = importlib.util.spec_from_file_location("_cleaner_core", BINARY)
    if spec is None or spec.loader is None:
        raise RuntimeError("Не удалось загрузить ядро Rust. Выполните python native/build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    stamp = getattr(module, "SOURCE_ID", "")
    if not isinstance(stamp, str) or len(stamp) != 64 or any(char not in "0123456789abcdef" for char in stamp):
        raise RuntimeError("Повреждён отпечаток ядра Rust. Выполните python native/build.py")
    if ROOT.is_dir() and stamp != source_id():
        raise RuntimeError("Устаревшее ядро Rust. Выполните python native/build.py")
    return module


rust = _load()
