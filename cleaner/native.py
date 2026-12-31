"""Явный выбор ядра. Режим rust не допускает незаметного отката на Python."""
import hashlib
import importlib.util
import os
from pathlib import Path
import sys

PACKAGE = Path(__file__).resolve().parent
ROOT = PACKAGE.parent / "native"
BINARY = PACKAGE / "_native" / ("_cleaner_core.pyd" if sys.platform == "win32" else "_cleaner_core.abi3.so")


def source_id() -> str:
    digest = hashlib.sha256()
    specs = PACKAGE / "data" / "model-specs.json"
    digest.update(specs.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    for path in [ROOT / "Cargo.toml", ROOT / "Cargo.lock", *sorted((ROOT / "src").rglob("*.rs"))]:
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return digest.hexdigest()


def _load():
    mode = os.environ.get("CLEANER_CORE", "rust")
    if mode == "python":
        return None
    if mode != "rust":
        raise RuntimeError("CLEANER_CORE должен быть python или rust")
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
