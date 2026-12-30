"""Явный выбор ядра. Режим rust не допускает незаметного отката на Python."""
import hashlib
import importlib.util
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1] / "native"
BINARY = ROOT / "target" / ("_cleaner_core.pyd" if sys.platform == "win32" else "_cleaner_core.abi3.so")


def source_id() -> str:
    digest = hashlib.sha256()
    specs = ROOT.parent / "cleaner" / "data" / "model-specs.json"
    digest.update(specs.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    for path in [ROOT / "Cargo.toml", ROOT / "Cargo.lock", *sorted((ROOT / "src").rglob("*.rs"))]:
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return digest.hexdigest()


def _load():
    mode = os.environ.get("CLEANER_CORE", "python")
    if mode == "python":
        return None
    if mode != "rust":
        raise RuntimeError("CLEANER_CORE должен быть python или rust")
    spec = importlib.util.spec_from_file_location("_cleaner_core", BINARY)
    if not BINARY.is_file() or spec is None or spec.loader is None:
        raise RuntimeError("Ядро Rust не собрано. Выполните python native/build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if getattr(module, "SOURCE_ID", None) != source_id():
        raise RuntimeError("Устаревшее ядро Rust. Выполните python native/build.py")
    return module


rust = _load()
