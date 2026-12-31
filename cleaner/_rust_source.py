"""Build paths and the source fingerprint used by the Rust extension."""
import hashlib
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
