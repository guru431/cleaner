"""SQLite snapshot I/O as cleaner. Only the installer opens the root-owned backup."""
import os
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from typing import BinaryIO


def backup(db: Path, output: BinaryIO) -> None:
    db = db.absolute()
    with tempfile.TemporaryDirectory(dir=db.parent) as tmp:
        snapshot = Path(tmp) / "snapshot"
        snapshot.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as source, closing(sqlite3.connect(snapshot)) as target:
            source.backup(target)
        with snapshot.open("rb") as copy:
            shutil.copyfileobj(copy, output)


def restore(db: Path, source: BinaryIO) -> None:
    db = db.absolute()
    with tempfile.TemporaryDirectory(dir=db.parent) as tmp:
        snapshot = Path(tmp) / "snapshot"
        snapshot.touch(mode=0o600, exist_ok=False)
        with snapshot.open("wb") as copy:
            shutil.copyfileobj(source, copy)
            copy.flush()
            os.fsync(copy.fileno())
        with closing(sqlite3.connect(snapshot.as_uri() + "?immutable=1", uri=True)) as check:
            if not check.execute("PRAGMA user_version").fetchone()[0] or check.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise ValueError("Invalid Cleaner backup")
        if os.name == "posix" and db.exists():
            previous = db.lstat()
            if os.geteuid() == 0:
                os.chown(snapshot, previous.st_uid, previous.st_gid)
            snapshot.chmod(previous.st_mode & 0o600)
        snapshot.replace(db)
        for suffix in ("-wal", "-shm", "-journal"):
            Path(str(db) + suffix).unlink(missing_ok=True)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "backup":
        backup(Path(sys.argv[2]), sys.stdout.buffer)
    elif sys.argv[1] == "restore":
        restore(Path(sys.argv[2]), sys.stdin.buffer)
    else:
        raise SystemExit(2)
