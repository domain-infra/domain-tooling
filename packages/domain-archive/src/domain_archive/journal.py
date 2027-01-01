"""Private local checkpoints. Only the owner may reconcile an unknown creation."""

import fcntl
import os
import sqlite3
from collections.abc import Generator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import TypedDict

from .model import Refused, require
from .source import (
    DIRECTORY,
    READ,
    checked_file,
    descriptor,
    empty_target,
    private_directory,
    signature,
)

SCHEMA = 1
PAGES = 4096


class Part(TypedDict):
    PartNumber: int
    ETag: str


def token(value: object, limit: int = 1024) -> str:
    require(
        type(value) is str
        and 0 < len(value) <= limit
        and value.isascii()
        and value.isprintable()
        and value == value.strip()
    )
    return str(value)


class Journal:
    def __init__(self, db: sqlite3.Connection, binding: bytes, count: int) -> None:
        self._db = db
        [(actual, phase, reference)] = db.execute(
            "SELECT binding, phase, reference FROM job LIMIT 2"
        )
        require(
            actual == binding and phase in ("ready", "creating", "sending", "completing", "stored")
        )
        self.phase: str = phase
        self.reference = token(reference) if phase in ("sending", "completing", "stored") else ""
        require(self.reference == reference)
        self.parts: list[Part] = []
        for number, tag in db.execute("SELECT number, etag FROM part ORDER BY number LIMIT 10001"):
            require(number == len(self.parts) + 1 and number <= count)
            self.parts.append(Part(PartNumber=number, ETag=token(tag, 256)))
        if phase in ("ready", "creating"):
            require(not self.parts)
        if phase in ("completing", "stored"):
            require(len(self.parts) == count)

    def advance(self, phase: str, reference: str = "") -> None:
        with self._db:
            cursor = self._db.execute(
                "UPDATE job SET phase=?,reference=? WHERE phase=?", (phase, reference, self.phase)
            )
            require(cursor.rowcount == 1)
        self.phase, self.reference = phase, reference

    def acknowledge(self, tag: str) -> None:
        number = len(self.parts) + 1
        with self._db:
            self._db.execute("INSERT INTO part VALUES (?,?)", (number, tag))
        self.parts.append(Part(PartNumber=number, ETag=tag))


@contextmanager
def database(path: Path, *, new: bool) -> Generator[sqlite3.Connection, None, None]:
    private_directory(path.parent)
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = path.with_name(path.name + suffix)
        require(not sidecar.is_symlink())
        if sidecar.exists():
            require(not new and suffix == "-journal")
            require(checked_file(sidecar, private=True).st_size <= PAGES * 8192)
    if new:
        empty_target(path)
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL
    else:
        checked_file(path, private=True)
        flags = READ
    with closing(os.fdopen(os.open(path, flags, 0o600), "rb")) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(lock.fileno())
        require(signature(info) == signature(path.lstat()) and info.st_size <= PAGES * 4096)
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=0)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA page_size=4096")
            require(db.execute("PRAGMA page_size").fetchone() == (4096,))
            require(db.execute(f"PRAGMA max_page_count={PAGES}").fetchone() == (PAGES,))
            require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",))
            if not new:
                require(db.execute("PRAGMA user_version").fetchone() == (SCHEMA,))
                require(db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",))
            yield db


def initialize(path: Path, binding: bytes) -> None:
    try:
        with database(path, new=True) as db, db:
            db.execute(f"PRAGMA user_version={SCHEMA}")
            db.execute(
                "CREATE TABLE job(binding BLOB NOT NULL,phase TEXT NOT NULL,reference TEXT NOT NULL) STRICT"
            )
            db.execute("CREATE TABLE part(number INTEGER PRIMARY KEY,etag TEXT NOT NULL) STRICT")
            db.execute("INSERT INTO job VALUES (?, 'ready','')", (binding,))
        with descriptor(str(path.parent), DIRECTORY) as fd:
            os.fsync(fd)
    except Exception:
        raise Refused("Archive checkpoint creation refused") from None
