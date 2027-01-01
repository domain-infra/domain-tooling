"""Local consumer state under a private directory owned by the operating identity."""

import os
import sqlite3
import stat
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from domain_config.statements import check


@contextmanager
def transaction(path: Path, role: int, *, create: bool = False) -> Generator[sqlite3.Connection]:
    """Separate stores by purpose and version. Never recreate lost state during a poll."""
    folder = path.parent.lstat()
    check(
        path.is_absolute()
        and path.parent.resolve() == path.parent
        and folder.st_mode == stat.S_IFDIR | 0o700
        and folder.st_uid == os.geteuid()
    )
    flags = os.O_CREAT | os.O_EXCL if create else 0
    fd = os.open(path, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | flags, 0o600)
    try:
        info = os.fstat(fd)
        check(
            info.st_mode == stat.S_IFREG | 0o600
            and info.st_uid == os.geteuid()
            and info.st_nlink == 1
        )
    finally:
        os.close(fd)
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=2)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA max_page_count=8192")
        db.execute("BEGIN IMMEDIATE")
        if create:
            db.execute(f"PRAGMA application_id={role}")
            db.execute("PRAGMA user_version=1")
        check(
            db.execute("PRAGMA application_id").fetchone()[0] == role
            and db.execute("PRAGMA user_version").fetchone()[0] == 1
        )
        yield db
        db.commit()
    finally:
        db.close()
