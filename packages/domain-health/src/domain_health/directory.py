"""An independent POSIX directory per publisher, including read-only monitor mounts."""

import fcntl
import os
import stat
from collections.abc import Generator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from domain_health.records import MAX_BYTES, require
from domain_health.storage import Conflict, Unavailable

OBJECT = "health.json"


@contextmanager
def directory(path: Path) -> Generator[int]:
    """The administrator supplies an absolute path under trusted parents."""
    if not path.is_absolute():
        raise Unavailable
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_mode & 0o022:
                raise Unavailable
            yield fd
        finally:
            os.close(fd)
    except OSError:
        raise Unavailable from None


def read_at(folder: int) -> bytes | None:
    try:
        fd = os.open(OBJECT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink <= 1 and not info.st_mode & 0o027)
        require(0 < info.st_size <= MAX_BYTES)
        data = stream.read(MAX_BYTES + 1)
        require(len(data) == info.st_size)
        return data


@dataclass(frozen=True, slots=True)
class Directory:
    """Storage permissions grant access. No discovery or administrative credentials."""

    path: Path

    def read(self) -> bytes | None:
        with directory(self.path) as folder:
            return read_at(folder)

    def replace(self, expected: bytes | None, data: bytes) -> None:
        require(type(data) is bytes and 0 < len(data) <= MAX_BYTES)
        with directory(self.path) as folder:
            fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if read_at(folder) != expected:
                raise Conflict
            name = ".pending-" + uuid4().hex
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fchmod(fd, 0o640)
                    os.fsync(fd)
                os.replace(name, OBJECT, src_dir_fd=folder, dst_dir_fd=folder)
                os.fsync(folder)
            finally:
                with suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=folder)
