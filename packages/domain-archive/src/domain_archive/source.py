"""Read a fenced, owner-selected tree through directory descriptors."""

import os
import stat
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from .model import Limits, require

READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
DIRECTORY = READ | os.O_DIRECTORY


def private_directory(path: Path) -> None:
    require(path.is_absolute() and path.resolve(strict=True) == path)
    info = path.lstat()
    require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFDIR | 0o700)


def checked_file(path: Path, *, private: bool) -> os.stat_result:
    require(path.is_absolute() and path.resolve(strict=True) == path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size > 0 and not info.st_mode & 0o022)
    if private:
        require(info.st_uid == os.geteuid() and info.st_nlink == 1 and not info.st_mode & 0o077)
    return info


def empty_target(path: Path) -> None:
    private_directory(path.parent)
    require(path.name not in ("", ".", "..") and not path.exists() and not path.is_symlink())


def validate_name(name: str) -> None:
    parts = name.split("/")
    require(1 <= len(parts) <= 64 and len(name.encode("utf-8")) <= 4096)
    require(
        all(
            p not in ("", ".", "..")
            and p.isprintable()
            and "\\" not in p
            and len(p.encode("utf-8")) <= 255
            for p in parts
        )
    )


def signature(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_ctime_ns,
        info.st_mtime_ns,
    )


@contextmanager
def descriptor(path: str, flags: int, parent: int | None = None) -> Generator[int, None, None]:
    fd = os.open(path, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


type Item = tuple[str, int, int, BinaryIO | None]


def sources(root: Path, limits: Limits) -> Generator[Item, None, None]:
    """Use one open file at a time. Reject links, special files and concurrent changes."""
    remaining = limits.entries
    available = limits.payload

    def visit(fd: int, prefix: str) -> Generator[Item, None, None]:
        nonlocal remaining, available
        start = os.fstat(fd)
        names: list[str] = []
        with os.scandir(fd) as entries:
            for entry in entries:
                remaining -= 1
                require(remaining >= 0)
                names.append(entry.name)
        for name in sorted(names):
            relative = prefix + name
            validate_name(relative)
            before = os.stat(name, dir_fd=fd, follow_symlinks=False)
            directory = stat.S_ISDIR(before.st_mode)
            require(
                before.st_dev == start.st_dev
                and (directory or (stat.S_ISREG(before.st_mode) and before.st_nlink == 1))
            )
            with descriptor(name, DIRECTORY if directory else READ, fd) as child:
                require(signature(before) == signature(os.fstat(child)))
                if directory:
                    yield (relative, 0o700, 0, None)
                    yield from visit(child, relative + "/")
                else:
                    available -= before.st_size
                    require(available >= 0)
                    with os.fdopen(child, "rb", closefd=False) as stream:
                        yield (
                            relative,
                            0o700 if before.st_mode & 0o100 else 0o600,
                            before.st_size,
                            stream,
                        )
                require(signature(before) == signature(os.fstat(child)))
        require(signature(start) == signature(os.fstat(fd)))

    private_directory(root)
    with descriptor(str(root), DIRECTORY) as fd:
        yield from visit(fd, "")
        require(signature(root.lstat()) == signature(os.fstat(fd)))
