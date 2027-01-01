"""Explicit archive custody. Ordinary paths always select age files."""

import os
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .model import require
from .source import READ, checked_file, descriptor, private_directory, signature


@dataclass(frozen=True, repr=False)
class Passphrase:
    """Owner-supplied independent custody, never a literal argument."""

    path: Path


@contextmanager
def passphrase_fd(material: Passphrase) -> Generator[int, None, None]:
    path = material.path
    private_directory(path.parent)
    before = checked_file(path, private=True)
    require(32 <= before.st_size <= 4096)
    with descriptor(str(path), READ) as fd:
        expected = signature(before)
        require(signature(os.fstat(fd)) == expected)
        contents = os.pread(fd, 4097, 0)
        require(
            len(contents) == before.st_size
            and contents == contents.strip()
            and all(32 <= b <= 126 for b in contents)
        )
        yield fd
        require(signature(os.fstat(fd)) == expected == signature(path.lstat()))
