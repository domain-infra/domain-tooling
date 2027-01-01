"""Private recovery inputs and independent catalog custody."""

import hashlib
import os
import stat
import tempfile
import tomllib
from pathlib import Path

from domain_config import Location, text
from domain_config.statements import check

from .restic import Repository, private_folder
from .snapshots import MAX_CATALOG, Catalog


def protected(path: Path, limit: int) -> bytes:
    private_folder(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        check(
            info.st_uid == os.geteuid()
            and info.st_mode == stat.S_IFREG | 0o600
            and info.st_nlink == 1
            and 0 < info.st_size <= limit
        )
        data = stream.read(limit + 1)
        check(len(data) == info.st_size)
        return data


def provisioned(root: Path, executable: Path = Path("/usr/local/bin/restic")) -> Repository:
    """Verify host authority before entering any subordinate user mapping."""
    doc = tomllib.loads(protected(root / "storage.toml", 4096).decode("utf-8"))
    check(
        set(doc) == {"domain", "subject", "endpoint", "bucket", "restic_sha256", "lab", "timeout"}
    )
    check(executable.is_absolute() and executable.resolve(strict=True) == executable)
    for part in (executable, *executable.parents):
        info = part.lstat()
        check(info.st_uid == 0 and not info.st_mode & 0o022)
    check(executable.is_file() and os.access(executable, os.X_OK))
    with executable.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == doc["restic_sha256"])
    check(type(doc["lab"]) is bool and type(doc["timeout"]) is int and 0 < doc["timeout"] <= 86400)
    repo = Repository(
        text(doc["domain"]),
        text(doc["subject"]),
        Location(text(doc["endpoint"]), text(doc["bucket"])),
        executable,
        root / "grant",
        root / "password",
        root / "scratch",
        doc["timeout"],
        lab=doc["lab"],
    )
    repo.address()
    private_folder(repo.scratch)
    return repo


def approved(path: Path, digest: str) -> Catalog:
    data = protected(path, MAX_CATALOG)
    check(hashlib.sha256(data).hexdigest() == digest)
    return Catalog.parse(data)


def preserve(path: Path, catalog: Catalog) -> None:
    """A successful return means exclusive publication of a complete private catalog."""
    private_folder(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent) as file:
        file.write(catalog.encode())
        file.flush()
        os.fsync(file.fileno())
        os.link(file.name, path)
    parent = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
