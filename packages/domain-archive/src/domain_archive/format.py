"""A standard POSIX tar stream with a bounded catalog and SHA256SUMS.

Only the first block supplies a length. All subsequent headers must match the
catalog byte for byte, including generated PAX records. No archive-controlled
link, owner, attribute, mode or extraction path reaches a tar extractor.
"""

import hashlib
import json
import os
import tarfile
from collections.abc import Generator
from contextlib import closing
from pathlib import Path
from typing import BinaryIO, cast
from uuid import UUID

from .model import Description, Limits, require
from .source import sources, validate_name

BLOCK = 512
CHUNK = 1024 * 1024
END = bytes(BLOCK * 2)
CATALOG = "ARCHIVE.jsonl"
GUIDE = b"""Private archive version 1
Keep a trusted encrypted size and SHA-256 receipt separately. Verify both before use.
Use age -d -i IDENTITY FILE | zstd -dc | tar -tf - to inspect a trusted copy.
Use an empty private directory and a pipeline that checks every exit status.
Extract with tar --no-same-owner -xf - in that directory. Then run sha256sum -c SHA256SUMS.
Discard any partial extraction on failure. Never unpack untrusted tar streams directly.
ARCHIVE.jsonl identifies the archive and entity, creation time and optional retention
deadline in UTC epoch seconds, followed by the ordered directory and file inventory.
Nested encrypted archives require their own recovery custody and verification.
"""


def encode(data: dict[str, object]) -> bytes:
    return (
        json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"
    ).encode()


def metadata(info: Description) -> bytes:
    return encode(
        {
            "format": 1,
            "archive": str(info.archive),
            "kind": info.kind,
            "identity": info.identity,
            "created": info.created,
            "retain_until": info.retain_until,
        }
    )


def parse(line: bytes) -> Description:
    data: dict[str, object] = json.loads(line)
    require(type(data) is dict)
    result = Description(
        UUID(str(data["archive"])),
        cast(str, data["kind"]),
        cast(str, data["identity"]),
        cast(int, data["created"]),
        cast(int | None, data["retain_until"]),
    )
    require(metadata(result) == line)
    return result


def header(name: str, size: int, mode: int = 0o600, *, directory: bool = False) -> bytes:
    entry = tarfile.TarInfo(name)
    entry.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
    entry.size = size
    entry.mode = mode
    return entry.tobuf(tarfile.PAX_FORMAT, encoding="utf-8", errors="strict")


def padding(size: int) -> bytes:
    return bytes(-size % BLOCK)


def transfer(src: BinaryIO, dest: BinaryIO | None, size: int) -> str:
    digest = hashlib.sha256()
    while size:
        chunk = src.read(min(size, CHUNK))
        require(0 < len(chunk) <= size)
        size -= len(chunk)
        digest.update(chunk)
        if dest is not None:
            require(dest.write(chunk) == len(chunk))
    return digest.hexdigest()


def entry_line(name: str, mode: int, size: int, digest: str | None) -> bytes:
    return encode({"path": name, "mode": mode, "size": size, "sha256": digest})


def checksum(sums: BinaryIO, name: str, digest: str) -> None:
    sums.write(f"{digest}  {name}\n".encode())


def inventory(source: Path, info: Description, limits: Limits, catalog: BinaryIO) -> None:
    catalog.write(metadata(info))
    require(catalog.tell() <= limits.catalog)
    with closing(sources(source, limits)) as members:
        for name, mode, size, data in members:
            digest = None if data is None else transfer(data, None, size)
            catalog.write(entry_line(name, mode, size, digest))
            require(catalog.tell() <= limits.catalog)


def records(
    catalog: BinaryIO, limits: Limits
) -> Generator[tuple[str, int, int, str | None], None, None]:
    prior: tuple[str, ...] = ()
    parents: tuple[str, ...] = ()
    total = 0
    for number, line in enumerate(iter(lambda: catalog.readline(16384), b""), 1):
        require(number <= limits.entries and line.endswith(b"\n"))
        item: dict[str, object] = json.loads(line)
        require(type(item) is dict)
        name, mode, size, digest = item["path"], item["mode"], item["size"], item["sha256"]
        if type(name) is not str or type(mode) is not int or type(size) is not int:
            raise ValueError
        validate_name(name)
        parts = tuple(name.split("/"))
        require(parts > prior and parts[:-1] == parents[: len(parts) - 1])
        prior = parts
        parents = parts if digest is None else parts[:-1]
        total += size
        require(size >= 0 and total <= limits.payload and mode in (0o600, 0o700))
        if digest is None:
            require(size == 0 and mode == 0o700)
        elif not isinstance(digest, str) or len(digest) != 64:
            raise ValueError
        require(line == entry_line(name, mode, size, digest))
        yield name, mode, size, digest


def pack(source: Path, info: Description, limits: Limits, work: Path, out: BinaryIO) -> None:
    with (work / "catalog").open("x+b") as catalog, (work / "sums").open("x+b") as sums:
        inventory(source, info, limits, catalog)
        length = catalog.tell()
        out.write(header(CATALOG, length))
        catalog.seek(0)
        checksum(sums, CATALOG, transfer(catalog, out, length))
        out.write(padding(length))
        out.write(header("RESTORE.txt", len(GUIDE)) + GUIDE + padding(len(GUIDE)))
        checksum(sums, "RESTORE.txt", hashlib.sha256(GUIDE).hexdigest())
        catalog.seek(0)
        require(catalog.readline(16384) == metadata(info))
        with closing(sources(source, limits)) as members:
            for expected, actual in zip(records(catalog, limits), members, strict=True):
                name, mode, size, data = actual
                require(
                    (name, mode, size) == expected[:3] and (data is None) == (expected[3] is None)
                )
                target = "payload/" + name
                out.write(header(target, size, mode, directory=data is None))
                if data is not None:
                    digest = transfer(data, out, size)
                    require(digest == expected[3])
                    checksum(sums, target, digest)
                    out.write(padding(size))
        length = sums.tell()
        out.write(header("SHA256SUMS", length))
        sums.seek(0)
        transfer(sums, out, length)
        out.write(padding(length) + END)


def match(src: BinaryIO, expected: bytes) -> None:
    require(src.read(len(expected)) == expected)


def unpack(
    src: BinaryIO,
    limits: Limits,
    work: Path,
    destination: Path | None,
    description: Description | None = None,
) -> Description:
    block = src.read(BLOCK)
    size = tarfile.TarInfo.frombuf(block, "utf-8", "strict").size
    require(0 < size <= limits.catalog and block == header(CATALOG, size))
    with (work / "catalog").open("x+b") as catalog, (work / "sums").open("x+b") as sums:
        checksum(sums, CATALOG, transfer(src, catalog, size))
        match(src, padding(size))
        match(src, header("RESTORE.txt", len(GUIDE)) + GUIDE + padding(len(GUIDE)))
        checksum(sums, "RESTORE.txt", hashlib.sha256(GUIDE).hexdigest())
        catalog.seek(0)
        info = parse(catalog.readline(16384))
        require(description is None or info == description)
        for name, mode, size, digest in records(catalog, limits):
            target = "payload/" + name
            match(src, header(target, size, mode, directory=digest is None))
            if digest is None:
                if destination is not None:
                    (destination / name).mkdir(mode=0o700)
                continue
            if destination is None:
                actual = transfer(src, None, size)
            else:
                with (destination / name).open("xb") as f:
                    actual = transfer(src, f, size)
                    os.fchmod(f.fileno(), mode)
            require(actual == digest)
            checksum(sums, target, actual)
            match(src, padding(size))
        length = sums.tell()
        match(src, header("SHA256SUMS", length))
        sums.seek(0)
        while chunk := sums.read(CHUNK):
            match(src, chunk)
        match(src, padding(length) + END)
        require(src.read(1) == b"")
        return info
