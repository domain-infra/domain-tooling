"""Versioned S3 transport with owner-supplied clients and independent receipt pins."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO, Protocol, cast

from . import receipt
from .format import CHUNK, transfer
from .journal import Journal, database, initialize, token
from .model import Receipt, Refused, require
from .source import (
    DIRECTORY,
    READ,
    checked_file,
    descriptor,
    empty_target,
    private_directory,
    signature,
)

AGE_PREFIX = b"age-encryption.org/v1\n"

type Response = Mapping[str, object]


class Reader(Protocol):
    def get_object(self, **kwargs: object) -> Response: ...


class Writer(Reader, Protocol):
    def create_multipart_upload(self, **kwargs: object) -> Response: ...
    def upload_part(self, **kwargs: object) -> Response: ...
    def complete_multipart_upload(self, **kwargs: object) -> Response: ...
    def head_object(self, **kwargs: object) -> Response: ...


class Uncertain(Refused):
    """No safe automatic retry. Preserve the source and consult the storage owner."""


@dataclass(frozen=True, repr=False)
class Target:
    """Bind a fresh key and encrypted receipt to one trusted store profile."""

    store: str
    bucket: str
    key: str
    pin: Receipt

    def __post_init__(self) -> None:
        require(
            type(self.store) is str
            and re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", self.store) is not None
        )
        require(
            type(self.bucket) is str
            and re.fullmatch("[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.bucket) is not None
            and ".." not in self.bucket
        )
        require(
            type(self.key) is str
            and len(self.key) <= 1024
            and re.fullmatch("([a-z0-9][a-z0-9-]{0,62}/)*[a-f0-9]{32,64}", self.key) is not None
        )
        require(type(self.pin) is Receipt and self.pin.size <= 5 * 1024**4)

    @property
    def part_size(self) -> int:
        return max(16 * CHUNK, (self.pin.size + 9999) // 10000)

    def _binding(self) -> bytes:
        return json.dumps(
            [self.store, self.bucket, self.key, self.pin.size, self.pin.sha256, self.part_size]
        ).encode()

    def prepare(self, state: Path) -> None:
        """Exclusively create the job once. Reuse this checkpoint on every retry."""
        initialize(state, self._binding())

    def upload(self, client: Writer, source: Path, state: Path) -> Version:
        """A successful return requires an authenticated read of the exact version."""
        try:
            private_directory(source.parent)
            before = checked_file(source, private=True)
            require(before.st_size == self.pin.size and source != state)
            count = (self.pin.size + self.part_size - 1) // self.part_size
            with (
                database(state, new=False) as db,
                descriptor(str(source), READ) as fd,
                os.fdopen(fd, "rb", closefd=False) as file,
            ):
                job = Journal(db, self._binding(), count)

                def unchanged() -> None:
                    require(
                        signature(before) == signature(os.fstat(fd)) == signature(source.lstat())
                    )

                unchanged()
                require(file.read(len(AGE_PREFIX)) == AGE_PREFIX and receipt(file) == self.pin)
                unchanged()
                if job.phase == "creating":
                    raise Uncertain("Archive initiation uncertain")
                if job.phase == "ready":
                    job.advance("creating")
                    try:
                        created = client.create_multipart_upload(Bucket=self.bucket, Key=self.key)
                        job.advance("sending", token(created["UploadId"]))
                    except Exception:
                        raise Uncertain("Archive initiation uncertain") from None
                if job.phase == "sending":
                    while len(job.parts) < count:
                        offset = len(job.parts) * self.part_size
                        length = min(self.part_size, self.pin.size - offset)
                        unchanged()
                        part = client.upload_part(
                            Bucket=self.bucket,
                            Key=self.key,
                            UploadId=job.reference,
                            PartNumber=len(job.parts) + 1,
                            ContentLength=length,
                            Body=_Window(fd, offset, length),
                        )
                        job.acknowledge(token(part["ETag"], 256))
                    unchanged()
                    job.advance("completing", job.reference)
                    try:
                        result = client.complete_multipart_upload(
                            Bucket=self.bucket,
                            Key=self.key,
                            UploadId=job.reference,
                            MultipartUpload={"Parts": job.parts},
                            IfNoneMatch="*",
                        )
                        version = Version(self, token(result["VersionId"]))
                        job.advance("stored", version.version_id)
                    except Exception:
                        raise Uncertain("Archive completion uncertain") from None
                if job.phase == "completing":
                    # Lost reply. Never retry a commit or trust a mutable head as proof.
                    try:
                        head = client.head_object(Bucket=self.bucket, Key=self.key)
                        version = Version(self, token(head["VersionId"]))
                        version.verify(client)
                        job.advance("stored", version.version_id)
                    except Exception:
                        raise Uncertain("Archive completion uncertain") from None
                else:
                    version = Version(self, job.reference)
                    version.verify(client)
                unchanged()
                return version
        except Uncertain:
            raise
        except Exception:
            raise Refused("Archive upload refused") from None


@dataclass(frozen=True, repr=False)
class Version:
    target: Target
    version_id: str

    def __post_init__(self) -> None:
        require(type(self.target) is Target and token(self.version_id).lower() != "null")

    def _read(self, client: Reader, output: BinaryIO | None) -> None:
        target = self.target
        result = client.get_object(Bucket=target.bucket, Key=target.key, VersionId=self.version_id)
        with closing(cast(BinaryIO, result["Body"])) as body:
            size = result["ContentLength"]
            require(
                result["VersionId"] == self.version_id
                and type(size) is int
                and size == target.pin.size
            )
            require(
                transfer(body, output, target.pin.size) == target.pin.sha256
                and body.read(1) == b""
            )

    def verify(self, client: Reader) -> None:
        """Verify a remote version without creating a local file."""
        try:
            self._read(client, None)
        except Exception:
            raise Refused("Archive readback refused") from None

    def download(self, client: Reader, destination: Path) -> None:
        """Publish ciphertext at a new private path only after authenticating all bytes."""
        try:
            empty_target(destination)
            with TemporaryDirectory(dir=destination.parent) as directory:
                stage = Path(directory) / "object"
                with stage.open("xb") as sink:
                    os.fchmod(sink.fileno(), 0o600)
                    self._read(client, sink)
                    sink.flush()
                    os.fsync(sink.fileno())
                os.link(stage, destination)
            with descriptor(str(destination.parent), DIRECTORY) as fd:
                os.fsync(fd)
        except Exception:
            raise Refused("Archive download refused") from None


class _Window:
    """A rewindable part for a streaming SDK. Never buffer the whole part."""

    def __init__(self, fd: int, offset: int, length: int) -> None:
        self.fd = fd
        self.offset = offset
        self.length = length
        self.position = 0

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = 0) -> int:
        require(whence in (0, 1, 2))
        position = (0, self.position, self.length)[whence] + offset
        require(0 <= position <= self.length)
        self.position = position
        return position

    def read(self, size: int = -1) -> bytes:
        remaining = self.length - self.position
        if size < 0:
            require(remaining <= CHUNK)
            size = remaining
        length = min(size, CHUNK, remaining)
        data = os.pread(self.fd, length, self.offset + self.position)
        require(len(data) == length)
        self.position += len(data)
        return data
