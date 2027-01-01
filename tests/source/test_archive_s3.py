"""Lost replies, strict local custody and independent version reads."""

import hashlib
import io
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import BinaryIO, cast

import pytest
from domain_archive import Receipt, Refused
from domain_archive.journal import database
from domain_archive.s3 import Response, Target, Uncertain, Version

PREFIX = b"age-encryption.org/v1\n"
KEY = "opaque/" + "4" * 48


class Store:
    """Synthetic service. Only the allowed methods exist."""

    def __init__(self, data: bytes):
        self.data = data
        self.starts = self.commits = self.heads = self.reads = 0
        self.sent: list[int] = []
        self.bodies: list[io.BytesIO] = []
        self.fault = ""
        self.change: Path | None = None

    def create_multipart_upload(self, **kwargs: object) -> Response:
        assert kwargs == {"Bucket": "example", "Key": KEY}
        self.starts += 1
        if self.fault == "start":
            raise TimeoutError("private detail")
        return {"UploadId": "job"}

    def upload_part(self, **kwargs: object) -> Response:
        assert kwargs["UploadId"] == "job"
        n = cast(int, kwargs["PartNumber"])
        self.sent.append(n)
        stream = cast(BinaryIO, kwargs["Body"])
        assert stream.seek(0, 2) == kwargs["ContentLength"]
        assert stream.seek(0) == stream.tell() == 0
        assert stream.read(3) == self.data[(n - 1) * 2**24 : (n - 1) * 2**24 + 3]
        stream.seek(0)
        blocks = iter(lambda: stream.read(2**21), b"")
        assert b"".join(blocks) == self.data[(n - 1) * 2**24 : n * 2**24]
        if self.fault == "part" and n == 2:
            raise TimeoutError("private detail")
        if self.change is not None:
            self.change.write_bytes(b"changed")
        return {"ETag": f"etag-{n}"}

    def complete_multipart_upload(self, **kwargs: object) -> Response:
        self.commits += 1
        assert kwargs["IfNoneMatch"] == "*" and kwargs["UploadId"] == "job"
        assert kwargs["MultipartUpload"] == {
            "Parts": [{"PartNumber": n, "ETag": f"etag-{n}"} for n in sorted(set(self.sent))]
        }
        if self.fault == "commit":
            raise TimeoutError("private detail")
        return {"VersionId": "null" if self.fault == "unversioned" else "v1"}

    def head_object(self, **kwargs: object) -> Response:
        self.heads += 1
        assert kwargs == {"Bucket": "example", "Key": KEY}
        if self.fault == "no-head":
            raise TimeoutError("private detail")
        return {"VersionId": "v1"}

    def get_object(self, **kwargs: object) -> Response:
        self.reads += 1
        assert kwargs == {"Bucket": "example", "Key": KEY, "VersionId": "v1"}
        data = self.data
        payload = {"corrupt": b"?" * len(data), "short": data[:-1], "long": data + b"x"}.get(
            self.fault, data
        )
        body = io.BytesIO(payload)
        self.bodies.append(body)
        return {
            "Body": body,
            "VersionId": "v2" if self.fault == "wrong" else "v1",
            "ContentLength": len(data) + (self.fault == "length"),
        }


def setup_job(
    base: Path, data: bytes = PREFIX + b"synthetic ciphertext"
) -> tuple[Store, Target, Path, Path]:
    base.chmod(0o700)
    source = base / "input"
    source.write_bytes(data)
    source.chmod(0o600)
    state = base / "checkpoint"
    target = Target("site", "example", KEY, Receipt(len(data), hashlib.sha256(data).hexdigest()))
    target.prepare(state)
    return Store(data), target, source, state


def test_lost_part_and_commit(tmp_path: Path):
    client, target, source, state = setup_job(tmp_path, PREFIX + b"z" * 2**24 + b"final")
    client.fault = "part"
    with pytest.raises(Refused, match=r"^Archive upload refused$"):
        target.upload(client, source, state)
    assert client.sent == [1, 2] and client.commits == 0
    client.fault = "commit"
    with pytest.raises(Uncertain):
        target.upload(client, source, state)
    assert client.sent == [1, 2, 2] and client.commits == 1
    for fault in ("no-head", "corrupt", "wrong"):
        client.fault = fault
        with pytest.raises(Uncertain):
            target.upload(client, source, state)
    client.fault = ""
    version = target.upload(client, source, state)
    assert version == Version(target, "v1")
    assert client.heads == 4
    assert target.upload(client, source, state) == version
    assert client.heads == 4 and client.commits == client.starts == 1
    out = tmp_path / "recovered"
    version.download(client, out)
    assert out.read_bytes() == source.read_bytes() and out.stat().st_mode & 0o777 == 0o600
    with pytest.raises(Refused):
        version.download(client, out)
    assert client.reads == 5 and all(body.closed for body in client.bodies)


def test_unknown_creation_never_replayed(tmp_path: Path):
    client, target, source, state = setup_job(tmp_path)
    for fault in ("start", ""):
        client.fault = fault
        with pytest.raises(Uncertain, match=r"^Archive initiation uncertain$"):
            target.upload(client, source, state)
    assert client.starts == 1 and not client.sent
    assert source.read_bytes() == client.data


@pytest.mark.parametrize("fault", ["corrupt", "short", "long", "wrong", "length"])
def test_exact_readback_required(tmp_path: Path, fault: str):
    client, target, source, state = setup_job(tmp_path)
    client.fault = fault
    with pytest.raises(Refused):
        target.upload(client, source, state)
    names = set(tmp_path.iterdir())
    with pytest.raises(Refused):
        Version(target, "v1").download(client, tmp_path / "out")
    assert set(tmp_path.iterdir()) == names
    assert all(body.closed for body in client.bodies)
    client.fault = ""
    version = target.upload(client, source, state)
    assert version.version_id == "v1"
    assert client.commits == 1 and client.heads == 0
    client.fault = fault
    with pytest.raises(Refused):
        target.upload(client, source, state)
    assert client.reads == 4 and source.read_bytes() == client.data


def test_unversioned_refused(tmp_path: Path):
    client, target, source, state = setup_job(tmp_path)
    client.fault = "unversioned"
    with pytest.raises(Uncertain):
        target.upload(client, source, state)
    for bad in ("", "null", "NULL", "x\ny", " x", "x" * 1025):
        with pytest.raises(Refused):
            Version(target, bad)
    assert not client.reads


def test_binding_and_exclusion(tmp_path: Path):
    client, target, source, state = setup_job(tmp_path)
    with pytest.raises(Refused):
        target.prepare(state)
    with database(state, new=False), pytest.raises(Refused):
        target.upload(client, source, state)
    for altered in (
        replace(target, store="other"),
        replace(target, bucket="other"),
        replace(target, key="e" * 32),
        replace(target, pin=Receipt(target.pin.size, "f" * 64)),
    ):
        with pytest.raises(Refused):
            altered.upload(client, source, state)
    source.write_bytes(b"y" * len(client.data))
    with pytest.raises(Refused):
        target.upload(client, source, state)
    assert not client.starts


def test_refuse_accidental_plaintext(tmp_path: Path):
    client, target, source, state = setup_job(tmp_path, b"unsealed file")
    with pytest.raises(Refused):
        target.upload(client, source, state)
    assert not client.starts


def test_change_during_upload(tmp_path: Path):
    client, target, source, state = setup_job(tmp_path)
    client.change = source
    with pytest.raises(Refused):
        target.upload(client, source, state)
    assert client.sent == [1] and not client.commits


@pytest.mark.parametrize(
    "issue",
    [
        "permissions",
        "symlink",
        "hardlink",
        "truncated",
        "inconsistent",
        "sidecar",
        "source",
        "parent",
    ],
)
def test_bad_custody_or_state(tmp_path: Path, issue: str):
    client, target, source, state = setup_job(tmp_path)
    if issue == "permissions":
        state.chmod(0o644)
    elif issue == "symlink":
        state.rename(tmp_path / "old")
        state.symlink_to(tmp_path / "old")
    elif issue == "hardlink":
        (tmp_path / "alias").hardlink_to(state)
    elif issue == "truncated":
        state.write_bytes(b"bad")
    elif issue == "inconsistent":
        with closing(sqlite3.connect(state)) as db, db:
            db.execute("INSERT INTO part VALUES(2,'x')")
    elif issue == "sidecar":
        (tmp_path / "checkpoint-journal").symlink_to(source)
    elif issue == "source":
        source.chmod(0o640)
    else:
        tmp_path.chmod(0o750)
    with pytest.raises(Refused):
        target.upload(client, source, state)
    assert client.starts == 0 and source.read_bytes() == client.data


def test_bounds(tmp_path: Path):
    _, target, _, _ = setup_job(tmp_path)
    for bad in ("", "folder/name", "../" + KEY, "/a/" + KEY, "x" * 1024 + KEY, "a//" + KEY):
        with pytest.raises(Refused):
            replace(target, key=bad)
    size = 5 * 1024**4
    large = replace(target, pin=Receipt(size, "0" * 64))
    assert (size + large.part_size - 1) // large.part_size == 10000
    with pytest.raises(Refused):
        replace(target, pin=Receipt(size + 1, "0" * 64))
