"""Bounded conditional S3 operations using a caller-authorized SDK client."""

from dataclasses import dataclass, field
from typing import Protocol, TypedDict

from domain_config.statements import MAX_STATEMENT, check


class Body(Protocol):
    def read(self, size: int, /) -> bytes: ...
    def close(self) -> None: ...


class Response(TypedDict):
    Body: Body
    ETag: str
    ContentLength: int


class Objects(Protocol):
    def get_object(self, *, Bucket: str, Key: str) -> Response: ...
    def put_object(self, *, Bucket: str, Key: str, Body: bytes, **conditions: str) -> object: ...


@dataclass(frozen=True)
class Storage:
    bucket: str
    client: Objects = field(repr=False)

    def _get(self, key: str, limit: int) -> tuple[bytes, str]:
        response = self.client.get_object(Bucket=self.bucket, Key=key)
        body = response["Body"]
        try:
            check(
                type(response["ContentLength"]) is int
                and 0 < response["ContentLength"] <= limit <= MAX_STATEMENT
            )
            wire = body.read(limit + 1)
            check(len(wire) == response["ContentLength"])
            return wire, response["ETag"]
        finally:
            body.close()

    def read(self, key: str, limit: int) -> bytes:
        return self._get(key, limit)[0]

    def create(self, key: str, wire: bytes) -> None:
        check(0 < len(wire) <= MAX_STATEMENT)
        self.client.put_object(Bucket=self.bucket, Key=key, Body=wire, IfNoneMatch="*")

    def replace(self, key: str, expected: bytes, wire: bytes) -> None:
        prior, version = self._get(key, MAX_STATEMENT)
        check(
            prior == expected
            and 1 <= len(version) <= 256
            and version.isascii()
            and version.isprintable()
            and version.strip() not in ("", "*")
            and "," not in version
        )
        check(0 < len(wire) <= MAX_STATEMENT)
        self.client.put_object(Bucket=self.bucket, Key=key, Body=wire, IfMatch=version)
