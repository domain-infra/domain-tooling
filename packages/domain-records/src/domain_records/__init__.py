"""Authenticated bounded publications. Callers supply storage, clocks and trust."""

from dataclasses import dataclass, field
from typing import Literal, Protocol, cast

from domain_config import NAME, Invalid
from domain_config.enrollment import ID
from domain_config.statements import (
    MAX_STATEMENT,
    Signer,
    Verifier,
    check,
    decode,
    encode,
    positive,
)

Category = Literal["current", "event", "request"]
MAX_PAYLOAD = 48 * 1024


class Reader(Protocol):
    def read(self, key: str, limit: int) -> bytes: ...


class Storage(Reader, Protocol):
    def create(self, key: str, wire: bytes) -> None: ...


@dataclass(frozen=True)
class Stream:
    domain: str
    subject: str
    category: Category
    name: str

    def _prefix(self) -> str:
        check(NAME.fullmatch(self.domain) is not None and ID.fullmatch(self.subject) is not None)
        check(
            self.category in ("current", "event", "request")
            and NAME.fullmatch(self.name) is not None
        )
        return f"{self.subject}/{self.domain}/{self.category}/{self.name}"

    def path(self, sequence: int) -> str:
        check(positive(sequence))
        return f"{self._prefix()}/{sequence:019}.json"

    def current(self) -> str:
        check(self.category == "current")
        return f"{self._prefix()}/current.json"


@dataclass(frozen=True)
class Record:
    sequence: int
    issued: int
    expires: int
    payload: bytes = field(repr=False)

    def validate(self, now: int, lifetime: int) -> None:
        check(all(positive(v) for v in (self.sequence, self.issued, self.expires, now, lifetime)))
        check(self.issued <= now < self.expires <= self.issued + lifetime)
        check(0 < len(self.payload) <= MAX_PAYLOAD)


class CurrentStorage(Storage, Protocol):
    def replace(self, key: str, expected: bytes, wire: bytes) -> None: ...


def _statement(stream: Stream, record: Record, signer: Signer, now: int, lifetime: int) -> bytes:
    record.validate(now, lifetime)
    return signer.sign(
        "record",
        {
            "key": stream.path(record.sequence),
            "issued": record.issued,
            "expires": record.expires,
            "payload": encode(record.payload),
        },
    )


def _read(fields: dict[str, object], stream: Stream, sequence: int) -> Record:
    check(
        set(fields) == {"key", "issued", "expires", "payload"}
        and fields["key"] == stream.path(sequence)
    )
    return Record(
        sequence,
        cast(int, fields["issued"]),
        cast(int, fields["expires"]),
        decode(cast(str, fields["payload"])),
    )


def publish(
    storage: Storage, stream: Stream, record: Record, signer: Signer, *, now: int, lifetime: int
) -> str:
    """Create one immutable version and require an exact stored copy."""
    key = stream.path(record.sequence)
    wire = _statement(stream, record, signer, now, lifetime)
    storage.create(key, wire)
    check(storage.read(key, MAX_STATEMENT) == wire)
    return key


def retrieve(
    storage: Reader,
    stream: Stream,
    sequence: int,
    publisher: Verifier,
    *,
    after: int,
    now: int,
    lifetime: int,
) -> Record:
    """Verify origin, expected stream, monotonic progress and freshness on every read."""
    key = stream.path(sequence)
    check(type(after) is int and 0 <= after < sequence)
    fields = publisher.verify("record", storage.read(key, MAX_STATEMENT))
    record = _read(fields, stream, sequence)
    record.validate(now, lifetime)
    return record


def _current(stream: Stream, wire: bytes, publisher: Verifier) -> Record:
    fields = publisher.verify("record", wire)
    path = fields.get("key")
    if type(path) is not str:
        raise Invalid("Invalid current record")
    serial = path.rsplit("/", 1)[-1].removesuffix(".json")
    check(len(serial) == 19 and serial.isascii() and serial.isdecimal())
    return _read(fields, stream, int(serial))


def update(
    storage: CurrentStorage,
    stream: Stream,
    record: Record,
    signer: Signer,
    publisher: Verifier,
    *,
    previous: int,
    now: int,
    lifetime: int,
) -> None:
    """Create or advance the independently readable current value by conditional write."""
    key = stream.current()
    check(type(previous) is int and 0 <= previous < record.sequence)
    wire = _statement(stream, record, signer, now, lifetime)
    check(_current(stream, wire, publisher) == record)
    if previous == 0:
        storage.create(key, wire)
    else:
        prior = storage.read(key, MAX_STATEMENT)
        old = _current(stream, prior, publisher)
        # A publisher may refresh its own expired assessment.
        check(old.sequence == previous and positive(old.issued) and old.issued <= record.issued)
        storage.replace(key, prior, wire)
    check(storage.read(key, MAX_STATEMENT) == wire)


def poll(
    storage: Reader, stream: Stream, publisher: Verifier, *, after: int, now: int, lifetime: int
) -> Record:
    """Retrieve an unseen current record without a directory listing."""
    record = _current(stream, storage.read(stream.current(), MAX_STATEMENT), publisher)
    check(type(after) is int and 0 <= after < record.sequence)
    record.validate(now, lifetime)
    return record
