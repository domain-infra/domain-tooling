"""Signed current records addressed by the stable participant ID."""

import hashlib
from dataclasses import dataclass, field, replace
from pathlib import Path

from domain_config.age import seal, unseal
from domain_config.statements import Signer, Verifier, canonical, check, positive, unpack
from domain_records import CurrentStorage, Reader, Record, Stream, poll, update

from .model import Deployment, Retired, State, parse


@dataclass(frozen=True)
class Pin:
    sequence: int
    digest: str

    @classmethod
    def of(cls, record: Record) -> "Pin":
        return cls(record.sequence, hashlib.sha256(record.payload).hexdigest())


@dataclass(frozen=True)
class Entry:
    pin: Pin
    state: State = field(repr=False)


@dataclass(frozen=True)
class Channel:
    domain: str
    subject: str
    publisher: Verifier
    lifetime: int

    @property
    def stream(self) -> Stream:
        return Stream(self.domain, self.subject, "current", "recovery")

    def _body(self, record: Record, state: State) -> bytes:
        check(type(state) in (Deployment, Retired))
        if isinstance(state, Deployment):
            check(self.subject not in state.dependencies)
        wire = canonical(
            {
                "version": 1,
                "key": self.stream.path(record.sequence),
                "issued": record.issued,
                "expires": record.expires,
                "state": state.fields(),
            }
        )
        check(len(wire) <= 30 * 1024)
        return wire

    def publish(
        self,
        storage: CurrentStorage,
        signer: Signer,
        age: Path,
        recipient: str,
        state: State,
        *,
        previous: int,
        now: int,
    ) -> Pin:
        """Publish from a trusted, serialized owner operation with only the public recipient."""
        check(
            type(previous) is int and previous >= 0 and positive(now) and positive(self.lifetime)
        )
        header = Record(previous + 1, now, now + self.lifetime, b"")
        body = self._body(header, state)
        record = replace(header, payload=seal(age, recipient, body))
        update(
            storage,
            self.stream,
            record,
            signer,
            self.publisher,
            previous=previous,
            now=now,
            lifetime=self.lifetime,
        )
        return Pin.of(record)

    def _read(self, storage: Reader, now: int) -> Record:
        return poll(storage, self.stream, self.publisher, after=0, now=now, lifetime=self.lifetime)

    def verify(self, storage: Reader, expected: Pin, *, now: int) -> None:
        """Check the exact published selection without needing decryption access."""
        check(positive(expected.sequence) and Pin.of(self._read(storage, now)) == expected)

    def retrieve(
        self, storage: Reader, age: Path, identity: Path, *, now: int, prior: Entry | None = None
    ) -> Entry:
        record = self._read(storage, now)
        pin = Pin.of(record)
        if prior is not None:
            check(pin.sequence > prior.pin.sequence or pin == prior.pin)
        wire = unseal(age, identity, record.payload)
        state = parse(unpack(wire).get("state"))
        check(wire == self._body(record, state))
        if prior is not None and isinstance(prior.state, Retired):
            check(isinstance(state, Retired))
        return Entry(pin, state)
