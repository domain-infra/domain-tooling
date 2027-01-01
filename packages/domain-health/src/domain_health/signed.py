"""Publish signed assessments and derive status independently of the transport."""

from dataclasses import dataclass
from uuid import UUID

from domain_config.statements import Signer, Verifier
from domain_records import CurrentStorage, Reader, Stream, poll, update
from domain_records import Record as Publication

from domain_health.records import Record, Status, decode, effective, encode, require, seconds


@dataclass(frozen=True)
class Observation:
    sequence: int
    record: Record
    status: Status
    issued: int


@dataclass(frozen=True)
class Channel:
    domain: str
    entity: UUID
    publisher: Verifier
    retention: int

    @property
    def stream(self) -> Stream:
        return Stream(self.domain, self.entity.hex, "current", "health")

    def _validate(self, record: Record, issued: int) -> None:
        seconds(self.retention)
        policy = record.policy
        require(policy.entity == self.entity)
        start = record.latest.assessed_at if record.latest else policy.deployed_at
        require(start <= issued)
        # Consumers can diagnose a late report before the signed envelope expires.
        require(self.retention > policy.cadence + policy.delay + 1)

    def send(
        self, store: CurrentStorage, record: Record, signer: Signer, *, previous: int, now: int
    ) -> int:
        self._validate(record, now)
        message = Publication(previous + 1, now, now + self.retention, encode(record))
        update(
            store,
            self.stream,
            message,
            signer,
            self.publisher,
            previous=previous,
            now=now,
            lifetime=self.retention,
        )
        return message.sequence

    def receive(self, store: Reader, *, after: int, now: int) -> Observation:
        message = poll(
            store, self.stream, self.publisher, after=after, now=now, lifetime=self.retention
        )
        record = decode(message.payload, self.entity)
        self._validate(record, message.issued)
        require(message.expires - message.issued == self.retention)
        return Observation(message.sequence, record, effective(record, now=now), message.issued)
