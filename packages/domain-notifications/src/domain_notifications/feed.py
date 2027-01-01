"""Authenticated, immutable owner publications. Delivery is a separate operation."""

from dataclasses import dataclass
from typing import cast
from uuid import UUID

from domain_config.statements import Signer, Verifier, canonical, check, unpack
from domain_records import Reader, Record, Storage, Stream, publish, retrieve

from domain_notifications.event import MAX_LIFETIME, Event, Kind, Severity, valid


def payload(event: Event) -> bytes:
    return canonical(
        {
            "version": 1,
            "id": str(event.identifier),
            "issuer": str(event.issuer),
            "subject": str(event.subject),
            "audience": str(event.audience),
            "kind": event.kind.value,
            "severity": event.severity.value,
        }
    )


def identity(field: object) -> UUID:
    check(type(field) is str)
    return UUID(cast(str, field))


def decode(message: Record) -> Event:
    try:
        fields = unpack(message.payload)
        event = Event(
            identity(fields["id"]),
            identity(fields["issuer"]),
            identity(fields["subject"]),
            identity(fields["audience"]),
            Kind(fields["kind"]),
            Severity(fields["severity"]),
            message.issued,
            message.expires,
        )
        check(payload(event) == message.payload)
        return event
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValueError("Invalid notification") from None


@dataclass(frozen=True)
class Feed:
    domain: str
    issuer: UUID
    audience: UUID

    @property
    def stream(self) -> Stream:
        valid(self.issuer)
        valid(self.audience)
        return Stream(self.domain, self.issuer.hex, "event", "notify-" + self.audience.hex)

    def _check(self, event: Event) -> None:
        check(event.issuer == self.issuer and event.audience == self.audience)

    def publish(
        self, store: Storage, event: Event, signer: Signer, *, sequence: int, now: int
    ) -> str:
        self._check(event)
        message = Record(sequence, event.created, event.expires, payload(event))
        return publish(store, self.stream, message, signer, now=now, lifetime=MAX_LIFETIME)

    def receive(
        self, store: Reader, publisher: Verifier, *, sequence: int, after: int, now: int
    ) -> Event:
        message = retrieve(
            store, self.stream, sequence, publisher, after=after, now=now, lifetime=MAX_LIFETIME
        )
        event = decode(message)
        self._check(event)
        return event
