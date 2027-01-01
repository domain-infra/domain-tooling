"""A notification is a reference to an issuer-owned event with a scoped audience."""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from domain_config.statements import check as require
from domain_config.statements import positive

MAX_LIFETIME = 86400


def valid(value: UUID) -> None:
    require(type(value) is UUID and value.int != 0)


def clock(value: int) -> None:
    require(positive(value) and value < 2**50)


class Kind(StrEnum):
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    STALE = "stale"
    UNKNOWN = "unknown"
    HEALTHY = "healthy"
    STORAGE_UNAVAILABLE = "storage-unavailable"
    STORAGE_RESTORED = "storage-restored"
    RECORD_REFUSED = "record-refused"
    RECORD_RESTORED = "record-restored"
    DECISION_REQUESTED = "decision-requested"


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class Channel(StrEnum):
    NTFY = "ntfy"
    WAKE = "wake"


@dataclass(frozen=True, slots=True)
class Event:
    identifier: UUID
    issuer: UUID
    subject: UUID
    audience: UUID
    kind: Kind
    severity: Severity
    created: int
    expires: int

    def __post_init__(self) -> None:
        for value in (self.identifier, self.issuer, self.subject, self.audience):
            valid(value)
        require(type(self.kind) is Kind and type(self.severity) is Severity)
        clock(self.created)
        clock(self.expires)
        require(0 < self.expires - self.created <= MAX_LIFETIME)

    def fields(self) -> tuple[str, str, str, str, str, str, int, int]:
        return (
            str(self.identifier),
            str(self.issuer),
            str(self.subject),
            str(self.audience),
            self.kind.value,
            self.severity.value,
            self.created,
            self.expires,
        )

    @classmethod
    def restore(
        cls,
        identifier: str,
        issuer: str,
        subject: str,
        audience: str,
        kind: str,
        severity: str,
        created: int,
        expires: int,
    ) -> "Event":
        return cls(
            UUID(identifier),
            UUID(issuer),
            UUID(subject),
            UUID(audience),
            Kind(kind),
            Severity(severity),
            created,
            expires,
        )
